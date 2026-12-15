use crate::config::{AppConfig, ProxyProfile, RuleAction};
use crate::netif::{
    cleanup_tun_routes, configure_tun_interface, find_default_physical_interface, TUN_ADAPTER_NAME,
    TUN_GATEWAY,
};
use crate::process::ProcessResolver;
use crate::proxy::{bind_socket_to_physical_if, connect_tcp_physical, connect_via_proxy, TargetAddr};
use crate::rules::{evaluate_rules, resolve_dns_proxy_action, ConnectionContext};
use crate::sni::sniff_hostname;
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Local};
use parking_lot::{Mutex, RwLock};
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::windows::io::AsRawSocket;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tracing::{info, warn};

const WINTUN_RING_CAPACITY: u32 = 0x10_0000; // 1 MiB per ring (2 MiB total)
const MAX_LOG_ENTRIES: usize = 120;
const DNS_CACHE_TTL: Duration = Duration::from_secs(300);
const DNS_CACHE_MAX_ENTRIES: usize = 1024;

#[derive(Debug, Clone)]
pub struct ConnectionLog {
    pub id: u64,
    pub time: DateTime<Local>,
    pub process_name: String,
    pub target: String,
    pub rule_name: String,
    pub action_label: String,
    pub status: String,
    pub is_proxied: bool,
    pub tx_bytes: Arc<AtomicU64>,
    pub rx_bytes: Arc<AtomicU64>,
}

#[derive(Debug, Default)]
pub struct EngineStats {
    pub total_tx: AtomicU64,
    pub total_rx: AtomicU64,
    pub active_connections: AtomicU64,
}

#[derive(Clone)]
pub struct EngineSharedState {
    pub config: Arc<RwLock<AppConfig>>,
    pub logs: Arc<Mutex<VecDeque<ConnectionLog>>>,
    pub stats: Arc<EngineStats>,
    pub running: Arc<AtomicBool>,
    pub physical_if_index: Arc<Mutex<Option<u32>>>,
    next_log_id: Arc<AtomicU64>,
}

impl EngineSharedState {
    pub fn new(config: AppConfig) -> Self {
        Self {
            config: Arc::new(RwLock::new(config)),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
            stats: Arc::new(EngineStats::default()),
            running: Arc::new(AtomicBool::new(false)),
            physical_if_index: Arc::new(Mutex::new(None)),
            next_log_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn push_log(&self, mut entry: ConnectionLog) -> u64 {
        let id = self.next_log_id.fetch_add(1, Ordering::Relaxed);
        entry.id = id;
        let mut logs = self.logs.lock();
        if logs.len() >= MAX_LOG_ENTRIES {
            logs.pop_front();
        }
        logs.push_back(entry);
        id
    }

    pub fn update_log_status(&self, id: u64, status: impl Into<String>) {
        let status = status.into();
        let mut logs = self.logs.lock();
        if let Some(item) = logs.iter_mut().rev().find(|l| l.id == id) {
            item.status = status;
        }
    }
}

pub struct EngineHandle {
    stop_flag: Arc<AtomicBool>,
    poll_thread: Arc<OnceLock<std::thread::Thread>>,
    worker_thread: Option<std::thread::JoinHandle<()>>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
    session: Option<Arc<wintun::Session>>,
}

impl EngineHandle {
    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(t) = self.poll_thread.get() {
            t.unpark();
        }
        if let Some(sess) = self.session.take() {
            let _ = sess.shutdown();
        }
        if let Some(h) = self.reader_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.worker_thread.take() {
            let _ = h.join();
        }
        cleanup_tun_routes(TUN_ADAPTER_NAME);
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn find_wintun_dll() -> Result<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("wintun.dll"));
            if let Some(p1) = dir.parent() {
                candidates.push(p1.join("wintun.dll"));
                if let Some(p2) = p1.parent() {
                    candidates.push(p2.join("wintun.dll"));
                }
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("wintun.dll"));
    }
    for path in &candidates {
        if path.exists() {
            return Ok(path.clone());
        }
    }
    Err(anyhow!(
        "wintun.dll not found. Place wintun.dll next to CouldZero.exe or in the project root."
    ))
}

pub fn start_engine(
    shared: EngineSharedState,
    rt_handle: tokio::runtime::Handle,
) -> Result<EngineHandle> {
    let dll_path = find_wintun_dll()?;
    let phys = find_default_physical_interface()?;
    *shared.physical_if_index.lock() = Some(phys.if_index);
    info!("Detected physical interface index: {}", phys.if_index);

    let wintun = unsafe { wintun::load_from_path(&dll_path) }
        .with_context(|| format!("Failed to load {}", dll_path.display()))?;

    let adapter = match wintun::Adapter::open(&wintun, TUN_ADAPTER_NAME) {
        Ok(a) => a,
        Err(_) => wintun::Adapter::create(&wintun, TUN_ADAPTER_NAME, "CouldZero Tunnel", None)
            .context("Failed to create Wintun adapter (are you running as Administrator?)")?,
    };

    let dns_server = shared.config.read().dns_server.clone();
    configure_tun_interface(TUN_ADAPTER_NAME, &dns_server)?;

    let session = Arc::new(
        adapter
            .start_session(WINTUN_RING_CAPACITY)
            .context("Failed to start Wintun session")?,
    );

    let stop_flag = Arc::new(AtomicBool::new(false));
    let poll_thread = Arc::new(OnceLock::<std::thread::Thread>::new());
    shared.running.store(true, Ordering::SeqCst);

    let rx_queue: Arc<Mutex<VecDeque<Vec<u8>>>> = Arc::new(Mutex::new(VecDeque::with_capacity(256)));

    // Dedicated blocking reader thread for Wintun
    let reader_session = Arc::clone(&session);
    let reader_queue = Arc::clone(&rx_queue);
    let reader_stop = Arc::clone(&stop_flag);
    let reader_wake = Arc::clone(&poll_thread);
    let reader_thread = std::thread::Builder::new()
        .name("wintun-rx".into())
        .spawn(move || {
            let mut batch: Vec<Vec<u8>> = Vec::with_capacity(64);
            while !reader_stop.load(Ordering::Relaxed) {
                match reader_session.receive_blocking() {
                    Ok(packet) => {
                        batch.push(packet.bytes().to_vec());
                        while batch.len() < 64 {
                            match reader_session.try_receive() {
                                Ok(Some(pkt)) => batch.push(pkt.bytes().to_vec()),
                                _ => break,
                            }
                        }
                        {
                            let mut q = reader_queue.lock();
                            for data in batch.drain(..) {
                                if q.len() < 2048 {
                                    q.push_back(data);
                                }
                            }
                        }
                        if let Some(t) = reader_wake.get() {
                            t.unpark();
                        }
                    }
                    Err(_) => {
                        if reader_stop.load(Ordering::Relaxed) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                }
            }
        })?;

    // Main smoltcp + packet dispatch thread
    let worker_session = Arc::clone(&session);
    let worker_stop = Arc::clone(&stop_flag);
    let worker_shared = shared.clone();
    let worker_wake = Arc::clone(&poll_thread);
    let worker_thread = std::thread::Builder::new()
        .name("smoltcp-loop".into())
        .spawn(move || {
            let _adapter_keepalive = adapter;
            run_smoltcp_loop(
                worker_session,
                rx_queue,
                worker_stop,
                worker_wake,
                worker_shared,
                phys.if_index,
                rt_handle,
            );
            shared.running.store(false, Ordering::SeqCst);
            cleanup_tun_routes(TUN_ADAPTER_NAME);
        })?;

    Ok(EngineHandle {
        stop_flag,
        poll_thread,
        worker_thread: Some(worker_thread),
        reader_thread: Some(reader_thread),
        session: Some(session),
    })
}

struct TunDevice {
    rx_buf: VecDeque<Vec<u8>>,
    session: Arc<wintun::Session>,
}

struct TunRxToken(Vec<u8>);
struct TunTxToken(Arc<wintun::Session>);

impl RxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl TxToken for TunTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        if let Ok(mut pkt) = self.0.allocate_send_packet(len as u16) {
            let result = f(pkt.bytes_mut());
            self.0.send_packet(pkt);
            result
        } else {
            let mut fallback = vec![0u8; len];
            f(&mut fallback)
        }
    }
}

impl Device for TunDevice {
    type RxToken<'a> = TunRxToken where Self: 'a;
    type TxToken<'a> = TunTxToken where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_buf.pop_front()?;
        Some((TunRxToken(pkt), TunTxToken(Arc::clone(&self.session))))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken(Arc::clone(&self.session)))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

type FlowKey = (Ipv4Addr, u16, Ipv4Addr, u16);

struct ActiveTcpBridge {
    flow: FlowKey,
    to_task: Option<mpsc::Sender<Vec<u8>>>,
    from_task: mpsc::Receiver<Vec<u8>>,
    pending_write: VecDeque<u8>,
    task_closed: bool,
    close_initiated: bool,
}

fn run_smoltcp_loop(
    session: Arc<wintun::Session>,
    incoming_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    stop_flag: Arc<AtomicBool>,
    poll_thread: Arc<OnceLock<std::thread::Thread>>,
    shared: EngineSharedState,
    phys_if_index: u32,
    rt_handle: tokio::runtime::Handle,
) {
    let _ = poll_thread.set(std::thread::current());

    let mut device = TunDevice {
        rx_buf: VecDeque::with_capacity(256),
        session: Arc::clone(&session),
    };

    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0xC001_2E20;
    let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(TUN_GATEWAY), 24));
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(TUN_GATEWAY)
        .ok();

    let mut sockets = SocketSet::new(vec![]);
    let mut bridges: HashMap<SocketHandle, ActiveTcpBridge> = HashMap::new();
    let mut known_flows: HashMap<FlowKey, SocketHandle> = HashMap::new();
    let resolver = Arc::new(ProcessResolver::new());
    let dns_cache = Arc::new(DnsCache::new());
    let self_pid = std::process::id();

    let mut tmp_buf = vec![0u8; 16384];
    let mut local_rx: VecDeque<Vec<u8>> = VecDeque::with_capacity(256);

    while !stop_flag.load(Ordering::Relaxed) {
        let mut had_activity = false;

        // 1. Drain incoming packets from Wintun reader thread via lock-free swap
        {
            let mut q = incoming_queue.lock();
            std::mem::swap(&mut *q, &mut local_rx);
        }
        while let Some(pkt) = local_rx.pop_front() {
            had_activity = true;
                if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
                    continue;
                }
                let ihl = ((pkt[0] & 0x0F) as usize) * 4;
                if pkt.len() < ihl {
                    continue;
                }
                let proto = pkt[9];
                let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
                let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

                if proto == 6 && pkt.len() >= ihl + 20 {
                    // TCP
                    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                    let flags = pkt[ihl + 13];
                    let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;

                    let flow = (src_ip, src_port, dst_ip, dst_port);
                    if is_syn && !known_flows.contains_key(&flow) {
                        let proc_info = resolver.resolve_tcp(src_ip, src_port);
                        if proc_info.pid == self_pid {
                            continue;
                        }

                        let rx_buf = tcp::SocketBuffer::new(vec![0u8; 16384]);
                        let tx_buf = tcp::SocketBuffer::new(vec![0u8; 16384]);
                        let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                        sock.set_nagle_enabled(false);
                        sock.set_timeout(Some(SmolDuration::from_secs(30)));
                        sock.set_keep_alive(Some(SmolDuration::from_secs(15)));
                        let listen_ep = IpListenEndpoint {
                            addr: Some(IpAddress::Ipv4(dst_ip)),
                            port: dst_port,
                        };
                        if sock.listen(listen_ep).is_ok() {
                            let handle = sockets.add(sock);
                            known_flows.insert(flow, handle);

                            let (to_task_tx, to_task_rx) = mpsc::channel::<Vec<u8>>(16);
                            let (from_task_tx, from_task_rx) = mpsc::channel::<Vec<u8>>(16);

                            bridges.insert(
                                handle,
                                ActiveTcpBridge {
                                    flow,
                                    to_task: Some(to_task_tx),
                                    from_task: from_task_rx,
                                    pending_write: VecDeque::new(),
                                    task_closed: false,
                                    close_initiated: false,
                                },
                            );

                            let task_shared = shared.clone();
                            let task_wake = Arc::clone(&poll_thread);
                            rt_handle.spawn(async move {
                                handle_tcp_connection(
                                    proc_info.name,
                                    proc_info.path,
                                    dst_ip,
                                    dst_port,
                                    to_task_rx,
                                    from_task_tx,
                                    task_shared,
                                    phys_if_index,
                                    task_wake,
                                )
                                .await;
                            });

                            // Immediately transition the newly created listening socket to SynReceived
                            // so concurrent SYNs for the same (dst_ip, dst_port) in this batch do not collide.
                            device.rx_buf.push_back(pkt);
                            let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);
                            continue;
                        }
                    }

                    device.rx_buf.push_back(pkt);
                } else if proto == 17 && pkt.len() >= ihl + 8 {
                    // UDP (DNS forwarding + optional QUIC blocking)
                    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);

                    if dst_port == 443 && shared.config.read().block_quic {
                        continue;
                    }

                    // Forward DNS (port 53): route proxied domains over TCP via proxy, Direct domains via fast direct UDP
                    if dst_port == 53 {
                        let payload = pkt[ihl + 8..].to_vec();
                        let dns_session = Arc::clone(&session);
                        let cache = Arc::clone(&dns_cache);
                        let qname = parse_dns_qname(&payload);
                        let (dns_target, maybe_proxy) = {
                            let cfg = shared.config.read();
                            let action = resolve_dns_proxy_action(&cfg, qname.as_deref());
                            let proxy = match action {
                                RuleAction::ActiveProxy => cfg.resolve_active_proxy().cloned(),
                                RuleAction::Proxy(id) => cfg.find_proxy(id).cloned(),
                                RuleAction::Direct | RuleAction::Block => None,
                            };
                            (cfg.dns_server.clone(), proxy)
                        };
                        rt_handle.spawn(async move {
                            forward_dns_query(
                                dns_session,
                                cache,
                                src_ip,
                                src_port,
                                dst_ip,
                                dst_port,
                                &dns_target,
                                maybe_proxy,
                                payload,
                                phys_if_index,
                            )
                            .await;
                        });
                    }
                }
        }

        // 2. Poll smoltcp stack
        if matches!(
            iface.poll(SmolInstant::now(), &mut device, &mut sockets),
            PollResult::SocketStateChanged
        ) {
            had_activity = true;
        }

        // 3. Pump data between smoltcp TCP sockets and Tokio tasks
        let mut wrote_to_smoltcp = false;
        let mut to_remove = Vec::new();
        for (&handle, bridge) in bridges.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(handle);

            // Read from smoltcp -> send to Tokio task with backpressure (no dropped chunks)
            if sock.can_recv() {
                let mut drop_tx = false;
                if let Some(ref tx) = bridge.to_task {
                    match tx.try_reserve() {
                        Ok(permit) => {
                            if let Ok(n) = sock.recv_slice(&mut tmp_buf) {
                                if n > 0 {
                                    had_activity = true;
                                    permit.send(tmp_buf[..n].to_vec());
                                }
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            drop_tx = true;
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {}
                    }
                }
                if drop_tx {
                    bridge.to_task = None;
                    sock.close();
                    wrote_to_smoltcp = true;
                }
            }

            // Read from Tokio task -> write to smoltcp
            while bridge.pending_write.len() < 16384 {
                match bridge.from_task.try_recv() {
                    Ok(chunk) => {
                        had_activity = true;
                        bridge.pending_write.extend(chunk);
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        bridge.task_closed = true;
                        break;
                    }
                }
            }

            while sock.can_send() && !bridge.pending_write.is_empty() {
                let (s1, _) = bridge.pending_write.as_slices();
                if s1.is_empty() {
                    break;
                }
                match sock.send_slice(s1) {
                    Ok(written) if written > 0 => {
                        had_activity = true;
                        wrote_to_smoltcp = true;
                        bridge.pending_write.drain(..written);
                    }
                    _ => break,
                }
            }

            if bridge.task_closed && bridge.pending_write.is_empty() && !bridge.close_initiated {
                if sock.state() == TcpState::SynReceived {
                    sock.abort();
                } else if sock.state() != TcpState::Closed && sock.state() != TcpState::TimeWait {
                    sock.close();
                }
                bridge.close_initiated = true;
                wrote_to_smoltcp = true;
            }

            if sock.state() == TcpState::CloseWait && !sock.can_recv() {
                bridge.to_task = None;
            }

            if matches!(sock.state(), TcpState::Closed | TcpState::TimeWait) {
                to_remove.push(handle);
            }
        }

        for handle in to_remove {
            if let Some(bridge) = bridges.remove(&handle) {
                known_flows.remove(&bridge.flow);
            }
            sockets.remove(handle);
        }

        // Flush newly queued smoltcp segments to Wintun immediately
        if wrote_to_smoltcp {
            let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);
        }

        if !had_activity {
            let max_wait = if bridges.is_empty() {
                Duration::from_millis(500)
            } else {
                Duration::from_millis(250)
            };
            let wait = iface
                .poll_delay(SmolInstant::now(), &sockets)
                .map(|d| Duration::from_micros(d.total_micros()).clamp(Duration::from_micros(500), max_wait))
                .unwrap_or(max_wait);
            std::thread::park_timeout(wait);
        }
    }
}

struct ActiveConnGuard<'a>(&'a AtomicU64);

impl<'a> ActiveConnGuard<'a> {
    fn new(counter: &'a AtomicU64) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for ActiveConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp_connection(
    process_name: String,
    process_path: String,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    mut from_client: mpsc::Receiver<Vec<u8>>,
    to_client: mpsc::Sender<Vec<u8>>,
    shared: EngineSharedState,
    phys_if_index: u32,
    wake: Arc<OnceLock<std::thread::Thread>>,
) {
    let _active_guard = ActiveConnGuard::new(&shared.stats.active_connections);

    // Wait briefly for the first payload chunk to sniff TLS SNI / HTTP Host
    let first_chunk = tokio::time::timeout(Duration::from_millis(150), from_client.recv())
        .await
        .ok()
        .flatten();

    let domain = first_chunk.as_deref().and_then(sniff_hostname);
    let target_label = match &domain {
        Some(d) => format!("{d}:{dst_port}"),
        None => format!("{dst_ip}:{dst_port}"),
    };

    let ctx = ConnectionContext {
        process_name: process_name.clone(),
        process_path,
        dst_ip,
        dst_port,
        domain: domain.clone(),
    };

    let (decision, maybe_proxy) = {
        let cfg = shared.config.read();
        let dec = evaluate_rules(&cfg, &ctx);
        let proxy = match dec.action {
            RuleAction::ActiveProxy => cfg.resolve_active_proxy().cloned(),
            RuleAction::Proxy(id) => cfg.find_proxy(id).cloned(),
            _ => None,
        };
        (dec, proxy)
    };

    let action_label = match (&decision.action, &maybe_proxy) {
        (RuleAction::Direct, _) => "Direct".to_string(),
        (RuleAction::Block, _) => "Block".to_string(),
        (RuleAction::ActiveProxy, Some(p)) => format!("{} ({})", p.name, p.protocol.label()),
        (RuleAction::ActiveProxy, None) => "Active Proxy (none)".to_string(),
        (RuleAction::Proxy(_), Some(p)) => format!("{} ({})", p.name, p.protocol.label()),
        (RuleAction::Proxy(_), None) => "Proxy (missing)".to_string(),
    };

    let is_proxied = matches!(decision.action, RuleAction::ActiveProxy | RuleAction::Proxy(_));
    let log_tx = Arc::new(AtomicU64::new(0));
    let log_rx = Arc::new(AtomicU64::new(0));
    let log_id = shared.push_log(ConnectionLog {
        id: 0,
        time: Local::now(),
        process_name,
        target: target_label,
        rule_name: decision.rule_name,
        action_label,
        status: "Connecting".to_string(),
        is_proxied,
        tx_bytes: Arc::clone(&log_tx),
        rx_bytes: Arc::clone(&log_rx),
    });

    let target_addr = match domain {
        Some(d) => TargetAddr::Domain(d, dst_port),
        None => TargetAddr::Ipv4(dst_ip, dst_port),
    };

    let stream_res = match decision.action {
        RuleAction::Block => {
            shared.update_log_status(log_id, "Blocked");
            return;
        }
        RuleAction::Direct => {
            connect_tcp_physical(
                SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)),
                Some(phys_if_index),
            )
            .await
        }
        RuleAction::ActiveProxy | RuleAction::Proxy(_) => match maybe_proxy {
            Some(proxy) => connect_via_proxy(&proxy, &target_addr, Some(phys_if_index)).await,
            None => Err(anyhow!("Selected proxy not found in config")),
        },
    };

    let mut outbound = match stream_res {
        Ok(s) => {
            shared.update_log_status(log_id, "Active");
            s
        }
        Err(e) => {
            warn!("Connection failed: {e:#}");
            shared.update_log_status(log_id, format!("Error: {e}"));
            return;
        }
    };

    if let Some(chunk) = first_chunk {
        if outbound.write_all(&chunk).await.is_err() {
            shared.update_log_status(log_id, "Closed");
            return;
        }
        let n = chunk.len() as u64;
        log_tx.fetch_add(n, Ordering::Relaxed);
        shared.stats.total_tx.fetch_add(n, Ordering::Relaxed);
    }

    let (mut out_read, mut out_write) = outbound.into_split();
    let mut read_buf = [0u8; 8192];
    let mut client_eof = false;

    loop {
        tokio::select! {
            client_data = from_client.recv(), if !client_eof => {
                match client_data {
                    Some(data) => {
                        if out_write.write_all(&data).await.is_err() {
                            break;
                        }
                        let n = data.len() as u64;
                        log_tx.fetch_add(n, Ordering::Relaxed);
                        shared.stats.total_tx.fetch_add(n, Ordering::Relaxed);
                    }
                    None => {
                        let _ = out_write.shutdown().await;
                        client_eof = true;
                    }
                }
            }
            server_res = out_read.read(&mut read_buf) => {
                match server_res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let chunk = read_buf[..n].to_vec();
                        if to_client.send(chunk).await.is_err() {
                            break;
                        }
                        if let Some(t) = wake.get() {
                            t.unpark();
                        }
                        let len = n as u64;
                        log_rx.fetch_add(len, Ordering::Relaxed);
                        shared.stats.total_rx.fetch_add(len, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    drop(to_client);
    if let Some(t) = wake.get() {
        t.unpark();
    }
    shared.update_log_status(log_id, "Closed");
}

struct DnsCache {
    entries: Mutex<HashMap<Vec<u8>, (Vec<u8>, Instant)>>,
}

impl DnsCache {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn get(&self, query: &[u8]) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        let key = &query[2..];
        let mut guard = self.entries.lock();
        let (reply, ts) = guard.get(key)?;
        if ts.elapsed() > DNS_CACHE_TTL {
            guard.remove(key);
            return None;
        }
        let mut out = reply.clone();
        out[0] = query[0];
        out[1] = query[1];
        Some(out)
    }

    fn put(&self, query: &[u8], reply: &[u8]) {
        if query.len() < 12 || reply.len() < 12 {
            return;
        }
        // Cache only NOERROR (rcode == 0) responses
        if (reply[3] & 0x0F) != 0 {
            return;
        }
        let mut guard = self.entries.lock();
        if guard.len() > DNS_CACHE_MAX_ENTRIES {
            guard.retain(|_, (_, ts)| ts.elapsed() <= DNS_CACHE_TTL);
            if guard.len() > DNS_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(query[2..].to_vec(), (reply.to_vec(), Instant::now()));
    }
}

async fn query_dns_over_proxy_tcp(
    proxy: &ProxyProfile,
    dns_target: SocketAddr,
    payload: &[u8],
    phys_if_index: u32,
) -> Result<Vec<u8>> {
    let target = match dns_target {
        SocketAddr::V4(v4) => TargetAddr::Ipv4(*v4.ip(), v4.port()),
        SocketAddr::V6(_) => return Err(anyhow!("IPv6 DNS target unsupported")),
    };
    tokio::time::timeout(Duration::from_millis(2500), async {
        let mut stream = connect_via_proxy(proxy, &target, Some(phys_if_index)).await?;
        let len_bytes = (payload.len() as u16).to_be_bytes();
        stream.write_all(&len_bytes).await?;
        stream.write_all(payload).await?;
        stream.flush().await?;

        let mut rlen_buf = [0u8; 2];
        stream.read_exact(&mut rlen_buf).await?;
        let rlen = u16::from_be_bytes(rlen_buf) as usize;
        if rlen == 0 || rlen > 4096 {
            return Err(anyhow!("Invalid DNS TCP reply length: {rlen}"));
        }
        let mut reply = vec![0u8; rlen];
        stream.read_exact(&mut reply).await?;
        Ok(reply)
    })
    .await
    .context("DNS over proxy TCP timed out")?
}

fn parse_dns_qname(packet: &[u8]) -> Option<String> {
    if packet.len() < 13 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut domain = String::new();
    while pos < packet.len() {
        let len = packet[pos] as usize;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || len > 63 || pos + 1 + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos + 1..pos + 1 + len]).ok()?;
        if !domain.is_empty() {
            domain.push('.');
        }
        domain.push_str(&label.to_ascii_lowercase());
        pos += 1 + len;
    }
    if domain.is_empty() {
        None
    } else {
        Some(domain)
    }
}

async fn query_udp_direct(
    target: SocketAddr,
    payload: Vec<u8>,
    phys_if_index: u32,
) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    bind_socket_to_physical_if(sock.as_raw_socket() as u64, phys_if_index)?;
    sock.send_to(&payload, target).await?;
    let mut buf = [0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
        .await
        .context("Direct UDP DNS timed out")??;
    Ok(buf[..n].to_vec())
}

#[allow(clippy::too_many_arguments)]
async fn forward_dns_query(
    session: Arc<wintun::Session>,
    cache: Arc<DnsCache>,
    client_ip: Ipv4Addr,
    client_port: u16,
    orig_dst_ip: Ipv4Addr,
    orig_dst_port: u16,
    dns_override: &str,
    maybe_proxy: Option<ProxyProfile>,
    payload: Vec<u8>,
    phys_if_index: u32,
) {
    let reply = if let Some(cached) = cache.get(&payload) {
        Ok(cached)
    } else {
        let target: SocketAddr = dns_override
            .parse()
            .unwrap_or_else(|_| SocketAddr::V4(SocketAddrV4::new(orig_dst_ip, orig_dst_port)));

        let res = match maybe_proxy {
            Some(ref proxy) => {
                match query_dns_over_proxy_tcp(proxy, target, &payload, phys_if_index).await {
                    Ok(r) => Ok(r),
                    Err(_) => query_udp_direct(target, payload.clone(), phys_if_index).await,
                }
            }
            None => query_udp_direct(target, payload.clone(), phys_if_index).await,
        };

        if let Ok(ref r) = res {
            cache.put(&payload, r);
        }
        res
    };

    if let Ok(reply_bytes) = reply {
        let pkt = build_ipv4_udp_packet(orig_dst_ip, orig_dst_port, client_ip, client_port, &reply_bytes);
        if let Ok(mut send_pkt) = session.allocate_send_packet(pkt.len() as u16) {
            send_pkt.bytes_mut().copy_from_slice(&pkt);
            session.send_packet(send_pkt);
        }
    }
}

fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];

    // IPv4 header
    pkt[0] = 0x45;
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&[0x00, 0x00]);
    pkt[6..8].copy_from_slice(&[0x40, 0x00]); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_csum = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[26..28].copy_from_slice(&[0x00, 0x00]); // checksum optional for IPv4 UDP
    pkt[28..].copy_from_slice(payload);

    pkt
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netif::TUN_IP;
    use std::cell::RefCell;
    use std::rc::Rc;

    struct MemDevice {
        rx: VecDeque<Vec<u8>>,
        tx: Rc<RefCell<Vec<Vec<u8>>>>,
    }

    struct MemRxToken(Vec<u8>);
    struct MemTxToken(Rc<RefCell<Vec<Vec<u8>>>>);

    impl RxToken for MemRxToken {
        fn consume<R, F>(self, f: F) -> R
        where
            F: FnOnce(&[u8]) -> R,
        {
            f(&self.0)
        }
    }

    impl TxToken for MemTxToken {
        fn consume<R, F>(self, len: usize, f: F) -> R
        where
            F: FnOnce(&mut [u8]) -> R,
        {
            let mut buf = vec![0u8; len];
            let res = f(&mut buf);
            self.0.borrow_mut().push(buf);
            res
        }
    }

    impl Device for MemDevice {
        type RxToken<'a> = MemRxToken where Self: 'a;
        type TxToken<'a> = MemTxToken where Self: 'a;

        fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
            let pkt = self.rx.pop_front()?;
            Some((MemRxToken(pkt), MemTxToken(Rc::clone(&self.tx))))
        }

        fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
            Some(MemTxToken(Rc::clone(&self.tx)))
        }

        fn capabilities(&self) -> DeviceCapabilities {
            let mut caps = DeviceCapabilities::default();
            caps.medium = Medium::Ip;
            caps.max_transmission_unit = 1500;
            caps
        }
    }

    fn tcp_checksum(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, tcp_seg: &[u8]) -> u16 {
        let mut pseudo = Vec::with_capacity(12 + tcp_seg.len());
        pseudo.extend_from_slice(&src_ip.octets());
        pseudo.extend_from_slice(&dst_ip.octets());
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(tcp_seg.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(tcp_seg);
        internet_checksum(&pseudo)
    }

    fn build_ipv4_tcp_packet(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = (40 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];

        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[6..8].copy_from_slice(&[0x40, 0x00]);
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src_ip.octets());
        pkt[16..20].copy_from_slice(&dst_ip.octets());
        let ip_csum = internet_checksum(&pkt[0..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50; // data offset = 5 (20 bytes)
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);

        let tcp_csum = tcp_checksum(src_ip, dst_ip, &pkt[20..]);
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    #[test]
    fn smoltcp_completes_tcp_handshake_and_transfers_data() {
        let tx_out = Rc::new(RefCell::new(Vec::new()));
        let mut device = MemDevice {
            rx: VecDeque::new(),
            tx: Rc::clone(&tx_out),
        };

        let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
        iface_cfg.random_seed = 0xC001_2E20;
        let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(TUN_GATEWAY), 24));
        });
        iface.routes_mut().add_default_ipv4_route(TUN_GATEWAY).ok();

        let client_ip = TUN_IP;
        let client_port = 50000u16;
        let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
        let dst_port = 443u16;

        let mut sockets = SocketSet::new(vec![]);
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 4096]),
            tcp::SocketBuffer::new(vec![0u8; 4096]),
        );
        sock.listen(IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(dst_ip)),
            port: dst_port,
        })
        .unwrap();
        let handle = sockets.add(sock);

        // 1. Feed SYN
        let client_isn = 1000u32;
        let syn = build_ipv4_tcp_packet(
            client_ip,
            client_port,
            dst_ip,
            dst_port,
            client_isn,
            0,
            0x02,
            &[],
        );
        device.rx.push_back(syn);
        let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);

        // Verify SYN-ACK emitted back to 10.77.0.1:50000
        let syn_ack = tx_out
            .borrow()
            .iter()
            .find(|p| p.len() >= 40 && p[9] == 6 && (p[33] & 0x12) == 0x12)
            .cloned()
            .expect("Expected SYN-ACK packet from smoltcp");
        assert_eq!(Ipv4Addr::new(syn_ack[12], syn_ack[13], syn_ack[14], syn_ack[15]), dst_ip);
        assert_eq!(Ipv4Addr::new(syn_ack[16], syn_ack[17], syn_ack[18], syn_ack[19]), client_ip);
        assert_eq!(u16::from_be_bytes([syn_ack[20], syn_ack[21]]), dst_port);
        assert_eq!(u16::from_be_bytes([syn_ack[22], syn_ack[23]]), client_port);

        let server_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

        // 2. Feed ACK + HTTP payload
        let req_payload = b"GET / HTTP/1.1\r\nHost: 2ip.ru\r\n\r\n";
        let ack_data = build_ipv4_tcp_packet(
            client_ip,
            client_port,
            dst_ip,
            dst_port,
            client_isn + 1,
            server_isn + 1,
            0x18,
            req_payload,
        );
        device.rx.push_back(ack_data);
        let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);

        let mut recv_buf = [0u8; 256];
        let n = sockets.get_mut::<tcp::Socket>(handle).recv_slice(&mut recv_buf).unwrap();
        assert_eq!(&recv_buf[..n], req_payload);
        assert_eq!(sniff_hostname(&recv_buf[..n]).as_deref(), Some("2ip.ru"));

        // 3. Send server response back to client
        tx_out.borrow_mut().clear();
        let resp_payload = b"HTTP/1.1 200 OK";
        sockets
            .get_mut::<tcp::Socket>(handle)
            .send_slice(resp_payload)
            .unwrap();
        let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);

        let has_resp = tx_out.borrow().iter().any(|p| {
            p.len() > 40
                && Ipv4Addr::new(p[16], p[17], p[18], p[19]) == client_ip
                && u16::from_be_bytes([p[22], p[23]]) == client_port
                && p[40..].windows(resp_payload.len()).any(|w| w == resp_payload)
        });
        assert!(has_resp, "Expected server payload packet addressed to client");
    }

    #[test]
    fn dns_cache_rewrites_transaction_id_and_skips_nxdomain() {
        let cache = DnsCache::new();
        // Query with TXID 0xAB, 0xCD and question bytes
        let q1 = vec![0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'a'];
        // NXDOMAIN (rcode = 3) must not be cached
        let nx_reply = vec![0xAB, 0xCD, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'a'];
        cache.put(&q1, &nx_reply);
        assert!(cache.get(&q1).is_none());

        // NOERROR (rcode = 0) should be cached and rewrite TXID on hit
        let ok_reply = vec![0xAB, 0xCD, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, b'a'];
        cache.put(&q1, &ok_reply);

        let q2 = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'a'];
        let hit = cache.get(&q2).expect("Expected DNS cache hit");
        assert_eq!(&hit[..2], &[0x12, 0x34]);
        assert_eq!(&hit[2..], &ok_reply[2..]);
    }

    #[test]
    fn parse_dns_qname_extracts_domain_and_rejects_malformed() {
        let mut pkt_yt = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        pkt_yt.extend_from_slice(&[3, b'W', b'W', b'W', 7, b'Y', b'o', b'u', b'T', b'u', b'b', b'e', 3, b'c', b'o', b'm', 0]);
        pkt_yt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_dns_qname(&pkt_yt).as_deref(), Some("www.youtube.com"));

        let mut pkt_2ip = vec![0x56, 0x78, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        pkt_2ip.extend_from_slice(&[3, b'2', b'i', b'p', 2, b'r', b'u', 0, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_dns_qname(&pkt_2ip).as_deref(), Some("2ip.ru"));

        assert_eq!(parse_dns_qname(&[]), None);
        assert_eq!(parse_dns_qname(&[0u8; 12]), None);
        // Truncated label
        let mut bad = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        bad.extend_from_slice(&[10, b'a', b'b']);
        assert_eq!(parse_dns_qname(&bad), None);
    }
}
