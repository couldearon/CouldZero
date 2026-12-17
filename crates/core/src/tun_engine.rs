use crate::config::{AppConfig, ProxyProfile, ProxyProtocol, RuleAction};
use crate::netif::{
    cleanup_tun_routes, configure_tun_interface, find_default_physical_interface, PhysicalInterface,
    TUN_ADAPTER_NAME, TUN_GATEWAY, TUN_IP,
};
use crate::process::ProcessResolver;
use crate::proxy::{
    bind_socket_to_physical_if, configure_udp_socket_buffers, connect_tcp_physical,
    connect_via_proxy, decode_socks5_udp_frame, is_loopback_proxy_host, Socks5UdpRelay, TargetAddr,
};
use crate::rules::{CompiledRules, ConnectionContext};
use crate::sni::{sniff_hostname_incremental, SniffResult, MAX_SNIFF_BYTES};
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Local};
use parking_lot::{Mutex, RwLock};
use smoltcp::iface::{Config as IfaceConfig, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint};
use std::collections::{HashMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::windows::io::AsRawSocket;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, Semaphore};
use tracing::{info, warn};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho2Ex, ICMP_ECHO_REPLY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_ABOVE_NORMAL,
};

const WINTUN_RING_CAPACITY: u32 = 0x80_0000; // 8 MiB per ring (16 MiB total) — eliminates burst drops
const WINTUN_FALLBACK_RING_CAPACITY: u32 = 0x20_0000; // 2 MiB fallback
const WINTUN_READ_BATCH: usize = 256;
const WINTUN_QUEUE_MAX: usize = 8192;

const SMOLTCP_TCP_RX_BUF: usize = 262_144; // 256 KiB (enables RFC 1323 TCP Window Scaling)
const SMOLTCP_TCP_TX_BUF: usize = 524_288; // 512 KiB
const BRIDGE_CHANNEL_CAP: usize = 64;
const BRIDGE_MAX_PENDING_BYTES: usize = 524_288;
const RELAY_READ_CHUNK: usize = 65_536; // 64 KiB socket read buffer

const MAX_LOG_ENTRIES: usize = 150;
const DNS_CACHE_TTL: Duration = Duration::from_secs(300);
const DNS_CACHE_MAX_ENTRIES: usize = 4096;
const IP_DOMAIN_TTL: Duration = Duration::from_secs(1800);
const IP_DOMAIN_MAX_ENTRIES: usize = 8192;

const PROXY_DNS_POOL_MAX_IDLE: usize = 4;
const PROXY_DNS_IDLE_TTL: Duration = Duration::from_secs(45);
const DIRECT_DNS_POOL_MAX_IDLE: usize = 8;

const UDP_SESSION_IDLE_TTL: Duration = Duration::from_secs(90);
const UDP_MAX_SESSIONS: usize = 512;
const UDP_CHANNEL_CAP: usize = 128;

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
    compiled_cache: Arc<RwLock<Option<Arc<CompiledRules>>>>,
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
            compiled_cache: Arc::new(RwLock::new(None)),
            next_log_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Returns a pre-compiled, zero-allocation ruleset synchronized automatically with `config`.
    pub fn compiled_rules(&self) -> Arc<CompiledRules> {
        let cfg = self.config.read();
        let fp = CompiledRules::fingerprint_config(&cfg);
        if let Some(ref cached) = *self.compiled_cache.read() {
            if cached.fingerprint() == fp {
                return Arc::clone(cached);
            }
        }
        let compiled = Arc::new(CompiledRules::compile_with_fingerprint(&cfg, fp));
        drop(cfg);
        *self.compiled_cache.write() = Some(Arc::clone(&compiled));
        compiled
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

struct PollWaker {
    thread: OnceLock<std::thread::Thread>,
    wake_pending: AtomicBool,
}

impl PollWaker {
    fn new() -> Self {
        Self {
            thread: OnceLock::new(),
            wake_pending: AtomicBool::new(false),
        }
    }

    fn register_current(&self) {
        let _ = self.thread.set(std::thread::current());
    }

    #[inline]
    fn notify(&self) {
        if !self.wake_pending.swap(true, Ordering::AcqRel) {
            if let Some(t) = self.thread.get() {
                t.unpark();
            }
        }
    }

    #[inline]
    fn force_unpark(&self) {
        self.wake_pending.store(true, Ordering::Release);
        if let Some(t) = self.thread.get() {
            t.unpark();
        }
    }

    #[inline]
    fn prepare_park(&self) {
        self.wake_pending.store(false, Ordering::SeqCst);
    }
}

pub struct EngineHandle {
    stop_flag: Arc<AtomicBool>,
    waker: Arc<PollWaker>,
    shared: EngineSharedState,
    worker_thread: Option<std::thread::JoinHandle<()>>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
    session: Option<Arc<wintun::Session>>,
}

impl EngineHandle {
    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        self.waker.force_unpark();
        if let Some(sess) = self.session.take() {
            let _ = sess.shutdown();
        }
        if let Some(h) = self.reader_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.worker_thread.take() {
            let _ = h.join();
        }
        *self.shared.physical_if_index.lock() = None;
        self.shared.running.store(false, Ordering::SeqCst);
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

fn elevate_packet_thread_priority() {
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
}

pub fn start_engine(
    shared: EngineSharedState,
    rt_handle: tokio::runtime::Handle,
) -> Result<EngineHandle> {
    let dll_path = find_wintun_dll()?;
    cleanup_tun_routes(TUN_ADAPTER_NAME);
    let phys = find_default_physical_interface()?;
    *shared.physical_if_index.lock() = Some(phys.if_index);
    info!(
        "Detected physical interface index: {} (ipv4: {:?})",
        phys.if_index, phys.ipv4
    );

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
            .or_else(|_| adapter.start_session(WINTUN_FALLBACK_RING_CAPACITY))
            .context("Failed to start Wintun session")?,
    );

    let stop_flag = Arc::new(AtomicBool::new(false));
    let waker = Arc::new(PollWaker::new());
    shared.running.store(true, Ordering::SeqCst);

    let rx_queue: Arc<Mutex<VecDeque<Vec<u8>>>> =
        Arc::new(Mutex::new(VecDeque::with_capacity(512)));

    // Dedicated blocking reader thread for Wintun
    let reader_session = Arc::clone(&session);
    let reader_queue = Arc::clone(&rx_queue);
    let reader_stop = Arc::clone(&stop_flag);
    let reader_wake = Arc::clone(&waker);
    let reader_thread = std::thread::Builder::new()
        .name("wintun-rx".into())
        .spawn(move || {
            elevate_packet_thread_priority();
            let mut batch: Vec<Vec<u8>> = Vec::with_capacity(WINTUN_READ_BATCH);
            while !reader_stop.load(Ordering::Relaxed) {
                match reader_session.receive_blocking() {
                    Ok(packet) => {
                        batch.push(packet.bytes().to_vec());
                        while batch.len() < WINTUN_READ_BATCH {
                            match reader_session.try_receive() {
                                Ok(Some(pkt)) => batch.push(pkt.bytes().to_vec()),
                                _ => break,
                            }
                        }
                        {
                            let mut q = reader_queue.lock();
                            for data in batch.drain(..) {
                                if q.len() < WINTUN_QUEUE_MAX {
                                    q.push_back(data);
                                }
                            }
                        }
                        reader_wake.notify();
                    }
                    Err(_) => {
                        if reader_stop.load(Ordering::Relaxed) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }
            }
        })?;

    // Main smoltcp + packet dispatch thread
    let worker_session = Arc::clone(&session);
    let worker_stop = Arc::clone(&stop_flag);
    let worker_shared = shared.clone();
    let worker_shared_cleanup = shared.clone();
    let worker_wake = Arc::clone(&waker);
    let worker_thread = std::thread::Builder::new()
        .name("smoltcp-loop".into())
        .spawn(move || {
            elevate_packet_thread_priority();
            let _adapter_keepalive = adapter;
            run_smoltcp_loop(
                worker_session,
                rx_queue,
                worker_stop,
                worker_wake,
                worker_shared,
                phys,
                rt_handle,
            );
            *worker_shared_cleanup.physical_if_index.lock() = None;
            worker_shared_cleanup.running.store(false, Ordering::SeqCst);
            cleanup_tun_routes(TUN_ADAPTER_NAME);
        })?;

    Ok(EngineHandle {
        stop_flag,
        waker,
        shared,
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

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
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
        // Incoming packets originate from local Windows kernel RAM: skip redundant RX software
        // checksum verification while always generating valid TX checksums back to Windows.
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
        caps.checksum.icmpv4 = Checksum::Tx;
        caps
    }
}

type FlowKey = (Ipv4Addr, u16, Ipv4Addr, u16);

struct ActiveTcpBridge {
    flow: FlowKey,
    to_task: Option<mpsc::Sender<Vec<u8>>>,
    from_task: mpsc::Receiver<Vec<u8>>,
    pending_chunks: VecDeque<(Vec<u8>, usize)>,
    pending_bytes: usize,
    task_closed: bool,
    close_initiated: bool,
    rx_stalled: Arc<AtomicBool>,
}

struct UdpOutboundPkt {
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: Vec<u8>,
    orig_hdr: [u8; 96],
    orig_hdr_len: usize,
    orig_ihl: usize,
}

#[inline]
fn is_ignored_non_unicast_dst(ip: Ipv4Addr) -> bool {
    ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip == TUN_IP
}

fn run_smoltcp_loop(
    session: Arc<wintun::Session>,
    incoming_queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    stop_flag: Arc<AtomicBool>,
    waker: Arc<PollWaker>,
    shared: EngineSharedState,
    phys: PhysicalInterface,
    rt_handle: tokio::runtime::Handle,
) {
    waker.register_current();

    let mut device = TunDevice {
        rx_buf: VecDeque::with_capacity(512),
        session: Arc::clone(&session),
    };

    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0xC001_2E20;
    let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(TUN_GATEWAY), 24));
    });
    iface.routes_mut().add_default_ipv4_route(TUN_GATEWAY).ok();

    let mut sockets = SocketSet::new(vec![]);
    let mut bridges: HashMap<SocketHandle, ActiveTcpBridge> = HashMap::new();
    let mut known_flows: HashMap<FlowKey, SocketHandle> = HashMap::new();
    let mut udp_sessions: HashMap<(Ipv4Addr, u16), mpsc::Sender<UdpOutboundPkt>> = HashMap::new();
    let mut last_udp_prune = Instant::now();

    let resolver = Arc::new(ProcessResolver::new());
    let dns_cache = Arc::new(DnsCache::new());
    let ip_domain_cache = Arc::new(IpDomainCache::new());
    let proxy_dns_breaker = Arc::new(ProxyDnsBreaker::new());
    let proxy_dns_pool = Arc::new(ProxyDnsPool::new());
    let direct_dns_pool = Arc::new(DirectUdpDnsPool::new());
    let inflight_dns = Arc::new(InFlightDns::new());
    let socks5_udp_breaker = Arc::new(Socks5UdpBreaker::new());
    let icmp_sem = Arc::new(Semaphore::new(16));
    let self_pid = std::process::id();

    let mut local_rx: VecDeque<Vec<u8>> = VecDeque::with_capacity(512);

    while !stop_flag.load(Ordering::Relaxed) {
        let mut had_activity = false;

        // 1. Drain incoming packets from Wintun reader thread via fast O(1) swap
        {
            let mut q = incoming_queue.lock();
            std::mem::swap(&mut *q, &mut local_rx);
        }

        let compiled = if !local_rx.is_empty() {
            Some(shared.compiled_rules())
        } else {
            None
        };

        while let Some(pkt) = local_rx.pop_front() {
            had_activity = true;
            if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
                continue;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                continue;
            }
            let proto = pkt[9];
            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);

            if proto == 6 && pkt.len() >= ihl + 20 {
                // TCP
                if is_ignored_non_unicast_dst(dst_ip) || dst_ip == TUN_GATEWAY {
                    continue;
                }
                let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                let flags = pkt[ihl + 13];
                let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;

                let flow = (src_ip, src_port, dst_ip, dst_port);
                if is_syn {
                    if let Some(&old_handle) = known_flows.get(&flow) {
                        let old_state = sockets.get::<tcp::Socket>(old_handle).state();
                        if matches!(
                            old_state,
                            TcpState::FinWait1
                                | TcpState::FinWait2
                                | TcpState::Closing
                                | TcpState::LastAck
                                | TcpState::TimeWait
                                | TcpState::Closed
                        ) {
                            sockets.get_mut::<tcp::Socket>(old_handle).abort();
                            if let Some(old_bridge) = bridges.remove(&old_handle) {
                                known_flows.remove(&old_bridge.flow);
                            }
                            sockets.remove(old_handle);
                        }
                    }
                }
                if is_syn && !known_flows.contains_key(&flow) {
                    let rx_buf = tcp::SocketBuffer::new(vec![0u8; SMOLTCP_TCP_RX_BUF]);
                    let tx_buf = tcp::SocketBuffer::new(vec![0u8; SMOLTCP_TCP_TX_BUF]);
                    let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                    sock.set_nagle_enabled(false);
                    sock.set_ack_delay(None);
                    sock.set_timeout(Some(SmolDuration::from_secs(300)));
                    sock.set_keep_alive(Some(SmolDuration::from_secs(60)));
                    let listen_ep = IpListenEndpoint {
                        addr: Some(IpAddress::Ipv4(dst_ip)),
                        port: dst_port,
                    };
                    if sock.listen(listen_ep).is_ok() {
                        let handle = sockets.add(sock);
                        known_flows.insert(flow, handle);

                        let (to_task_tx, to_task_rx) =
                            mpsc::channel::<Vec<u8>>(BRIDGE_CHANNEL_CAP);
                        let (from_task_tx, from_task_rx) =
                            mpsc::channel::<Vec<u8>>(BRIDGE_CHANNEL_CAP);
                        let rx_stalled = Arc::new(AtomicBool::new(false));

                        bridges.insert(
                            handle,
                            ActiveTcpBridge {
                                flow,
                                to_task: Some(to_task_tx),
                                from_task: from_task_rx,
                                pending_chunks: VecDeque::with_capacity(16),
                                pending_bytes: 0,
                                task_closed: false,
                                close_initiated: false,
                                rx_stalled: Arc::clone(&rx_stalled),
                            },
                        );

                        let task_shared = shared.clone();
                        let task_wake = Arc::clone(&waker);
                        let task_ip_domains = Arc::clone(&ip_domain_cache);
                        let task_resolver = Arc::clone(&resolver);
                        let phys_if_index = phys.if_index;
                        rt_handle.spawn(async move {
                            handle_tcp_connection(
                                task_resolver,
                                self_pid,
                                src_ip,
                                src_port,
                                dst_ip,
                                dst_port,
                                to_task_rx,
                                from_task_tx,
                                task_shared,
                                task_ip_domains,
                                rx_stalled,
                                phys_if_index,
                                task_wake,
                            )
                            .await;
                        });

                        // Transition listening socket immediately to SynReceived so concurrent SYNs
                        // to the same (dst_ip, dst_port) in this batch do not collide.
                        device.rx_buf.push_back(pkt);
                        let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);
                        continue;
                    }
                }

                device.rx_buf.push_back(pkt);
            } else if proto == 17 && pkt.len() >= ihl + 8 {
                // UDP
                let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                let compiled_ref = compiled.as_ref().expect("compiled rules present");

                // 2a. DNS (port 53) — ultra-fast cache + ECH/SVCB & AAAA guard + warm pooled proxy TCP
                if dst_port == 53 && !dst_ip.is_multicast() && !dst_ip.is_broadcast() {
                    let payload_slice = &pkt[ihl + 8..];
                    let qname = parse_dns_qname(payload_slice);
                    let qtype = parse_dns_qtype(payload_slice);
                    let action = compiled_ref.resolve_dns_action(qname.as_deref());

                    let maybe_proxy = match action {
                        RuleAction::Direct | RuleAction::Block => None,
                        RuleAction::ActiveProxy => {
                            let cfg = shared.config.read();
                            cfg.resolve_active_proxy().cloned()
                        }
                        RuleAction::Proxy(id) => {
                            let cfg = shared.config.read();
                            cfg.find_proxy(id).cloned()
                        }
                    }
                    .filter(|p| {
                        !qname
                            .as_ref()
                            .is_some_and(|dom| p.host.trim().eq_ignore_ascii_case(dom))
                    });

                    if matches!(action, RuleAction::Block) {
                        continue;
                    }

                    // Suppress AAAA for proxied domains (prevents IPv6 leak bypassing IPv4 TUN)
                    // and suppress HTTPS/SVCB (QTYPE 65/64) when QUIC blocking or domain routing is active
                    // so ECH (`cloudflare-ech.com`) never hides real SNI from split-tunneling rules.
                    let suppress_qtype = (qtype == Some(28) && maybe_proxy.is_some())
                        || (matches!(qtype, Some(64 | 65))
                            && (compiled_ref.block_quic
                                || compiled_ref.has_domain_rules
                                || maybe_proxy.is_some()));

                    if suppress_qtype {
                        if let Some(reply_bytes) = build_dns_empty_noerror(payload_slice) {
                            send_ipv4_udp_to_wintun(
                                &session,
                                dst_ip,
                                dst_port,
                                src_ip,
                                src_port,
                                &reply_bytes,
                            );
                            continue;
                        }
                    }

                    // Synchronous zero-spawn DNS cache hit
                    if let Some(cached_reply) = dns_cache.get(payload_slice) {
                        if let Some(ref dom) = qname {
                            for ip in parse_dns_a_records(&cached_reply) {
                                ip_domain_cache.record(ip, dom);
                            }
                        }
                        send_ipv4_udp_to_wintun(
                            &session,
                            dst_ip,
                            dst_port,
                            src_ip,
                            src_port,
                            &cached_reply,
                        );
                        continue;
                    }

                    let payload = payload_slice.to_vec();
                    let dns_session = Arc::clone(&session);
                    let cache = Arc::clone(&dns_cache);
                    let ip_domains = Arc::clone(&ip_domain_cache);
                    let breaker = Arc::clone(&proxy_dns_breaker);
                    let tcp_pool = Arc::clone(&proxy_dns_pool);
                    let udp_pool = Arc::clone(&direct_dns_pool);
                    let inflight = Arc::clone(&inflight_dns);
                    let dns_target = compiled_ref.dns_server.clone();
                    let phys_if_index = phys.if_index;

                    rt_handle.spawn(async move {
                        forward_dns_query(
                            dns_session,
                            cache,
                            ip_domains,
                            breaker,
                            tcp_pool,
                            udp_pool,
                            inflight,
                            qname,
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
                    continue;
                }

                // Ignore multicast/broadcast/link-local/NetBIOS noise
                if is_ignored_non_unicast_dst(dst_ip)
                    || dst_ip == TUN_GATEWAY
                    || dst_ip.octets()[3] == 255
                {
                    continue;
                }

                // 2b. Instant QUIC block (UDP:443) -> immediate browser fallback to TCP:443
                if dst_port == 443 && compiled_ref.block_quic {
                    send_icmp_port_unreachable(&session, &pkt, ihl);
                    continue;
                }

                // 2c. Full-Cone UDP NAT + SOCKS5 UDP ASSOCIATE forwarding
                if last_udp_prune.elapsed() >= Duration::from_secs(15) {
                    udp_sessions.retain(|_, tx| !tx.is_closed());
                    last_udp_prune = Instant::now();
                }

                let mut orig_hdr = [0u8; 96];
                let orig_hdr_len = pkt.len().min(ihl + 8).min(96);
                orig_hdr[..orig_hdr_len].copy_from_slice(&pkt[..orig_hdr_len]);
                let out_pkt = UdpOutboundPkt {
                    dst_ip,
                    dst_port,
                    payload: pkt[ihl + 8..].to_vec(),
                    orig_hdr,
                    orig_hdr_len,
                    orig_ihl: ihl,
                };

                let session_key = (src_ip, src_port);
                let mut sent = false;
                if let Some(tx) = udp_sessions.get(&session_key) {
                    match tx.try_send(out_pkt) {
                        Ok(()) => sent = true,
                        Err(mpsc::error::TrySendError::Full(_)) => sent = true,
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            udp_sessions.remove(&session_key);
                        }
                    }
                }

                if !sent {
                    if udp_sessions.len() >= UDP_MAX_SESSIONS {
                        udp_sessions.retain(|_, tx| !tx.is_closed());
                        if udp_sessions.len() >= UDP_MAX_SESSIONS {
                            continue;
                        }
                    }
                    let mut orig_hdr2 = [0u8; 96];
                    orig_hdr2[..orig_hdr_len].copy_from_slice(&pkt[..orig_hdr_len]);
                    let first_pkt = UdpOutboundPkt {
                        dst_ip,
                        dst_port,
                        payload: pkt[ihl + 8..].to_vec(),
                        orig_hdr: orig_hdr2,
                        orig_hdr_len,
                        orig_ihl: ihl,
                    };
                    let (tx, rx) = mpsc::channel::<UdpOutboundPkt>(UDP_CHANNEL_CAP);
                    let _ = tx.try_send(first_pkt);
                    udp_sessions.insert(session_key, tx);

                    let udp_session_wintun = Arc::clone(&session);
                    let udp_shared = shared.clone();
                    let udp_resolver = Arc::clone(&resolver);
                    let udp_ip_domains = Arc::clone(&ip_domain_cache);
                    let udp_breaker = Arc::clone(&socks5_udp_breaker);
                    let phys_if_index = phys.if_index;
                    rt_handle.spawn(async move {
                        run_udp_nat_session(
                            udp_session_wintun,
                            udp_shared,
                            udp_resolver,
                            udp_ip_domains,
                            udp_breaker,
                            self_pid,
                            src_ip,
                            src_port,
                            phys_if_index,
                            rx,
                        )
                        .await;
                    });
                }
            } else if proto == 1 && pkt.len() >= ihl + 8 {
                // ICMPv4 Echo Request (`ping`)
                let icmp_type = pkt[ihl];
                let icmp_code = pkt[ihl + 1];
                if icmp_type == 8 && icmp_code == 0 && !is_ignored_non_unicast_dst(dst_ip) {
                    if dst_ip == TUN_GATEWAY {
                        send_synthetic_icmp_echo_reply(&session, src_ip, dst_ip, &pkt[ihl..], 64);
                        continue;
                    }
                    let compiled_ref = compiled.as_ref().expect("compiled rules present");
                    let ctx = ConnectionContext {
                        process_name: "icmp".to_string(),
                        process_path: String::new(),
                        dst_ip,
                        dst_port: 0,
                        domain: ip_domain_cache.get(dst_ip),
                    };
                    let dec = compiled_ref.evaluate(&ctx);
                    match dec.action {
                        RuleAction::Block => {}
                        RuleAction::ActiveProxy | RuleAction::Proxy(_) => {
                            // Zero-leak reachability reply for proxied destinations
                            send_synthetic_icmp_echo_reply(
                                &session,
                                src_ip,
                                dst_ip,
                                &pkt[ihl..],
                                56,
                            );
                        }
                        RuleAction::Direct => {
                            if let Ok(permit) = Arc::clone(&icmp_sem).try_acquire_owned() {
                                let icmp_bytes = pkt[ihl..].to_vec();
                                let icmp_sess = Arc::clone(&session);
                                let phys_ip = phys.ipv4;
                                rt_handle.spawn_blocking(move || {
                                    let _permit = permit;
                                    forward_direct_icmp_echo(
                                        &icmp_sess,
                                        src_ip,
                                        dst_ip,
                                        phys_ip,
                                        &icmp_bytes,
                                    );
                                });
                            }
                        }
                    }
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

        // 3. Pump data between smoltcp TCP sockets and Tokio tasks (zero-copy chunk cursor)
        let mut need_flush_poll = false;
        let mut to_remove = Vec::new();
        for (&handle, bridge) in bridges.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(handle);

            // Read from smoltcp -> send to Tokio task with backpressure (draining wrapped ring slices)
            while sock.can_recv() {
                let mut drop_tx = false;
                let mut stalled = false;
                let mut sent_any = false;
                if let Some(ref tx) = bridge.to_task {
                    match tx.try_reserve() {
                        Ok(permit) => {
                            bridge.rx_stalled.store(false, Ordering::Release);
                            if let Ok(Some(chunk)) = sock.recv(|slice| {
                                if slice.is_empty() {
                                    (0, None)
                                } else {
                                    (slice.len(), Some(slice.to_vec()))
                                }
                            }) {
                                had_activity = true;
                                need_flush_poll = true; // emit window update ACK immediately
                                sent_any = true;
                                permit.send(chunk);
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            drop_tx = true;
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            bridge.rx_stalled.store(true, Ordering::Release);
                            stalled = true;
                        }
                    }
                } else {
                    break;
                }
                if drop_tx {
                    bridge.to_task = None;
                    sock.close();
                    need_flush_poll = true;
                    break;
                }
                if stalled || !sent_any {
                    break;
                }
            }

            // Read from Tokio task -> zero-copy cursor queue
            while bridge.pending_bytes < BRIDGE_MAX_PENDING_BYTES {
                match bridge.from_task.try_recv() {
                    Ok(chunk) => {
                        if !chunk.is_empty() {
                            had_activity = true;
                            bridge.pending_bytes += chunk.len();
                            bridge.pending_chunks.push_back((chunk, 0));
                        }
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        bridge.task_closed = true;
                        break;
                    }
                }
            }

            while sock.can_send() {
                let Some((chunk, offset)) = bridge.pending_chunks.front_mut() else {
                    break;
                };
                match sock.send_slice(&chunk[*offset..]) {
                    Ok(written) if written > 0 => {
                        had_activity = true;
                        need_flush_poll = true;
                        *offset += written;
                        bridge.pending_bytes = bridge.pending_bytes.saturating_sub(written);
                        if *offset >= chunk.len() {
                            bridge.pending_chunks.pop_front();
                        }
                    }
                    _ => break,
                }
            }

            if bridge.task_closed && bridge.pending_chunks.is_empty() && !bridge.close_initiated {
                if sock.state() == TcpState::SynReceived {
                    sock.abort();
                } else if sock.state() != TcpState::Closed && sock.state() != TcpState::TimeWait {
                    sock.close();
                }
                bridge.close_initiated = true;
                need_flush_poll = true;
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

        // Flush newly queued smoltcp segments & immediate window-update ACKs to Wintun
        if need_flush_poll {
            let _ = iface.poll(SmolInstant::now(), &mut device, &mut sockets);
        }

        if !had_activity {
            waker.prepare_park();
            if !incoming_queue.lock().is_empty() {
                continue;
            }
            let max_wait = if bridges.is_empty() {
                Duration::from_millis(500)
            } else {
                Duration::from_millis(100)
            };
            let wait = iface
                .poll_delay(SmolInstant::now(), &sockets)
                .map(|d| {
                    Duration::from_micros(d.total_micros())
                        .clamp(Duration::from_micros(100), max_wait)
                })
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

fn is_ech_outer_sni(host: &str) -> bool {
    host == "cloudflare-ech.com" || host.ends_with(".cloudflare-ech.com")
}

fn is_likely_web_port(port: u16) -> bool {
    matches!(
        port,
        80 | 443 | 8080 | 8443 | 2052 | 2053 | 2082 | 2083 | 2086 | 2087 | 2095 | 2096
    )
}

#[allow(clippy::too_many_arguments)]
async fn handle_tcp_connection(
    resolver: Arc<ProcessResolver>,
    self_pid: u32,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    mut from_client: mpsc::Receiver<Vec<u8>>,
    to_client: mpsc::Sender<Vec<u8>>,
    shared: EngineSharedState,
    ip_domain_cache: Arc<IpDomainCache>,
    rx_stalled: Arc<AtomicBool>,
    phys_if_index: u32,
    waker: Arc<PollWaker>,
) {
    let proc_info = resolver.resolve_tcp(src_ip, src_port);
    if proc_info.pid == self_pid {
        return;
    }

    let _active_guard = ActiveConnGuard::new(&shared.stats.active_connections);
    let cached_domain = ip_domain_cache.get(dst_ip);
    let web_port = is_likely_web_port(dst_port);

    // Smart initial sniff window:
    // - Non-web ports (SSH, FTP, SMTP, game servers): 15ms max so server-speaks-first protocols never lag.
    // - Web ports with cached DNS domain: 60ms (captures normal <1ms ClientHello SNI, and fast-starts idle browser preconnects 25x faster!).
    // - Web ports without cached DNS domain: 600ms for preconnects, then 60ms once first segment arrives.
    let first_byte_wait = if !web_port {
        Duration::from_millis(15)
    } else if cached_domain.is_some() {
        Duration::from_millis(60)
    } else {
        Duration::from_millis(600)
    };
    let mut deadline = tokio::time::Instant::now() + first_byte_wait;
    let mut initial_buf: Vec<u8> = Vec::new();
    let mut client_eof = false;
    let mut sniffed: Option<String> = None;

    loop {
        match tokio::time::timeout_at(deadline, from_client.recv()).await {
            Ok(Some(chunk)) => {
                if rx_stalled.swap(false, Ordering::AcqRel) {
                    waker.notify();
                }
                if initial_buf.is_empty() {
                    initial_buf = chunk;
                    deadline = tokio::time::Instant::now() + Duration::from_millis(60);
                } else {
                    initial_buf.extend_from_slice(&chunk);
                }
                match sniff_hostname_incremental(&initial_buf) {
                    SniffResult::Found(host) => {
                        sniffed = Some(host);
                        break;
                    }
                    SniffResult::NotFound => break,
                    SniffResult::NeedMore => {
                        if initial_buf.len() >= MAX_SNIFF_BYTES {
                            break;
                        }
                    }
                }
            }
            Ok(None) => {
                if initial_buf.is_empty() {
                    return;
                }
                client_eof = true;
                break;
            }
            Err(_) => break,
        }
    }

    let domain = match sniffed {
        Some(ref h) if !is_ech_outer_sni(h) => Some(h.clone()),
        _ => cached_domain.or_else(|| ip_domain_cache.get(dst_ip)).or(sniffed),
    };
    let target_label = match &domain {
        Some(d) => format!("{d}:{dst_port}"),
        None => format!("{dst_ip}:{dst_port}"),
    };

    let compiled = shared.compiled_rules();
    let ctx = ConnectionContext {
        process_name: proc_info.name.clone(),
        process_path: proc_info.path,
        dst_ip,
        dst_port,
        domain: domain.clone(),
    };
    let mut decision = compiled.evaluate(&ctx);

    let mut maybe_proxy = match decision.action {
        RuleAction::ActiveProxy => shared.config.read().resolve_active_proxy().cloned(),
        RuleAction::Proxy(id) => shared.config.read().find_proxy(id).cloned(),
        RuleAction::Direct | RuleAction::Block => None,
    };

    // Automatic loop protection when routing through a local proxy (e.g. 127.0.0.1:10808 Xray/Sing-box/SSH)
    if let Some(ref p) = maybe_proxy {
        if proc_info.pid != 0
            && is_loopback_proxy_host(&p.host)
            && resolver.find_listening_tcp_pid(p.port) == Some(proc_info.pid)
        {
            decision.action = RuleAction::Direct;
            decision.rule_name = "Local Proxy Bypass".to_string();
            maybe_proxy = None;
        }
    }

    let action_label = format_action_label(&decision.action, maybe_proxy.as_ref());
    let is_proxied = matches!(decision.action, RuleAction::ActiveProxy | RuleAction::Proxy(_));
    let log_tx = Arc::new(AtomicU64::new(0));
    let log_rx = Arc::new(AtomicU64::new(0));
    let log_id = shared.push_log(ConnectionLog {
        id: 0,
        time: Local::now(),
        process_name: proc_info.name,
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

    if !initial_buf.is_empty() {
        if outbound.write_all(&initial_buf).await.is_err() {
            shared.update_log_status(log_id, "Closed");
            return;
        }
        let n = initial_buf.len() as u64;
        log_tx.fetch_add(n, Ordering::Relaxed);
        shared.stats.total_tx.fetch_add(n, Ordering::Relaxed);
    }

    // True full-duplex concurrent relay (zero cross-direction head-of-line blocking)
    let (mut out_read, mut out_write) = outbound.into_split();
    let abort_notify = Arc::new(tokio::sync::Notify::new());
    let abort_up = Arc::clone(&abort_notify);
    let abort_down = Arc::clone(&abort_notify);

    let up_stats = Arc::clone(&shared.stats);
    let up_log_tx = Arc::clone(&log_tx);
    let up_waker = Arc::clone(&waker);
    let upload_fut = async move {
        if client_eof {
            let _ = out_write.shutdown().await;
            return;
        }
        let mut coalesce_buf = Vec::new();
        loop {
            let chunk_opt = tokio::select! {
                biased;
                _ = abort_up.notified() => break,
                res = from_client.recv() => res,
            };
            match chunk_opt {
                Some(first) => {
                    // Coalesce immediately available chunks into a single write syscall
                    let mut write_err = false;
                    if let Ok(second) = from_client.try_recv() {
                        coalesce_buf.clear();
                        coalesce_buf.extend_from_slice(&first);
                        coalesce_buf.extend_from_slice(&second);
                        while coalesce_buf.len() < 131_072 {
                            match from_client.try_recv() {
                                Ok(more) => coalesce_buf.extend_from_slice(&more),
                                Err(_) => break,
                            }
                        }
                        if rx_stalled.swap(false, Ordering::AcqRel) {
                            up_waker.notify();
                        }
                        let n = coalesce_buf.len() as u64;
                        if out_write.write_all(&coalesce_buf).await.is_err() {
                            write_err = true;
                        } else {
                            up_log_tx.fetch_add(n, Ordering::Relaxed);
                            up_stats.total_tx.fetch_add(n, Ordering::Relaxed);
                        }
                    } else {
                        if rx_stalled.swap(false, Ordering::AcqRel) {
                            up_waker.notify();
                        }
                        let n = first.len() as u64;
                        if out_write.write_all(&first).await.is_err() {
                            write_err = true;
                        } else {
                            up_log_tx.fetch_add(n, Ordering::Relaxed);
                            up_stats.total_tx.fetch_add(n, Ordering::Relaxed);
                        }
                    }
                    if write_err {
                        abort_up.notify_waiters();
                        break;
                    }
                }
                None => {
                    let _ = out_write.shutdown().await;
                    break;
                }
            }
        }
    };

    let down_stats = Arc::clone(&shared.stats);
    let down_log_rx = Arc::clone(&log_rx);
    let down_waker = Arc::clone(&waker);
    let download_fut = async move {
        let mut read_buf = vec![0u8; RELAY_READ_CHUNK];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = abort_down.notified() => break,
                res = out_read.read(&mut read_buf) => res,
            };
            match read_res {
                Ok(0) => {
                    // Server sent FIN: drop to_client immediately so smoltcp sends FIN to client,
                    // and wake upload half if client stays half-open after a brief drain window.
                    drop(to_client);
                    down_waker.notify();
                    let abort_after_fin = Arc::clone(&abort_down);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        abort_after_fin.notify_waiters();
                    });
                    return;
                }
                Err(_) => {
                    abort_down.notify_waiters();
                    break;
                }
                Ok(n) => {
                    let chunk = read_buf[..n].to_vec();
                    if to_client.send(chunk).await.is_err() {
                        abort_down.notify_waiters();
                        break;
                    }
                    down_waker.notify();
                    let len = n as u64;
                    down_log_rx.fetch_add(len, Ordering::Relaxed);
                    down_stats.total_rx.fetch_add(len, Ordering::Relaxed);
                }
            }
        }
        drop(to_client);
        down_waker.notify();
    };

    tokio::join!(upload_fut, download_fut);
    waker.notify();
    shared.update_log_status(log_id, "Closed");
}

fn format_action_label(action: &RuleAction, maybe_proxy: Option<&ProxyProfile>) -> String {
    match (action, maybe_proxy) {
        (RuleAction::Direct, _) => "Direct".to_string(),
        (RuleAction::Block, _) => "Block".to_string(),
        (RuleAction::ActiveProxy, Some(p)) => format!("{} ({})", p.name, p.protocol.label()),
        (RuleAction::ActiveProxy, None) => "Active Proxy (none)".to_string(),
        (RuleAction::Proxy(_), Some(p)) => format!("{} ({})", p.name, p.protocol.label()),
        (RuleAction::Proxy(_), None) => "Proxy (missing)".to_string(),
    }
}

#[derive(Clone)]
enum UdpPeerRoute {
    Direct,
    Socks5(ProxyProfile, Option<String>),
    RejectIcmp,
}

struct Socks5UdpBreaker {
    disabled_proxies: RwLock<HashMap<(String, u16), Instant>>,
}

impl Socks5UdpBreaker {
    fn new() -> Self {
        Self {
            disabled_proxies: RwLock::new(HashMap::new()),
        }
    }

    fn is_supported(&self, host: &str, port: u16) -> bool {
        let key = (host.to_ascii_lowercase(), port);
        if let Some(&ts) = self.disabled_proxies.read().get(&key) {
            return ts.elapsed() >= Duration::from_secs(180);
        }
        true
    }

    fn record_unsupported(&self, host: &str, port: u16) {
        let key = (host.to_ascii_lowercase(), port);
        let mut guard = self.disabled_proxies.write();
        if guard.len() > 64 {
            guard.retain(|_, ts| ts.elapsed() < Duration::from_secs(180));
        }
        guard.insert(key, Instant::now());
    }

    fn record_supported(&self, host: &str, port: u16) {
        let key = (host.to_ascii_lowercase(), port);
        self.disabled_proxies.write().remove(&key);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_nat_session(
    session: Arc<wintun::Session>,
    shared: EngineSharedState,
    resolver: Arc<ProcessResolver>,
    ip_domain_cache: Arc<IpDomainCache>,
    socks5_breaker: Arc<Socks5UdpBreaker>,
    self_pid: u32,
    client_ip: Ipv4Addr,
    client_port: u16,
    phys_if_index: u32,
    mut rx: mpsc::Receiver<UdpOutboundPkt>,
) {
    let proc_info = resolver.resolve_udp(client_ip, client_port);
    if proc_info.pid == self_pid {
        return;
    }

    let mut route_cache: HashMap<(Ipv4Addr, u16), UdpPeerRoute> = HashMap::new();
    let mut cached_fp: u64 = 0;

    let mut direct_sock: Option<Arc<UdpSocket>> = None;
    let mut direct_reader: Option<tokio::task::JoinHandle<()>> = None;

    let mut socks5_relay: Option<(String, u16, Arc<Socks5UdpRelay>)> = None;
    let mut socks5_reader: Option<tokio::task::JoinHandle<()>> = None;

    let mut log_id: Option<u64> = None;
    let log_tx = Arc::new(AtomicU64::new(0));
    let log_rx = Arc::new(AtomicU64::new(0));

    while let Ok(Some(pkt)) = tokio::time::timeout(UDP_SESSION_IDLE_TTL, rx.recv()).await {
        let compiled = shared.compiled_rules();
        if compiled.fingerprint() != cached_fp {
            route_cache.clear();
            cached_fp = compiled.fingerprint();
        }

        let peer_key = (pkt.dst_ip, pkt.dst_port);
        let route = if let Some(r) = route_cache.get(&peer_key) {
            r.clone()
        } else {
            let domain = ip_domain_cache.get(pkt.dst_ip);
            let ctx = ConnectionContext {
                process_name: proc_info.name.clone(),
                process_path: proc_info.path.clone(),
                dst_ip: pkt.dst_ip,
                dst_port: pkt.dst_port,
                domain: domain.clone(),
            };
            let mut dec = compiled.evaluate(&ctx);
            let mut maybe_proxy = match dec.action {
                RuleAction::ActiveProxy => shared.config.read().resolve_active_proxy().cloned(),
                RuleAction::Proxy(id) => shared.config.read().find_proxy(id).cloned(),
                RuleAction::Direct | RuleAction::Block => None,
            };

            if let Some(ref p) = maybe_proxy {
                if proc_info.pid != 0
                    && is_loopback_proxy_host(&p.host)
                    && resolver.find_listening_tcp_pid(p.port) == Some(proc_info.pid)
                {
                    dec.action = RuleAction::Direct;
                    dec.rule_name = "Local Proxy Bypass".to_string();
                    maybe_proxy = None;
                }
            }

            let computed = match dec.action {
                RuleAction::Block => UdpPeerRoute::RejectIcmp,
                RuleAction::Direct => {
                    if log_id.is_none() {
                        let target_lbl = match &domain {
                            Some(d) => format!("UDP {d}:{}", pkt.dst_port),
                            None => format!("UDP {}:{}", pkt.dst_ip, pkt.dst_port),
                        };
                        log_id = Some(shared.push_log(ConnectionLog {
                            id: 0,
                            time: Local::now(),
                            process_name: proc_info.name.clone(),
                            target: target_lbl,
                            rule_name: dec.rule_name,
                            action_label: "Direct".to_string(),
                            status: "Active".to_string(),
                            is_proxied: false,
                            tx_bytes: Arc::clone(&log_tx),
                            rx_bytes: Arc::clone(&log_rx),
                        }));
                    }
                    UdpPeerRoute::Direct
                }
                RuleAction::ActiveProxy | RuleAction::Proxy(_) => match maybe_proxy {
                    Some(p)
                        if p.protocol == ProxyProtocol::Socks5
                            && socks5_breaker.is_supported(&p.host, p.port) =>
                    {
                        if log_id.is_none() {
                            let target_lbl = match &domain {
                                Some(d) => format!("UDP {d}:{}", pkt.dst_port),
                                None => format!("UDP {}:{}", pkt.dst_ip, pkt.dst_port),
                            };
                            let act_lbl = format!("{} (SOCKS5 UDP)", p.name);
                            log_id = Some(shared.push_log(ConnectionLog {
                                id: 0,
                                time: Local::now(),
                                process_name: proc_info.name.clone(),
                                target: target_lbl,
                                rule_name: dec.rule_name,
                                action_label: act_lbl,
                                status: "Active".to_string(),
                                is_proxied: true,
                                tx_bytes: Arc::clone(&log_tx),
                                rx_bytes: Arc::clone(&log_rx),
                            }));
                        }
                        UdpPeerRoute::Socks5(p, domain)
                    }
                    _ => UdpPeerRoute::RejectIcmp,
                },
            };
            if route_cache.len() > 256 {
                route_cache.clear();
            }
            route_cache.insert(peer_key, computed.clone());
            computed
        };

        match route {
            UdpPeerRoute::RejectIcmp => {
                send_icmp_port_unreachable(
                    &session,
                    &pkt.orig_hdr[..pkt.orig_hdr_len],
                    pkt.orig_ihl,
                );
            }
            UdpPeerRoute::Direct => {
                if direct_sock.is_none() {
                    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
                        let raw = sock.as_raw_socket();
                        configure_udp_socket_buffers(raw);
                        if bind_socket_to_physical_if(raw, phys_if_index).is_ok() {
                            let sock_arc = Arc::new(sock);
                            let reader_sock = Arc::clone(&sock_arc);
                            let reader_sess = Arc::clone(&session);
                            let reader_stats = Arc::clone(&shared.stats);
                            let reader_log_rx = Arc::clone(&log_rx);
                            direct_reader = Some(tokio::spawn(async move {
                                let mut buf = vec![0u8; 65536];
                                while let Ok((n, SocketAddr::V4(src_v4))) =
                                    reader_sock.recv_from(&mut buf).await
                                {
                                    send_ipv4_udp_to_wintun(
                                        &reader_sess,
                                        *src_v4.ip(),
                                        src_v4.port(),
                                        client_ip,
                                        client_port,
                                        &buf[..n],
                                    );
                                    let len = n as u64;
                                    reader_log_rx.fetch_add(len, Ordering::Relaxed);
                                    reader_stats.total_rx.fetch_add(len, Ordering::Relaxed);
                                }
                            }));
                            direct_sock = Some(sock_arc);
                        }
                    }
                }
                if let Some(ref sock) = direct_sock {
                    let dst = SocketAddr::V4(SocketAddrV4::new(pkt.dst_ip, pkt.dst_port));
                    if sock.send_to(&pkt.payload, dst).await.is_ok() {
                        let len = pkt.payload.len() as u64;
                        log_tx.fetch_add(len, Ordering::Relaxed);
                        shared.stats.total_tx.fetch_add(len, Ordering::Relaxed);
                    }
                }
            }
            UdpPeerRoute::Socks5(proxy, maybe_dom) => {
                let needs_connect = socks5_relay
                    .as_ref()
                    .is_none_or(|(h, p, _)| *h != proxy.host || *p != proxy.port);
                if needs_connect {
                    if let Some(h) = socks5_reader.take() {
                        h.abort();
                    }
                    socks5_relay = None;
                    match Socks5UdpRelay::connect(&proxy, Some(phys_if_index)).await {
                        Ok(relay) => {
                            socks5_breaker.record_supported(&proxy.host, proxy.port);
                            let relay_arc = Arc::new(relay);
                            let reader_udp = Arc::clone(&relay_arc.udp_socket);
                            let reader_sess = Arc::clone(&session);
                            let reader_stats = Arc::clone(&shared.stats);
                            let reader_log_rx = Arc::clone(&log_rx);
                            let fallback_src_ip = pkt.dst_ip;
                            socks5_reader = Some(tokio::spawn(async move {
                                let mut buf = vec![0u8; 65536];
                                while let Ok((n, _)) = reader_udp.recv_from(&mut buf).await {
                                    if let Some((src_v4, src_p, body)) =
                                        decode_socks5_udp_frame(&buf[..n])
                                    {
                                        let effective_ip = if src_v4.is_unspecified() {
                                            fallback_src_ip
                                        } else {
                                            src_v4
                                        };
                                        send_ipv4_udp_to_wintun(
                                            &reader_sess,
                                            effective_ip,
                                            src_p,
                                            client_ip,
                                            client_port,
                                            body,
                                        );
                                        let len = body.len() as u64;
                                        reader_log_rx.fetch_add(len, Ordering::Relaxed);
                                        reader_stats.total_rx.fetch_add(len, Ordering::Relaxed);
                                    }
                                }
                            }));
                            socks5_relay = Some((proxy.host.clone(), proxy.port, relay_arc));
                        }
                        Err(_) => {
                            socks5_breaker.record_unsupported(&proxy.host, proxy.port);
                            route_cache.insert(peer_key, UdpPeerRoute::RejectIcmp);
                            if let Some(id) = log_id {
                                shared.update_log_status(id, "UDP unsupported -> TCP fallback");
                            }
                            send_icmp_port_unreachable(
                                &session,
                                &pkt.orig_hdr[..pkt.orig_hdr_len],
                                pkt.orig_ihl,
                            );
                            continue;
                        }
                    }
                }

                if let Some((_, _, ref relay)) = socks5_relay {
                    let target = match maybe_dom {
                        Some(d) => TargetAddr::Domain(d, pkt.dst_port),
                        None => TargetAddr::Ipv4(pkt.dst_ip, pkt.dst_port),
                    };
                    if relay.send_datagram(&target, &pkt.payload).await.is_ok() {
                        let len = pkt.payload.len() as u64;
                        log_tx.fetch_add(len, Ordering::Relaxed);
                        shared.stats.total_tx.fetch_add(len, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    if let Some(h) = direct_reader {
        h.abort();
    }
    if let Some(h) = socks5_reader {
        h.abort();
    }
    if let Some(id) = log_id {
        shared.update_log_status(id, "Closed");
    }
}

type DnsCacheMap = HashMap<Vec<u8>, (Vec<u8>, Instant)>;

struct DnsCache {
    entries: RwLock<DnsCacheMap>,
}

impl DnsCache {
    fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    fn get(&self, query: &[u8]) -> Option<Vec<u8>> {
        if query.len() < 12 {
            return None;
        }
        let key = &query[2..];
        {
            let guard = self.entries.read();
            let (reply, ts) = guard.get(key)?;
            if ts.elapsed() <= DNS_CACHE_TTL {
                let mut out = reply.clone();
                out[0] = query[0];
                out[1] = query[1];
                return Some(out);
            }
        }
        self.entries.write().remove(key);
        None
    }

    fn put(&self, query: &[u8], reply: &[u8]) {
        if query.len() < 12 || reply.len() < 12 {
            return;
        }
        // Cache only NOERROR (rcode == 0) responses
        if (reply[3] & 0x0F) != 0 {
            return;
        }
        let mut guard = self.entries.write();
        if guard.len() > DNS_CACHE_MAX_ENTRIES {
            guard.retain(|_, (_, ts)| ts.elapsed() <= DNS_CACHE_TTL);
            if guard.len() > DNS_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(query[2..].to_vec(), (reply.to_vec(), Instant::now()));
    }
}

struct IpDomainCache {
    entries: RwLock<HashMap<Ipv4Addr, (String, Instant)>>,
}

impl IpDomainCache {
    fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    fn record(&self, ip: Ipv4Addr, domain: &str) {
        let mut guard = self.entries.write();
        if guard.len() >= IP_DOMAIN_MAX_ENTRIES {
            guard.retain(|_, (_, ts)| ts.elapsed() <= IP_DOMAIN_TTL);
            if guard.len() >= IP_DOMAIN_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(ip, (domain.to_string(), Instant::now()));
    }

    fn get(&self, ip: Ipv4Addr) -> Option<String> {
        {
            let guard = self.entries.read();
            if let Some((dom, ts)) = guard.get(&ip) {
                if ts.elapsed() <= IP_DOMAIN_TTL {
                    return Some(dom.clone());
                }
            } else {
                return None;
            }
        }
        let mut guard = self.entries.write();
        if let Some((_, ts)) = guard.get(&ip) {
            if ts.elapsed() > IP_DOMAIN_TTL {
                guard.remove(&ip);
            }
        }
        None
    }
}

struct ProxyDnsBreaker {
    epoch: Instant,
    consecutive_failures: AtomicU32,
    disabled_until_ms: AtomicU64,
    active_proxy_hash: AtomicU64,
}

impl ProxyDnsBreaker {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            consecutive_failures: AtomicU32::new(0),
            disabled_until_ms: AtomicU64::new(0),
            active_proxy_hash: AtomicU64::new(0),
        }
    }

    fn sync_proxy(&self, proxy: &ProxyProfile) {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        proxy.host.hash(&mut h);
        proxy.port.hash(&mut h);
        (proxy.protocol as u8).hash(&mut h);
        let fp = h.finish().max(1);
        let prev = self.active_proxy_hash.swap(fp, Ordering::Relaxed);
        if prev != 0 && prev != fp {
            self.record_success();
        }
    }

    fn should_try_proxy(&self) -> bool {
        let until = self.disabled_until_ms.load(Ordering::Relaxed);
        if until == 0 {
            return true;
        }
        (self.epoch.elapsed().as_millis() as u64) >= until
    }

    fn record_success(&self) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.disabled_until_ms.store(0, Ordering::Relaxed);
    }

    fn record_failure(&self) {
        let fails = self.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= 3 {
            let cooldown_ms = if fails >= 6 { 180_000 } else { 60_000 };
            let until = (self.epoch.elapsed().as_millis() as u64).saturating_add(cooldown_ms);
            self.disabled_until_ms.store(until, Ordering::Relaxed);
        }
    }
}

type ProxyDnsPoolKey = (String, u16, u8, SocketAddr);

/// Keeps warm RFC 7766 DNS-over-TCP connections through the active proxy so DNS lookups
/// complete in 1 single RTT (~40ms) instead of 5 RTTs (~500ms).
struct ProxyDnsPool {
    conns: Mutex<HashMap<ProxyDnsPoolKey, VecDeque<(TcpStream, Instant)>>>,
}

impl ProxyDnsPool {
    fn new() -> Self {
        Self {
            conns: Mutex::new(HashMap::new()),
        }
    }

    fn take(&self, key: &ProxyDnsPoolKey) -> Option<TcpStream> {
        let mut guard = self.conns.lock();
        let queue = guard.get_mut(key)?;
        while let Some((stream, ts)) = queue.pop_back() {
            if ts.elapsed() <= PROXY_DNS_IDLE_TTL {
                return Some(stream);
            }
        }
        None
    }

    fn put(&self, key: ProxyDnsPoolKey, stream: TcpStream) {
        let mut guard = self.conns.lock();
        if guard.len() > 16 {
            guard.clear();
        }
        let queue = guard.entry(key).or_default();
        while queue.len() >= PROXY_DNS_POOL_MAX_IDLE {
            queue.pop_front();
        }
        queue.push_back((stream, Instant::now()));
    }
}

struct DirectUdpDnsPool {
    sockets: Mutex<Vec<UdpSocket>>,
}

impl DirectUdpDnsPool {
    fn new() -> Self {
        Self {
            sockets: Mutex::new(Vec::with_capacity(DIRECT_DNS_POOL_MAX_IDLE)),
        }
    }

    async fn acquire(&self, phys_if_index: u32) -> Result<UdpSocket> {
        if let Some(sock) = self.sockets.lock().pop() {
            // Drain any stale late packet left in socket kernel buffer
            let mut drain_buf = [0u8; 64];
            while sock.try_recv_from(&mut drain_buf).is_ok() {}
            return Ok(sock);
        }
        let sock = UdpSocket::bind("0.0.0.0:0").await?;
        let raw = sock.as_raw_socket();
        configure_udp_socket_buffers(raw);
        bind_socket_to_physical_if(raw, phys_if_index)?;
        Ok(sock)
    }

    fn release(&self, sock: UdpSocket) {
        let mut guard = self.sockets.lock();
        if guard.len() < DIRECT_DNS_POOL_MAX_IDLE {
            guard.push(sock);
        }
    }
}

type InFlightDnsWatch = tokio::sync::watch::Receiver<Option<Option<Vec<u8>>>>;

struct InFlightDns {
    map: Mutex<HashMap<Vec<u8>, InFlightDnsWatch>>,
}

impl InFlightDns {
    fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
        }
    }
}

async fn send_dns_tcp_exchange(stream: &mut TcpStream, payload: &[u8]) -> Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(2 + payload.len());
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    stream.write_all(&frame).await?;
    stream.flush().await?;

    let mut rlen_buf = [0u8; 2];
    stream.read_exact(&mut rlen_buf).await?;
    let rlen = u16::from_be_bytes(rlen_buf) as usize;
    if !(12..=4096).contains(&rlen) {
        return Err(anyhow!("Invalid DNS TCP reply length: {rlen}"));
    }
    let mut reply = vec![0u8; rlen];
    stream.read_exact(&mut reply).await?;
    Ok(reply)
}

async fn query_dns_over_proxy_tcp(
    pool: &ProxyDnsPool,
    proxy: &ProxyProfile,
    dns_target: SocketAddr,
    payload: &[u8],
    phys_if_index: u32,
) -> Result<Vec<u8>> {
    let target = match dns_target {
        SocketAddr::V4(v4) => TargetAddr::Ipv4(*v4.ip(), v4.port()),
        SocketAddr::V6(_) => return Err(anyhow!("IPv6 DNS target unsupported")),
    };
    let pool_key = (
        proxy.host.to_ascii_lowercase(),
        proxy.port,
        proxy.protocol as u8,
        dns_target,
    );

    // 1. Fast path: reuse warm pooled TCP connection (1 single RTT!)
    if let Some(mut warm) = pool.take(&pool_key) {
        if let Ok(Ok(reply)) =
            tokio::time::timeout(Duration::from_millis(1000), send_dns_tcp_exchange(&mut warm, payload))
                .await
        {
            pool.put(pool_key, warm);
            return Ok(reply);
        }
    }

    // 2. Cold path: open new tunnel through proxy and pool it for subsequent queries
    let (stream, reply) = tokio::time::timeout(Duration::from_millis(1800), async {
        let mut s = connect_via_proxy(proxy, &target, Some(phys_if_index)).await?;
        let r = send_dns_tcp_exchange(&mut s, payload).await?;
        Ok::<_, anyhow::Error>((s, r))
    })
    .await
    .context("DNS over proxy TCP timed out")??;

    pool.put(pool_key, stream);
    Ok(reply)
}

fn skip_dns_name(packet: &[u8], pos: &mut usize) -> bool {
    let mut steps = 0usize;
    while steps < 128 {
        if *pos >= packet.len() {
            return false;
        }
        let len = packet[*pos];
        if len == 0 {
            *pos += 1;
            return true;
        }
        if (len & 0xC0) == 0xC0 {
            if *pos + 2 > packet.len() {
                return false;
            }
            *pos += 2;
            return true;
        }
        if (len & 0xC0) != 0 || len > 63 {
            return false;
        }
        *pos += 1 + (len as usize);
        if *pos > packet.len() {
            return false;
        }
        steps += 1;
    }
    false
}

fn parse_dns_a_records(packet: &[u8]) -> Vec<Ipv4Addr> {
    let mut addrs = Vec::new();
    if packet.len() < 12 || (packet[3] & 0x0F) != 0 {
        return addrs;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12usize;

    for _ in 0..qdcount {
        if !skip_dns_name(packet, &mut pos) || pos + 4 > packet.len() {
            return addrs;
        }
        pos += 4;
    }

    for _ in 0..ancount {
        if !skip_dns_name(packet, &mut pos) || pos + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > packet.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            addrs.push(Ipv4Addr::new(
                packet[pos],
                packet[pos + 1],
                packet[pos + 2],
                packet[pos + 3],
            ));
        }
        pos += rdlen;
    }
    addrs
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

fn parse_dns_qtype(packet: &[u8]) -> Option<u16> {
    if packet.len() < 13 || u16::from_be_bytes([packet[4], packet[5]]) == 0 {
        return None;
    }
    let mut pos = 12usize;
    if !skip_dns_name(packet, &mut pos) || pos + 4 > packet.len() {
        return None;
    }
    Some(u16::from_be_bytes([packet[pos], packet[pos + 1]]))
}

fn build_dns_empty_noerror(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 13 || u16::from_be_bytes([query[4], query[5]]) == 0 {
        return None;
    }
    let mut pos = 12usize;
    if !skip_dns_name(query, &mut pos) || pos + 4 > query.len() {
        return None;
    }
    let question_end = pos + 4;
    let mut resp = Vec::with_capacity(question_end);
    resp.extend_from_slice(&query[..12]);
    resp[2] = (query[2] & 0x79) | 0x80; // QR=1, preserve Opcode + RD
    resp[3] = 0x80; // RA=1, Z=0, RCODE=0 (NOERROR)
    resp[4..6].copy_from_slice(&1u16.to_be_bytes());
    resp[6..12].fill(0);
    resp.extend_from_slice(&query[12..question_end]);
    Some(resp)
}

async fn query_udp_direct_pooled(
    pool: &DirectUdpDnsPool,
    target: SocketAddr,
    payload: &[u8],
    phys_if_index: u32,
) -> Result<Vec<u8>> {
    if payload.len() < 12 {
        return Err(anyhow!("Malformed DNS query"));
    }
    let sock = pool.acquire(phys_if_index).await?;
    let expected_txid = [payload[0], payload[1]];
    let fallback_target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53));
    let mut buf = [0u8; 2048];

    for (attempt, dst) in [(0, target), (1, target), (2, fallback_target)] {
        if attempt == 2 && target == fallback_target {
            break;
        }
        if sock.send_to(payload, dst).await.is_err() {
            continue;
        }
        let wait = if attempt == 0 {
            Duration::from_millis(600)
        } else {
            Duration::from_millis(900)
        };
        let deadline = tokio::time::Instant::now() + wait;
        while let Ok(Ok((n, _))) = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
        {
            if n >= 12 && buf[0..2] == expected_txid {
                let out = buf[..n].to_vec();
                pool.release(sock);
                return Ok(out);
            }
        }
    }
    Err(anyhow!("Direct UDP DNS timed out"))
}

#[allow(clippy::too_many_arguments)]
async fn forward_dns_query(
    session: Arc<wintun::Session>,
    cache: Arc<DnsCache>,
    ip_domain_cache: Arc<IpDomainCache>,
    proxy_dns_breaker: Arc<ProxyDnsBreaker>,
    proxy_dns_pool: Arc<ProxyDnsPool>,
    direct_dns_pool: Arc<DirectUdpDnsPool>,
    inflight: Arc<InFlightDns>,
    qname: Option<String>,
    client_ip: Ipv4Addr,
    client_port: u16,
    orig_dst_ip: Ipv4Addr,
    orig_dst_port: u16,
    dns_override: &str,
    maybe_proxy: Option<ProxyProfile>,
    payload: Vec<u8>,
    phys_if_index: u32,
) {
    if payload.len() < 12 {
        return;
    }

    if let Some(cached) = cache.get(&payload) {
        send_ipv4_udp_to_wintun(
            &session,
            orig_dst_ip,
            orig_dst_port,
            client_ip,
            client_port,
            &cached,
        );
        return;
    }

    // Deduplicate identical concurrent DNS queries (key = route_flag + question)
    let mut dedup_key = Vec::with_capacity(1 + payload.len() - 2);
    dedup_key.push(u8::from(maybe_proxy.is_some()));
    dedup_key.extend_from_slice(&payload[2..]);

    let existing_rx = {
        let guard = inflight.map.lock();
        guard.get(&dedup_key).cloned()
    };

    if let Some(mut rx) = existing_rx {
        while rx.borrow().is_none() {
            if rx.changed().await.is_err() {
                break;
            }
        }
        let cloned_opt = rx.borrow().clone().flatten();
        if let Some(mut reply_bytes) = cloned_opt {
            if reply_bytes.len() >= 2 {
                reply_bytes[0] = payload[0];
                reply_bytes[1] = payload[1];
                send_ipv4_udp_to_wintun(
                    &session,
                    orig_dst_ip,
                    orig_dst_port,
                    client_ip,
                    client_port,
                    &reply_bytes,
                );
            }
        }
        return;
    }

    let (tx, rx) = tokio::sync::watch::channel::<Option<Option<Vec<u8>>>>(None);
    inflight.map.lock().insert(dedup_key.clone(), rx);

    let target: SocketAddr = dns_override
        .parse()
        .unwrap_or_else(|_| SocketAddr::V4(SocketAddrV4::new(orig_dst_ip, orig_dst_port)));

    let res = match maybe_proxy {
        Some(ref proxy) => {
            proxy_dns_breaker.sync_proxy(proxy);
            if proxy_dns_breaker.should_try_proxy() {
                match query_dns_over_proxy_tcp(
                    &proxy_dns_pool,
                    proxy,
                    target,
                    &payload,
                    phys_if_index,
                )
                .await
                {
                    Ok(r) => {
                        proxy_dns_breaker.record_success();
                        Ok(r)
                    }
                    Err(_) => {
                        proxy_dns_breaker.record_failure();
                        query_udp_direct_pooled(&direct_dns_pool, target, &payload, phys_if_index)
                            .await
                    }
                }
            } else {
                query_udp_direct_pooled(&direct_dns_pool, target, &payload, phys_if_index).await
            }
        }
        None => query_udp_direct_pooled(&direct_dns_pool, target, &payload, phys_if_index).await,
    };

    if let Ok(ref r) = res {
        cache.put(&payload, r);
        if let Some(ref domain) = qname {
            for ip in parse_dns_a_records(r) {
                ip_domain_cache.record(ip, domain);
            }
        }
    }

    inflight.map.lock().remove(&dedup_key);
    let _ = tx.send(Some(res.as_ref().ok().cloned()));

    if let Ok(reply_bytes) = res {
        send_ipv4_udp_to_wintun(
            &session,
            orig_dst_ip,
            orig_dst_port,
            client_ip,
            client_port,
            &reply_bytes,
        );
    }
}

fn send_icmp_port_unreachable(session: &Arc<wintun::Session>, orig_pkt: &[u8], ihl: usize) {
    if let Some((icmp_pkt, icmp_len)) = build_icmp_port_unreachable(orig_pkt, ihl) {
        if let Ok(mut send_pkt) = session.allocate_send_packet(icmp_len as u16) {
            send_pkt.bytes_mut().copy_from_slice(&icmp_pkt[..icmp_len]);
            session.send_packet(send_pkt);
        }
    }
}

fn send_synthetic_icmp_echo_reply(
    session: &Arc<wintun::Session>,
    client_ip: Ipv4Addr,
    orig_dst_ip: Ipv4Addr,
    icmp_req: &[u8],
    ttl: u8,
) {
    let total_len = 20 + icmp_req.len();
    if icmp_req.len() < 8 || total_len > 1500 {
        return;
    }
    if let Ok(mut send_pkt) = session.allocate_send_packet(total_len as u16) {
        let pkt = send_pkt.bytes_mut();
        pkt[0] = 0x45;
        pkt[1] = 0x00;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[4..6].fill(0);
        pkt[6..8].copy_from_slice(&[0x40, 0x00]);
        pkt[8] = ttl;
        pkt[9] = 1; // ICMP
        pkt[10..12].fill(0);
        pkt[12..16].copy_from_slice(&orig_dst_ip.octets());
        pkt[16..20].copy_from_slice(&client_ip.octets());
        let ip_csum = internet_checksum(&pkt[0..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..].copy_from_slice(icmp_req);
        pkt[20] = 0; // Echo Reply (Type 0)
        pkt[21] = 0; // Code 0
        pkt[22..24].fill(0);
        let icmp_csum = internet_checksum(&pkt[20..total_len]);
        pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());

        session.send_packet(send_pkt);
    }
}

fn forward_direct_icmp_echo(
    session: &Arc<wintun::Session>,
    client_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    phys_ipv4: Option<Ipv4Addr>,
    icmp_req: &[u8],
) {
    if icmp_req.len() < 8 || icmp_req.len() > 1480 {
        return;
    }
    let echo_data = &icmp_req[8..];
    let src_addr_u32 = phys_ipv4
        .map(|ip| u32::from_ne_bytes(ip.octets()))
        .unwrap_or(0);
    // If physical IPv4 is unknown, passing 0 would route back through Wintun; avoid loop.
    if src_addr_u32 == 0 {
        send_synthetic_icmp_echo_reply(session, client_ip, dst_ip, icmp_req, 64);
        return;
    }
    let dst_addr_u32 = u32::from_ne_bytes(dst_ip.octets());

    unsafe {
        let handle = IcmpCreateFile();
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return;
        }
        let reply_bytes = std::mem::size_of::<ICMP_ECHO_REPLY>() + echo_data.len() + 64;
        let words = reply_bytes.div_ceil(8);
        let mut reply_buf = vec![0u64; words];

        let count = IcmpSendEcho2Ex(
            handle,
            ptr::null_mut(),
            None,
            ptr::null(),
            src_addr_u32,
            dst_addr_u32,
            if echo_data.is_empty() {
                ptr::null()
            } else {
                echo_data.as_ptr() as *const _
            },
            echo_data.len() as u16,
            ptr::null(),
            reply_buf.as_mut_ptr() as *mut _,
            (words * 8) as u32,
            1500,
        );
        if count > 0 {
            let rep = &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY);
            if rep.Status == 0 {
                let ttl = if rep.Options.Ttl > 0 {
                    rep.Options.Ttl
                } else {
                    56
                };
                send_synthetic_icmp_echo_reply(session, client_ip, dst_ip, icmp_req, ttl);
            }
        }
        let _ = IcmpCloseHandle(handle);
    }
}

/// Zero-heap-allocation IPv4+UDP writer directly into Wintun's shared memory ring.
fn send_ipv4_udp_to_wintun(
    session: &Arc<wintun::Session>,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) {
    let total_len = 28 + payload.len();
    if total_len > 65535 {
        return;
    }
    if let Ok(mut send_pkt) = session.allocate_send_packet(total_len as u16) {
        fill_ipv4_udp_packet(
            send_pkt.bytes_mut(),
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            payload,
        );
        session.send_packet(send_pkt);
    }
}

fn fill_ipv4_udp_packet(
    pkt: &mut [u8],
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;

    // IPv4 header
    pkt[0] = 0x45;
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&[0x00, 0x00]);
    pkt[6..8].copy_from_slice(&[0x40, 0x00]); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[10..12].copy_from_slice(&[0x00, 0x00]);
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_csum = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[26..28].copy_from_slice(&[0x00, 0x00]); // checksum optional for IPv4 UDP
    pkt[28..28 + payload.len()].copy_from_slice(payload);
}

fn build_icmp_port_unreachable(orig_pkt: &[u8], ihl: usize) -> Option<([u8; 96], usize)> {
    let quote_len = ihl + 8;
    if ihl < 20 || orig_pkt.len() < quote_len || quote_len > 68 {
        return None;
    }
    let total_len = 20 + 8 + quote_len;
    let mut pkt = [0u8; 96];

    // IPv4 header
    pkt[0] = 0x45;
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&[0x40, 0x00]);
    pkt[8] = 64; // TTL
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&orig_pkt[16..20]); // src = orig dst_ip
    pkt[16..20].copy_from_slice(&orig_pkt[12..16]); // dst = orig src_ip
    let ip_csum = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // ICMP Destination Unreachable (Type 3), Port Unreachable (Code 3)
    pkt[20] = 3;
    pkt[21] = 3;
    pkt[28..28 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);
    let icmp_csum = internet_checksum(&pkt[20..total_len]);
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());

    Some((pkt, total_len))
}

#[cfg(test)]
fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = 28 + payload.len();
    let mut pkt = vec![0u8; total_len];
    fill_ipv4_udp_packet(&mut pkt, src_ip, src_port, dst_ip, dst_port, payload);
    pkt
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (pairs, rem) = data.as_chunks::<2>();
    for &pair in pairs {
        sum += u16::from_be_bytes(pair) as u32;
    }
    if let Some(&last) = rem.first() {
        sum += (last as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sni::sniff_hostname;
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

        fn receive(
            &mut self,
            _timestamp: SmolInstant,
        ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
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
            caps.checksum.ipv4 = Checksum::Tx;
            caps.checksum.tcp = Checksum::Tx;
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

    #[allow(clippy::too_many_arguments)]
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
    fn smoltcp_completes_tcp_handshake_with_window_scaling_and_zero_ack_delay() {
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
            tcp::SocketBuffer::new(vec![0u8; SMOLTCP_TCP_RX_BUF]),
            tcp::SocketBuffer::new(vec![0u8; SMOLTCP_TCP_TX_BUF]),
        );
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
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
        assert_eq!(
            Ipv4Addr::new(syn_ack[12], syn_ack[13], syn_ack[14], syn_ack[15]),
            dst_ip
        );
        assert_eq!(
            Ipv4Addr::new(syn_ack[16], syn_ack[17], syn_ack[18], syn_ack[19]),
            client_ip
        );
        assert_eq!(u16::from_be_bytes([syn_ack[20], syn_ack[21]]), dst_port);
        assert_eq!(u16::from_be_bytes([syn_ack[22], syn_ack[23]]), client_port);

        let server_isn = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

        // 2. Feed ACK + HTTP payload and verify immediate 0ms ACK emission (no 10ms delayed ACK!)
        tx_out.borrow_mut().clear();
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
        let now = SmolInstant::now();
        let _ = iface.poll(now, &mut device, &mut sockets);

        // Because ack_delay is None, smoltcp emits an ACK immediately at `now` without waiting 10ms!
        let immediate_ack = tx_out.borrow().iter().any(|p| {
            p.len() >= 40
                && p[9] == 6
                && (p[33] & 0x10) != 0
                && u32::from_be_bytes([p[28], p[29], p[30], p[31]])
                    == client_isn + 1 + req_payload.len() as u32
        });
        assert!(immediate_ack, "Expected immediate 0ms TCP ACK without delayed-ACK stall");

        let mut recv_buf = [0u8; 256];
        let n = sockets
            .get_mut::<tcp::Socket>(handle)
            .recv_slice(&mut recv_buf)
            .unwrap();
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
        let q1 = vec![
            0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'a',
        ];
        let nx_reply = vec![
            0xAB, 0xCD, 0x81, 0x83, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'a',
        ];
        cache.put(&q1, &nx_reply);
        assert!(cache.get(&q1).is_none());

        let ok_reply = vec![
            0xAB, 0xCD, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x01, b'a',
        ];
        cache.put(&q1, &ok_reply);

        let q2 = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, b'a',
        ];
        let hit = cache.get(&q2).expect("Expected DNS cache hit");
        assert_eq!(&hit[..2], &[0x12, 0x34]);
        assert_eq!(&hit[2..], &ok_reply[2..]);
    }

    #[test]
    fn parse_dns_qname_extracts_domain_and_rejects_malformed() {
        let mut pkt_yt =
            vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        pkt_yt.extend_from_slice(&[
            3, b'W', b'W', b'W', 7, b'Y', b'o', b'u', b'T', b'u', b'b', b'e', 3, b'c', b'o', b'm',
            0,
        ]);
        pkt_yt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_dns_qname(&pkt_yt).as_deref(), Some("www.youtube.com"));

        let mut pkt_2ip =
            vec![0x56, 0x78, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        pkt_2ip.extend_from_slice(&[3, b'2', b'i', b'p', 2, b'r', b'u', 0, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_dns_qname(&pkt_2ip).as_deref(), Some("2ip.ru"));

        assert_eq!(parse_dns_qname(&[]), None);
        assert_eq!(parse_dns_qname(&[0u8; 12]), None);
        let mut bad =
            vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        bad.extend_from_slice(&[10, b'a', b'b']);
        assert_eq!(parse_dns_qname(&bad), None);
    }

    #[test]
    fn parse_dns_a_records_extracts_compressed_answers_and_handles_malformed() {
        let mut resp = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 7, b'c', b'h',
            b'a', b't', b'g', b'p', b't', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 8, 47, 69, 0,
        ]);
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 8, 6, 112, 0,
        ]);

        assert_eq!(
            parse_dns_a_records(&resp),
            vec![Ipv4Addr::new(8, 47, 69, 0), Ipv4Addr::new(8, 6, 112, 0)]
        );
        assert!(parse_dns_a_records(&[]).is_empty());
        assert!(parse_dns_a_records(&resp[..16]).is_empty());
    }

    #[test]
    fn build_icmp_port_unreachable_builds_valid_packet_and_checksums() {
        let udp_pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 77, 0, 1),
            51234,
            Ipv4Addr::new(8, 47, 69, 0),
            443,
            b"quic-init",
        );
        let (icmp_pkt, len) = build_icmp_port_unreachable(&udp_pkt, 20).unwrap();
        assert_eq!(len, 20 + 8 + 28);
        assert_eq!(icmp_pkt[9], 1);
        assert_eq!(
            Ipv4Addr::new(icmp_pkt[12], icmp_pkt[13], icmp_pkt[14], icmp_pkt[15]),
            Ipv4Addr::new(8, 47, 69, 0)
        );
        assert_eq!(
            Ipv4Addr::new(icmp_pkt[16], icmp_pkt[17], icmp_pkt[18], icmp_pkt[19]),
            Ipv4Addr::new(10, 77, 0, 1)
        );
        assert_eq!(icmp_pkt[20], 3);
        assert_eq!(icmp_pkt[21], 3);
        assert_eq!(&icmp_pkt[28..len], &udp_pkt[..28]);
        assert_eq!(internet_checksum(&icmp_pkt[0..20]), 0);
        assert_eq!(internet_checksum(&icmp_pkt[20..len]), 0);
    }

    #[test]
    fn proxy_dns_breaker_trips_after_three_failures_and_resets_on_proxy_switch() {
        let breaker = ProxyDnsBreaker::new();
        let p1 = ProxyProfile::new("P1", ProxyProtocol::Http, "1.1.1.1", 8080, "", "");
        let p2 = ProxyProfile::new("P2", ProxyProtocol::Socks5, "2.2.2.2", 1080, "", "");
        breaker.sync_proxy(&p1);
        assert!(breaker.should_try_proxy());
        breaker.record_failure();
        assert!(breaker.should_try_proxy());
        breaker.record_failure();
        assert!(breaker.should_try_proxy());
        breaker.record_failure();
        assert!(!breaker.should_try_proxy());

        // Switching active proxy automatically resets the DNS breaker
        breaker.sync_proxy(&p2);
        assert!(breaker.should_try_proxy());
    }

    #[test]
    fn parse_dns_qtype_and_build_empty_noerror_handle_aaaa_and_https_svcb() {
        let mut q_a =
            vec![0xAA, 0xBB, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        q_a.extend_from_slice(&[6, b'c', b'l', b'a', b'u', b'd', b'e', 2, b'a', b'i', 0]);
        q_a.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_dns_qtype(&q_a), Some(1));

        let mut q_https =
            vec![0x77, 0x88, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        q_https.extend_from_slice(&[7, b'd', b'i', b's', b'c', b'o', b'r', b'd', 3, b'c', b'o', b'm', 0]);
        q_https.extend_from_slice(&[0x00, 0x41, 0x00, 0x01]); // QTYPE=65 (HTTPS)
        assert_eq!(parse_dns_qtype(&q_https), Some(65));
        let https_empty = build_dns_empty_noerror(&q_https).unwrap();
        assert_eq!(&https_empty[0..2], &[0x77, 0x88]);
        assert_eq!(https_empty[3] & 0x0F, 0);

        let mut q_aaaa =
            vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
        q_aaaa.extend_from_slice(&[6, b'c', b'l', b'a', b'u', b'd', b'e', 2, b'a', b'i', 0]);
        q_aaaa.extend_from_slice(&[0x00, 0x1C, 0x00, 0x01]); // QTYPE=AAAA (28)
        let q_end = q_aaaa.len();
        q_aaaa.extend_from_slice(&[
            0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        assert_eq!(parse_dns_qtype(&q_aaaa), Some(28));

        let resp = build_dns_empty_noerror(&q_aaaa).unwrap();
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[2] & 0x81, 0x81);
        assert_eq!(resp[3], 0x80);
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 1);
        assert_eq!(&resp[6..12], &[0u8; 6]);
        assert_eq!(&resp[12..], &q_aaaa[12..q_end]);

        assert_eq!(parse_dns_qtype(&[]), None);
        assert!(build_dns_empty_noerror(&[0u8; 12]).is_none());
    }

    #[tokio::test]
    async fn proxy_dns_pool_reuses_single_tcp_tunnel_across_multiple_dns_queries() {
        use std::sync::atomic::AtomicUsize;
        use tokio::net::TcpListener;

        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            // Minimal SOCKS5 no-auth + CONNECT reply
            let mut g = [0u8; 3];
            s.read_exact(&mut g).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();
            let mut req = [0u8; 10];
            s.read_exact(&mut req).await.unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 53])
                .await
                .unwrap();

            // Serve 3 sequential RFC 7766 DNS-over-TCP queries on the SAME tunnel
            for _ in 0..3 {
                let mut len_b = [0u8; 2];
                s.read_exact(&mut len_b).await.unwrap();
                let qlen = u16::from_be_bytes(len_b) as usize;
                let mut q = vec![0u8; qlen];
                s.read_exact(&mut q).await.unwrap();
                // Echo valid 12-byte+ DNS NOERROR reply
                q[2] = 0x81;
                q[3] = 0x80;
                s.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
                s.write_all(&q).await.unwrap();
            }
        });

        let pool = ProxyDnsPool::new();
        let proxy = ProxyProfile::new(
            "LocalSocks",
            ProxyProtocol::Socks5,
            "127.0.0.1",
            proxy_addr.port(),
            "",
            "",
        );
        let dns_target: SocketAddr = "1.1.1.1:53".parse().unwrap();

        for txid in [1u8, 2, 3] {
            let query = vec![0x00, txid, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 1, b'x', 0, 0, 1, 0, 1];
            let rep = query_dns_over_proxy_tcp(&pool, &proxy, dns_target, &query, 99999)
                .await
                .unwrap();
            assert_eq!(rep[1], txid);
            assert_eq!(rep[2], 0x81);
        }

        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "Expected all 3 DNS queries to reuse 1 warm pooled proxy TCP connection"
        );
        srv.await.unwrap();
    }
}
