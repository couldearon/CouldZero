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
use bytes::{Bytes, BytesMut};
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
const WINTUN_QUEUE_BYTES: usize = 32 * 1024 * 1024;

const SMOLTCP_TCP_RX_BUF: usize = 262_144; // 256 KiB (enables RFC 1323 TCP Window Scaling)
const SMOLTCP_TCP_TX_BUF: usize = 524_288; // 512 KiB
// Keep queued downloads below 1 MiB and uploads below 4 MiB per slow peer.
const BRIDGE_CHANNEL_CAP: usize = 16;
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

struct ConfigState {
    config: AppConfig,
    rules: OnceLock<Arc<CompiledRules>>,
}

/// The configuration and its lazy snapshot share one lock. A writer invalidates
/// the old snapshot before exposing mutable access, including to external callers.
pub struct EngineConfig(RwLock<ConfigState>);

impl EngineConfig {
    pub fn read(&self) -> parking_lot::MappedRwLockReadGuard<'_, AppConfig> {
        parking_lot::RwLockReadGuard::map(self.0.read(), |s| &s.config)
    }

    pub fn write(&self) -> parking_lot::MappedRwLockWriteGuard<'_, AppConfig> {
        parking_lot::RwLockWriteGuard::map(self.0.write(), |s| {
            s.rules.take();
            &mut s.config
        })
    }
}

#[derive(Clone)]
pub struct EngineSharedState {
    pub config: Arc<EngineConfig>,
    pub logs: Arc<Mutex<VecDeque<ConnectionLog>>>,
    pub stats: Arc<EngineStats>,
    pub running: Arc<AtomicBool>,
    pub physical_if_index: Arc<Mutex<Option<u32>>>,
    next_log_id: Arc<AtomicU64>,
}

impl EngineSharedState {
    pub fn new(config: AppConfig) -> Self {
        Self {
            config: Arc::new(EngineConfig(RwLock::new(ConfigState {
                config,
                rules: OnceLock::new(),
            }))),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
            stats: Arc::new(EngineStats::default()),
            running: Arc::new(AtomicBool::new(false)),
            physical_if_index: Arc::new(Mutex::new(None)),
            next_log_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Reads need no per-packet fingerprint or second cache lock.
    pub fn compiled_rules(&self) -> Arc<CompiledRules> {
        let state = self.config.0.read();
        Arc::clone(state.rules.get_or_init(|| Arc::new(CompiledRules::compile(&state.config))))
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
}

impl PollWaker {
    fn new() -> Self {
        Self {
            thread: OnceLock::new(),
        }
    }

    fn register_current(&self) {
        let _ = self.thread.set(std::thread::current());
    }

    #[inline]
    fn notify(&self) {
        // unpark stores a token even if the worker has not parked yet.
        if let Some(t) = self.thread.get() {
            t.unpark();
        }
    }
}

pub struct EngineHandle {
    stop_flag: Arc<AtomicBool>,
    waker: Arc<PollWaker>,
    shared: EngineSharedState,
    worker_thread: Option<std::thread::JoinHandle<()>>,
    reader_thread: Option<std::thread::JoinHandle<()>>,
    session: Option<Arc<wintun::Session>>,
    cleanup: Option<fn(&str)>,
}

impl EngineHandle {
    pub fn stop(&mut self) {
        if let Some(cleanup) = self.cleanup {
            self.stop_with(cleanup);
        }
    }

    fn stop_with(&mut self, cleanup: impl FnOnce(&str)) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if self.cleanup.take().is_none() {
            return;
        }
        self.waker.notify();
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
        cleanup(TUN_ADAPTER_NAME);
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
    start_on_adapter(
        shared, rt_handle, adapter, phys,
        || configure_tun_interface(TUN_ADAPTER_NAME, &dns_server),
        cleanup_tun_routes,
    )
}

fn start_on_adapter(
    shared: EngineSharedState,
    rt_handle: tokio::runtime::Handle,
    adapter: Arc<wintun::Adapter>,
    phys: PhysicalInterface,
    configure: impl FnOnce() -> Result<usize>,
    cleanup: fn(&str),
) -> Result<EngineHandle> {
    // Own partial startup too: failures must roll back both routes and any reader thread.
    let stop_flag = Arc::new(AtomicBool::new(false));
    let waker = Arc::new(PollWaker::new());
    let mut engine = EngineHandle {
        stop_flag: Arc::clone(&stop_flag),
        waker: Arc::clone(&waker),
        shared: shared.clone(),
        worker_thread: None,
        reader_thread: None,
        session: None,
        cleanup: Some(cleanup),
    };
    let session = Arc::new(
        adapter
            .start_session(WINTUN_RING_CAPACITY)
            .or_else(|_| adapter.start_session(WINTUN_FALLBACK_RING_CAPACITY))
            .context("Failed to start Wintun session")?,
    );

    engine.session = Some(Arc::clone(&session));
    let tun_mtu = configure()?;
    *shared.physical_if_index.lock() = Some(phys.if_index);

    let rx_queue = Arc::new(Mutex::new(PacketQueue::default()));

    // Dedicated blocking reader thread for Wintun
    let reader_session = Arc::clone(&session);
    let reader_queue = Arc::clone(&rx_queue);
    let reader_stop = Arc::clone(&stop_flag);
    let reader_wake = Arc::clone(&waker);
    let reader_thread = std::thread::Builder::new()
        .name("wintun-rx".into())
        .spawn(move || {
            elevate_packet_thread_priority();
            let mut batch = Vec::with_capacity(WINTUN_READ_BATCH);
            let mut slab = BytesMut::new();
            while !reader_stop.load(Ordering::Relaxed) {
                match reader_session.receive_blocking() {
                    Ok(packet) => {
                        batch.push(copy_packet(&mut slab, packet.bytes()));
                        drop(packet);
                        while batch.len() < WINTUN_READ_BATCH {
                            match reader_session.try_receive() {
                                Ok(Some(pkt)) => batch.push(copy_packet(&mut slab, pkt.bytes())),
                                _ => break,
                            }
                        }
                        {
                            let mut q = reader_queue.lock();
                            q.push_batch(batch.drain(..));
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

    engine.reader_thread = Some(reader_thread);

    // Main smoltcp + packet dispatch thread
    let worker_session = Arc::clone(&session);
    let worker_stop = Arc::clone(&stop_flag);
    let worker_shared = shared.clone();

    let worker_wake = Arc::clone(&waker);
    let worker_thread = std::thread::Builder::new()
        .name("smoltcp-loop".into())
        .spawn(move || {
            elevate_packet_thread_priority();
            let _adapter_keepalive = adapter;
            let device = TunDevice {
                mtu: tun_mtu,
                rx_buf: VecDeque::with_capacity(512),
                session: worker_session,
            };
            run_smoltcp_loop(
                device,
                rx_queue,
                worker_stop,
                worker_wake,
                worker_shared,
                phys,
                rt_handle,
            );
        })?;

    engine.worker_thread = Some(worker_thread);
    shared.running.store(true, Ordering::SeqCst);
    Ok(engine)
}

// Preserve room for bursts of small ACKs without allowing a queue full of
// jumbo packets to consume hundreds of MiB. The worker swaps out the whole deque.
#[derive(Default)]
struct PacketQueue {
    packets: VecDeque<Bytes>,
    bytes: usize,
}

impl PacketQueue {
    fn push_batch(&mut self, batch: impl Iterator<Item = Bytes>) {
        for pkt in batch {
            if self.packets.len() >= WINTUN_QUEUE_MAX {
                break;
            }
            if self.bytes + pkt.len() <= WINTUN_QUEUE_BYTES {
                self.bytes += pkt.len();
                self.packets.push_back(pkt);
            }
        }
    }

    fn take_into(&mut self, empty: &mut VecDeque<Bytes>) {
        debug_assert!(empty.is_empty());
        std::mem::swap(&mut self.packets, empty);
        self.bytes = 0;
    }
}

// Return Wintun ring slots immediately. Packets share an allocation, but each
// immutable slice can be released independently on the dispatch thread.
fn copy_packet(slab: &mut BytesMut, packet: &[u8]) -> Bytes {
    if slab.capacity() < packet.len() {
        *slab = BytesMut::with_capacity(65536.max(packet.len()));
    }
    slab.extend_from_slice(packet);
    slab.split().freeze()
}

struct TunDevice {
    mtu: usize,
    rx_buf: VecDeque<Bytes>,
    session: Arc<wintun::Session>,
}

struct TunRxToken(Bytes);
struct TunTxToken<'a>(&'a Arc<wintun::Session>);

impl RxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

impl TxToken for TunTxToken<'_> {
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
    type TxToken<'a> = TunTxToken<'a> where Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_buf.pop_front()?;
        Some((TunRxToken(pkt), TunTxToken(&self.session)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken(&self.session))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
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

struct LiveLog<'a>(&'a EngineSharedState, u64);

impl Drop for LiveLog<'_> {
    fn drop(&mut self) {
        let mut logs = self.0.logs.lock();
        if let Some(log) = logs.iter_mut().find(|log| log.id == self.1) {
            if matches!(log.status.as_str(), "Connecting" | "Active") {
                log.status = "Closed".into();
            }
        }
    }
}

struct WakeOnExit(Arc<PollWaker>);
impl Drop for WakeOnExit {
    fn drop(&mut self) {
        self.0.notify();
    }
}

struct ActiveTcpBridge {
    flow: FlowKey,
    task: tokio::task::JoinHandle<()>,
    to_task: Option<mpsc::Sender<Vec<u8>>>,
    from_task: mpsc::Receiver<Vec<u8>>,
    pending_chunks: VecDeque<(Vec<u8>, usize)>,
    pending_bytes: usize,
    task_closed: bool,
    close_initiated: bool,
    rx_stalled: Arc<AtomicBool>,
}

impl Drop for ActiveTcpBridge {
    fn drop(&mut self) {
        // A reset or tunnel shutdown must also cancel a blocked remote read/write.
        self.task.abort();
    }
}

struct UdpOutboundPkt {
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: Bytes,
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
    mut device: TunDevice,
    incoming_queue: Arc<Mutex<PacketQueue>>,
    stop_flag: Arc<AtomicBool>,
    waker: Arc<PollWaker>,
    shared: EngineSharedState,
    phys: PhysicalInterface,
    rt_handle: tokio::runtime::Handle,
) {
    waker.register_current();

    let session = Arc::clone(&device.session);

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
    // Dropping this set cancels outstanding lookups and NAT sessions on stop.
    let mut udp_tasks = tokio::task::JoinSet::new();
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

    let mut local_rx: VecDeque<Bytes> = VecDeque::with_capacity(512);
    let mut to_remove = Vec::new();

    while !stop_flag.load(Ordering::Relaxed) {
        let mut had_activity = false;

        // 1. Drain incoming packets from Wintun reader thread via fast O(1) swap
        if local_rx.is_empty() {
            incoming_queue.lock().take_into(&mut local_rx);
        }

        // Established TCP flows already have a route. Avoid locking and
        // hashing the config on batches that only carry TCP data and ACKs.
        let mut compiled = None;

        // A burst of uploads must not hold up queued responses or window updates.
        for pkt in local_rx.drain(..local_rx.len().min(WINTUN_READ_BATCH)) {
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

                        let bridge_stalled = Arc::clone(&rx_stalled);
                        let task_shared = shared.clone();
                        let task_wake = Arc::clone(&waker);
                        let task_ip_domains = Arc::clone(&ip_domain_cache);
                        let task_resolver = Arc::clone(&resolver);
                        let phys_if_index = phys.if_index;
                        let task = rt_handle.spawn(async move {
                            let _wake_on_exit = WakeOnExit(Arc::clone(&task_wake));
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

                        bridges.insert(
                            handle,
                            ActiveTcpBridge {
                                flow,
                                task,
                                to_task: Some(to_task_tx),
                                from_task: from_task_rx,
                                pending_chunks: VecDeque::with_capacity(16),
                                pending_bytes: 0,
                                task_closed: false,
                                close_initiated: false,
                                rx_stalled: bridge_stalled,
                            },
                        );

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
                let compiled_ref = compiled.get_or_insert_with(|| shared.compiled_rules());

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
                    if payload_slice.len() < 12 {
                        continue;
                    }
                    let cache_key = (
                        maybe_proxy.as_ref().map_or(uuid::Uuid::nil(), |p| p.id),
                        compiled_ref.dns_server.clone(),
                        payload_slice[2..].to_vec(),
                    );
                    if let Some(cached_reply) = dns_cache.get(&cache_key, payload_slice) {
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

                    while udp_tasks.try_join_next().is_some() {}
                    if udp_tasks.len() >= UDP_MAX_SESSIONS + 1024 {
                        continue;
                    }
                    udp_tasks.spawn_on(async move {
                        forward_dns_query(
                            dns_session,
                            cache_key,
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
                    }, &rt_handle);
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
                    payload: pkt.slice(ihl + 8..),
                    orig_hdr,
                    orig_hdr_len,
                    orig_ihl: ihl,
                };

                let session_key = (src_ip, src_port);
                let first_pkt = if let Some(tx) = udp_sessions.get(&session_key) {
                    match tx.try_send(out_pkt) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                        Err(mpsc::error::TrySendError::Closed(pkt)) => {
                            udp_sessions.remove(&session_key);
                            pkt
                        }
                    }
                } else {
                    out_pkt
                };

                {
                    if udp_sessions.len() >= UDP_MAX_SESSIONS {
                        udp_sessions.retain(|_, tx| !tx.is_closed());
                        if udp_sessions.len() >= UDP_MAX_SESSIONS {
                            continue;
                        }
                    }
                    let (tx, rx) = mpsc::channel::<UdpOutboundPkt>(UDP_CHANNEL_CAP);
                    let _ = tx.try_send(first_pkt);
                    udp_sessions.insert(session_key, tx);

                    let udp_session_wintun = Arc::clone(&session);
                    let udp_shared = shared.clone();
                    let udp_resolver = Arc::clone(&resolver);
                    let udp_ip_domains = Arc::clone(&ip_domain_cache);
                    let udp_breaker = Arc::clone(&socks5_udp_breaker);
                    let phys_if_index = phys.if_index;
                    while udp_tasks.try_join_next().is_some() {}
                    udp_tasks.spawn_on(async move {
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
                    }, &rt_handle);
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
                    let compiled_ref = compiled.get_or_insert_with(|| shared.compiled_rules());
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
        let sent = iface.poll(SmolInstant::now(), &mut device, &mut sockets);
        if matches!(sent, PollResult::SocketStateChanged) {
            had_activity = true;
        }

        // 3. Pump data between smoltcp TCP sockets and Tokio tasks (zero-copy chunk cursor)
        let mut need_flush_poll = false;
        for (&handle, bridge) in bridges.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(handle);

            // Read from smoltcp -> send to Tokio task with backpressure (draining wrapped ring slices)
            while sock.can_recv() {
                let mut drop_tx = false;
                let mut stalled = false;
                let mut sent_any = false;
                if let Some(ref tx) = bridge.to_task {
                    // Publish the stall before checking capacity so a concurrent
                    // receiver cannot free the last slot without waking us.
                    bridge.rx_stalled.store(true, Ordering::Release);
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

        for handle in to_remove.drain(..) {
            if let Some(bridge) = bridges.remove(&handle) {
                known_flows.remove(&bridge.flow);
            }
            sockets.remove(handle);
        }

        // smoltcp sends at most one segment per socket per poll. Drain short
        // bursts without checking every channel or locking the RX queue again.
        // Cap passes for busy connection sets so incoming ACKs stay responsive.
        if need_flush_poll || matches!(sent, PollResult::SocketStateChanged) {
            let now = SmolInstant::now();
            let passes = (16 / bridges.len().max(1)).clamp(1, 8);
            for _ in 0..passes {
                if matches!(iface.poll_egress(now, &mut device, &mut sockets), PollResult::None) {
                    break;
                }
                had_activity = true;
            }
        }

        if !had_activity {
            if !incoming_queue.lock().packets.is_empty() {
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
    let proc_info = resolver.tcp_owner(src_ip, src_port, dst_ip, dst_port).await;
    if proc_info.pid == self_pid {
        return;
    }

    let _active_guard = ActiveConnGuard::new(&shared.stats.active_connections);
    let cached_domain = ip_domain_cache.get(dst_ip);
    let web_port = is_likely_web_port(dst_port);

    let mut ctx = ConnectionContext {
        process_name: proc_info.name.clone(),
        process_path: proc_info.path,
        dst_ip,
        dst_port,
        domain: None,
    };
    // A server-first protocol cannot send its banner until we connect. Skip
    // waiting only if no earlier domain rule can alter the direct decision.
    // Proxied connections still need the observed hostname for CONNECT.
    let direct_rules = if !web_port && from_client.is_empty() {
        let rules = shared.compiled_rules();
        rules.direct_without_hostname(&ctx).then_some(rules)
    } else {
        None
    };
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

    while direct_rules.is_none() {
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

    let verified_host = sniffed.as_ref().filter(|h| !is_ech_outer_sni(h)).cloned();
    let domain = match sniffed {
        Some(ref h) if !is_ech_outer_sni(h) => Some(h.clone()),
        _ => cached_domain.or_else(|| ip_domain_cache.get(dst_ip)).or(sniffed),
    };
    let target_label = match &domain {
        Some(d) => format!("{d}:{dst_port}"),
        None => format!("{dst_ip}:{dst_port}"),
    };

    let compiled = direct_rules.unwrap_or_else(|| shared.compiled_rules());
    ctx.domain = domain;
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

    let _live_log = LiveLog(&shared, log_id);

    // A DNS hint can select a rule, but shared CDN addresses do not identify
    // the requested virtual host. Only rewrite the destination with observed SNI/Host.
    let target_addr = match verified_host {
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

    drop(initial_buf);
    // Both halves run in this task; no heap-allocated shared socket is needed.
    let (mut out_read, mut out_write) = outbound.split();
    let up_stats = Arc::clone(&shared.stats);
    let up_log_tx = Arc::clone(&log_tx);
    let up_waker = Arc::clone(&waker);
    let upload_fut = async move {
        if client_eof {
            let _ = out_write.shutdown().await;
            return Ok(());
        }
        let mut coalesce_buf = Vec::new();
        loop {
            match from_client.recv().await {
                Some(first) => {
                    // Coalesce immediately available chunks into a single write syscall
                    let bytes = if first.len() < 32768 && !from_client.is_empty() {
                        coalesce_buf.clear();
                        coalesce_buf.extend_from_slice(&first);
                        while coalesce_buf.len() < 131_072 {
                            match from_client.try_recv() {
                                Ok(more) => coalesce_buf.extend_from_slice(&more),
                                Err(_) => break,
                            }
                        }
                        coalesce_buf.as_slice()
                    } else {
                        first.as_slice()
                    };
                    if rx_stalled.swap(false, Ordering::AcqRel) {
                        up_waker.notify();
                    }
                    out_write.write_all(bytes).await.map_err(|_| ())?;
                    up_log_tx.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                    up_stats.total_tx.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                }
                None => {
                    return out_write.shutdown().await.map_err(|_| ());
                }
            }
        }
    };

    let down_stats = Arc::clone(&shared.stats);
    let down_log_rx = Arc::clone(&log_rx);
    let down_waker = Arc::clone(&waker);
    let download_fut = async move {
        let mut read_buf = Vec::with_capacity(8192);
        loop {
            read_buf.clear();
            let n = out_read.read_buf(&mut read_buf).await.map_err(|_| ())?;
            if n == 0 {
                drop(to_client);
                down_waker.notify();
                return Ok(());
            }
            // Move large reads straight into the bridge. Tiny replies should
            // not pin a 64 KiB allocation in every slot of a slow client's queue.
            let chunk = if n >= 8192 {
                std::mem::replace(&mut read_buf, Vec::with_capacity(RELAY_READ_CHUNK))
            } else {
                read_buf.clone()
            };
            to_client.send(chunk).await.map_err(|_| ())?;
            down_waker.notify();
            down_log_rx.fetch_add(n as u64, Ordering::Relaxed);
            down_stats.total_rx.fetch_add(n as u64, Ordering::Relaxed);
        }
    };

    finish_relay(upload_fut, download_fut).await;
}

// An error cancels the opposite future even inside write_all or a full channel.
async fn finish_relay(
    upload: impl std::future::Future<Output = Result<(), ()>>,
    download: impl std::future::Future<Output = Result<(), ()>>,
) {
    tokio::pin!(upload, download);
    tokio::select! {
        result = &mut upload => {
            if result.is_ok() {
                // Client FIN: keep reading the complete response.
                let _ = download.await;
            }
        }
        result = &mut download => {
            if result.is_ok() {
                let _ = tokio::time::timeout(Duration::from_secs(5), upload).await;
            }
        }
    }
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

enum UdpPeerRoute {
    Direct,
    Socks5(ProxyProfile, TargetAddr),
    RejectIcmp,
}

struct UdpReader(tokio::task::JoinHandle<()>);

impl Drop for UdpReader {
    fn drop(&mut self) {
        self.0.abort();
    }
}

trait UdpOutput: Clone + Send + Sync + 'static {
    fn reply(&self, src: SocketAddrV4, dst: SocketAddrV4, data: &[u8]);
    fn unreachable(&self, pkt: &UdpOutboundPkt);
}

impl UdpOutput for Arc<wintun::Session> {
    fn reply(&self, src: SocketAddrV4, dst: SocketAddrV4, data: &[u8]) {
        send_ipv4_udp_to_wintun(self, *src.ip(), src.port(), *dst.ip(), dst.port(), data);
    }

    fn unreachable(&self, pkt: &UdpOutboundPkt) {
        send_icmp_port_unreachable(self, &pkt.orig_hdr[..pkt.orig_hdr_len], pkt.orig_ihl);
    }
}

struct Socks5UdpBreaker {
    retries: RwLock<HashMap<uuid::Uuid, (Instant, Duration)>>,
}

impl Socks5UdpBreaker {
    fn new() -> Self {
        Self {
            retries: RwLock::new(HashMap::new()),
        }
    }

    fn can_retry(&self, id: uuid::Uuid) -> bool {
        self.retries.read().get(&id).is_none_or(|(until, _)| Instant::now() >= *until)
    }

    fn record_failure(&self, id: uuid::Uuid) {
        let now = Instant::now();
        let mut retries = self.retries.write();
        if retries.len() >= 64 {
            retries.retain(|_, (until, _)| *until > now);
        }
        let delay = match retries.get(&id) {
            Some((until, _)) if *until > now => return,
            Some((_, previous)) => (*previous * 2).min(Duration::from_secs(180)),
            None => Duration::from_secs(2),
        };
        retries.insert(id, (now + delay, delay));
    }

    fn record_success(&self, id: uuid::Uuid) {
        self.retries.write().remove(&id);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_udp_nat_session(
    session: impl UdpOutput,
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

    let client = SocketAddrV4::new(client_ip, client_port);
    let mut direct: Option<(Arc<UdpSocket>, UdpReader)> = None;
    let mut socks: Option<(uuid::Uuid, Arc<Socks5UdpRelay>, UdpReader)> = None;

    let mut log_id: Option<u64> = None;
    let mut live_log = None;
    let log_tx = Arc::new(AtomicU64::new(0));
    let log_rx = Arc::new(AtomicU64::new(0));

    while let Ok(Some(pkt)) = tokio::time::timeout(UDP_SESSION_IDLE_TTL, rx.recv()).await {
        let compiled = shared.compiled_rules();
        if compiled.fingerprint() != cached_fp {
            route_cache.clear();
            socks = None;
            direct = None;
            cached_fp = compiled.fingerprint();
        }

        let peer_key = (pkt.dst_ip, pkt.dst_port);
        if route_cache.len() >= 256 && !route_cache.contains_key(&peer_key) {
            route_cache.clear();
        }
        let route = route_cache.entry(peer_key).or_insert_with(|| {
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

            match dec.action {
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
                    Some(p) if p.protocol == ProxyProtocol::Socks5 => {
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
                        let target = match domain {
                            Some(d) => TargetAddr::Domain(d, pkt.dst_port),
                            None => TargetAddr::Ipv4(pkt.dst_ip, pkt.dst_port),
                        };
                        UdpPeerRoute::Socks5(p, target)
                    }
                    _ => UdpPeerRoute::RejectIcmp,
                },
            }
        });
        if live_log.is_none() {
            live_log = log_id.map(|id| LiveLog(&shared, id));
        }

        match route {
            UdpPeerRoute::RejectIcmp => session.unreachable(&pkt),
            UdpPeerRoute::Direct => {
                if direct.as_ref().is_none_or(|(_, reader)| reader.0.is_finished()) {
                    direct = None;
                    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await {
                        let raw = sock.as_raw_socket();
                        configure_udp_socket_buffers(raw);
                        if bind_socket_to_physical_if(raw, phys_if_index).is_ok() {
                            let sock_arc = Arc::new(sock);
                            let reader_sock = Arc::clone(&sock_arc);
                            let reader_sess = session.clone();
                            let reader_stats = Arc::clone(&shared.stats);
                            let reader_log_rx = Arc::clone(&log_rx);
                            let reader = UdpReader(tokio::spawn(async move {
                                let mut buf = vec![0u8; 65536];
                                while let Ok((n, SocketAddr::V4(src_v4))) =
                                    reader_sock.recv_from(&mut buf).await
                                {
                                    reader_sess.reply(src_v4, client, &buf[..n]);
                                    let len = n as u64;
                                    reader_log_rx.fetch_add(len, Ordering::Relaxed);
                                    reader_stats.total_rx.fetch_add(len, Ordering::Relaxed);
                                }
                            }));
                            direct = Some((sock_arc, reader));
                        }
                    }
                }
                if let Some((sock, _)) = &direct {
                    let dst = SocketAddr::V4(SocketAddrV4::new(pkt.dst_ip, pkt.dst_port));
                    if sock.send_to(&pkt.payload, dst).await.is_ok() {
                        let len = pkt.payload.len() as u64;
                        log_tx.fetch_add(len, Ordering::Relaxed);
                        shared.stats.total_tx.fetch_add(len, Ordering::Relaxed);
                    } else {
                        direct = None;
                    }
                }
            }
            UdpPeerRoute::Socks5(proxy, target) => {
                let needs_connect = socks
                    .as_ref()
                    .is_none_or(|(id, _, reader)| *id != proxy.id || reader.0.is_finished());
                if needs_connect {
                    if !socks5_breaker.can_retry(proxy.id) {
                        session.unreachable(&pkt);
                        continue;
                    }
                    socks = None;
                    match Socks5UdpRelay::connect(proxy, Some(phys_if_index)).await {
                        Ok(relay) => {
                            socks5_breaker.record_success(proxy.id);
                            if let Some(id) = log_id {
                                shared.update_log_status(id, "Active");
                            }
                            let relay_arc = Arc::new(relay);
                            let reader_relay = Arc::clone(&relay_arc);
                            let reader_sess = session.clone();
                            let reader_stats = Arc::clone(&shared.stats);
                            let reader_log_rx = Arc::clone(&log_rx);
                            let fallback_src_ip = pkt.dst_ip;
                            let reader = UdpReader(tokio::spawn(async move {
                                let mut buf = vec![0u8; 65536];
                                let closed = reader_relay.wait_control_closed();
                                tokio::pin!(closed);
                                loop {
                                    let received = tokio::select! {
                                        biased;
                                        _ = &mut closed => break,
                                        r = reader_relay.udp_socket.recv_from(&mut buf) => r,
                                    };
                                    let Ok((n, _)) = received else { break };
                                    if let Some((src_v4, src_p, body)) =
                                        decode_socks5_udp_frame(&buf[..n])
                                    {
                                        let effective_ip = if src_v4.is_unspecified() {
                                            fallback_src_ip
                                        } else {
                                            src_v4
                                        };
                                        reader_sess.reply(SocketAddrV4::new(effective_ip, src_p), client, body);
                                        let len = body.len() as u64;
                                        reader_log_rx.fetch_add(len, Ordering::Relaxed);
                                        reader_stats.total_rx.fetch_add(len, Ordering::Relaxed);
                                    }
                                }
                            }));
                            socks = Some((proxy.id, relay_arc, reader));
                        }
                        Err(_) => {
                            // Cache policy, never a transient network failure.
                            socks5_breaker.record_failure(proxy.id);
                            if let Some(id) = log_id {
                                shared.update_log_status(id, "UDP unsupported -> TCP fallback");
                            }
                            session.unreachable(&pkt);
                            continue;
                        }
                    }
                }

                if let Some((_, relay, _)) = &socks {
                    if relay.send_datagram(target, &pkt.payload).await.is_ok() {
                        let len = pkt.payload.len() as u64;
                        log_tx.fetch_add(len, Ordering::Relaxed);
                        shared.stats.total_tx.fetch_add(len, Ordering::Relaxed);
                    } else {
                        socks = None;
                    }
                }
            }
        }
    }

}

// Track TTL offsets so cache hits do not extend the lifetime of DNS records.
struct CachedDns {
    reply: Vec<u8>,
    stored: Instant,
    lifetime: Duration,
    ttl_offsets: Vec<usize>,
}

impl CachedDns {
    fn parse(reply: &[u8]) -> Option<Self> {
        if reply.len() < 12
            || reply[2] & 0x82 != 0x80
            || reply[3] & 15 != 0
            || reply[4..6] != [0, 1]
            || reply[6..8] == [0, 0]
        {
            return None;
        }
        let mut pos = 12;
        skip_dns_name(reply, &mut pos).then_some(())?;
        pos += 4;
        let mut lifetime = DNS_CACHE_TTL;
        let mut ttl_offsets = Vec::new();
        for count in reply[6..12].as_chunks::<2>().0 {
            for _ in 0..u16::from_be_bytes([count[0], count[1]]) {
                if !skip_dns_name(reply, &mut pos) || pos + 10 > reply.len() {
                    return None;
                }
                // OPT uses this field for flags and the EDNS version.
                if reply[pos..pos + 2] != [0, 41] {
                    let ttl = u32::from_be_bytes(reply[pos + 4..pos + 8].try_into().ok()?);
                    lifetime = lifetime.min(Duration::from_secs(ttl.into()));
                    ttl_offsets.push(pos + 4);
                }
                pos += 10 + u16::from_be_bytes([reply[pos + 8], reply[pos + 9]]) as usize;
                if pos > reply.len() {
                    return None;
                }
            }
        }
        if lifetime.is_zero() || ttl_offsets.is_empty() {
            return None;
        }
        Some(Self {
            reply: reply.to_vec(),
            stored: Instant::now(),
            lifetime,
            ttl_offsets,
        })
    }
}

type DnsCacheKey = (uuid::Uuid, String, Vec<u8>);

struct DnsCache {
    entries: RwLock<HashMap<DnsCacheKey, CachedDns>>,
}

impl DnsCache {
    fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    fn get(&self, key: &DnsCacheKey, query: &[u8]) -> Option<Vec<u8>> {
        let guard = self.entries.read();
        let entry = guard.get(key)?;
        let age = entry.stored.elapsed();
        if age >= entry.lifetime {
            return None;
        }
        let mut out = entry.reply.clone();
        out[..2].copy_from_slice(&query[..2]);
        for &offset in &entry.ttl_offsets {
            let field = &mut out[offset..offset + 4];
            let ttl = u32::from_be_bytes(field.try_into().ok()?);
            field.copy_from_slice(&ttl.saturating_sub(age.as_secs() as u32).to_be_bytes());
        }
        Some(out)
    }

    fn put(&self, key: DnsCacheKey, reply: &[u8]) {
        let Some(entry) = CachedDns::parse(reply) else {
            return;
        };
        let mut guard = self.entries.write();
        if guard.len() >= DNS_CACHE_MAX_ENTRIES {
            guard.retain(|_, e| e.stored.elapsed() < e.lifetime);
            if guard.len() >= DNS_CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(key, entry);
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

type ProxyDnsPoolKey = (uuid::Uuid, String, u16, u8, SocketAddr);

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
    map: Mutex<HashMap<DnsCacheKey, InFlightDnsWatch>>,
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
    if !dns_reply_matches(payload, &reply) {
        return Err(anyhow!("Unexpected DNS response"));
    }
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
        proxy.id,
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

fn dns_reply_matches(query: &[u8], reply: &[u8]) -> bool {
    let mut end = 12;
    query.len() >= 12
        && reply.len() >= 12
        && query[..2] == reply[..2]
        && reply[2] & 0x80 != 0
        && query[4..6] == [0, 1]
        && reply[4..6] == [0, 1]
        && skip_dns_name(query, &mut end)
        && query.len() >= end + 4
        && reply.len() >= end + 4
        && query[12..end + 4].eq_ignore_ascii_case(&reply[12..end + 4])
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
        while let Ok(Ok((n, source))) =
            tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await
        {
            if source == dst && dns_reply_matches(payload, &buf[..n]) {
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
    cache_key: DnsCacheKey,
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

    if let Some(cached) = cache.get(&cache_key, &payload) {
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

    let (tx, rx) = tokio::sync::watch::channel::<Option<Option<Vec<u8>>>>(None);
    let existing_rx = {
        use std::collections::hash_map::Entry;
        match inflight.map.lock().entry(cache_key.clone()) {
            Entry::Occupied(entry) => Some(entry.get().clone()),
            Entry::Vacant(entry) => {
                entry.insert(rx);
                None
            }
        }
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
        cache.put(cache_key.clone(), r);
        if let Some(ref domain) = qname {
            for ip in parse_dns_a_records(r) {
                ip_domain_cache.record(ip, domain);
            }
        }
    }

    inflight.map.lock().remove(&cache_key);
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
#[path = "relay_bench.rs"]
mod relay_bench;

#[cfg(test)]
#[path = "wintun_local_test.rs"]
mod wintun_local_test;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sni::sniff_hostname;
    use std::cell::RefCell;
    use std::rc::Rc;

    #[test]
    fn packet_queue_bounds_both_bytes_and_count_and_recovers_after_drain() {
        let mut q = PacketQueue::default();
        let jumbo = Bytes::from(vec![0u8; 32768]);
        q.push_batch(std::iter::repeat_n(jumbo, WINTUN_QUEUE_MAX));
        assert_eq!(q.bytes, WINTUN_QUEUE_BYTES);
        assert_eq!(q.packets.len(), WINTUN_QUEUE_BYTES / 32768);
        let mut batch = VecDeque::new();
        q.take_into(&mut batch);
        assert_eq!(q.bytes, 0);
        q.push_batch(std::iter::repeat_n(Bytes::from_static(b"ack"), WINTUN_QUEUE_MAX + 1));
        assert_eq!(q.packets.len(), WINTUN_QUEUE_MAX);
        assert_eq!(q.bytes, 3 * WINTUN_QUEUE_MAX);
    }

    #[test]
    fn packet_slices_survive_slab_rotation_and_out_of_order_release() {
        let mut slab = BytesMut::new();
        let mut packets = Vec::new();
        for i in 0..128u8 {
            let len = if i % 2 == 0 { 40 } else { 9000 };
            packets.push(copy_packet(&mut slab, &vec![i; len]));
        }
        for (i, packet) in packets.into_iter().enumerate().rev() {
            assert_eq!(packet.len(), if i % 2 == 0 { 40 } else { 9000 });
            assert!(packet.iter().all(|&b| b == i as u8));
        }
    }

    #[test]
    fn snapshots_refresh_across_clones_and_respect_domain_priority() {
        use crate::config::RoutingRule;
        let shared = EngineSharedState::new(AppConfig::default());
        let other = shared.clone();
        let before = shared.compiled_rules();
        assert!(Arc::ptr_eq(&before, &other.compiled_rules()));
        let mut ctx = ConnectionContext {
            process_name: "test.exe".into(),
            process_path: String::new(),
            dst_ip: Ipv4Addr::LOCALHOST,
            dst_port: 2222,
            domain: None,
        };
        assert!(before.direct_without_hostname(&ctx));
        other.config.write().rules.insert(0, RoutingRule::new(
            "Specific", "test.exe", "*.example.test", "2222", RuleAction::Block,
        ));
        let after = shared.compiled_rules();
        assert!(!Arc::ptr_eq(&before, &after));
        assert!(!after.direct_without_hostname(&ctx));
        ctx.domain = Some("host.example.test".into());
        assert_eq!(after.evaluate(&ctx).action, RuleAction::Block);
        ctx.domain = None;
        ctx.dst_port = 2223;
        assert!(after.direct_without_hostname(&ctx));
        shared.config.write().default_action = RuleAction::ActiveProxy;
        ctx.dst_ip = Ipv4Addr::new(192, 0, 2, 10);
        assert!(!other.compiled_rules().direct_without_hostname(&ctx));
    }

    #[derive(Clone)]
    struct LocalUdpOutput(mpsc::UnboundedSender<Option<Vec<u8>>>);

    impl UdpOutput for LocalUdpOutput {
        fn reply(&self, _src: SocketAddrV4, _dst: SocketAddrV4, data: &[u8]) {
            self.0.send(Some(data.to_vec())).unwrap();
        }

        fn unreachable(&self, _pkt: &UdpOutboundPkt) {
            self.0.send(None).unwrap();
        }
    }

    #[tokio::test]
    async fn udp_recovers_from_failed_association_and_control_eof_on_same_flow() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = ProxyProfile::new("local", ProxyProtocol::Socks5, "127.0.0.1",
            listener.local_addr().unwrap().port(), "", "");
        let id = proxy.id;
        let shared = EngineSharedState::new(AppConfig {
            default_action: RuleAction::ActiveProxy,
            active_proxy_id: Some(id),
            proxies: vec![proxy],
            rules: vec![],
            ..AppConfig::default()
        });
        let breaker = Arc::new(Socks5UdpBreaker::new());
        let (tx, rx) = mpsc::channel(8);
        let (sink, mut replies) = mpsc::unbounded_channel();
        let session = tokio::spawn(run_udp_nat_session(
            LocalUdpOutput(sink.clone()), shared.clone(), Arc::new(ProcessResolver::new()),
            Arc::new(IpDomainCache::new()), breaker.clone(), std::process::id(),
            TUN_IP, 0, 0, rx,
        ));
        let packet = |seq| UdpOutboundPkt {
            dst_ip: Ipv4Addr::new(192, 0, 2, 10), dst_port: 2222,
            payload: Bytes::from(vec![seq]), orig_hdr: [0; 96], orig_hdr_len: 28, orig_ihl: 20,
        };
        tokio::time::timeout(Duration::from_secs(6), async {
            tx.send(packet(0)).await.unwrap();
            drop(listener.accept().await.unwrap());
            assert_eq!(replies.recv().await, Some(None));
            assert!(!breaker.can_retry(id));
            tx.send(packet(1)).await.unwrap();
            assert_eq!(replies.recv().await, Some(None));
            breaker.retries.write().get_mut(&id).unwrap().0 = Instant::now();
            for seq in 2..5 {
                tx.send(packet(seq)).await.unwrap();
                let (mut control, _) = listener.accept().await.unwrap();
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let mut greeting = [0; 3];
                control.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                control.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 10];
                control.read_exact(&mut request).await.unwrap();
                assert_eq!(request[1], 3);
                let mut answer = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                answer[8..].copy_from_slice(&udp.local_addr().unwrap().port().to_be_bytes());
                control.write_all(&answer).await.unwrap();
                let mut buf = [0; 64];
                let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                udp.send_to(&buf[..n], peer).await.unwrap();
                assert_eq!(replies.recv().await, Some(Some(vec![seq])));
                if seq == 4 {
                    session.abort();
                    let mut byte = [0];
                    assert_eq!(control.read(&mut byte).await.unwrap(), 0);
                } else {
                    drop(control);
                    // Wait for the reader to release its clone, not a fixed sleep.
                    while sink.strong_count() > 2 {
                        tokio::task::yield_now().await;
                    }
                }
            }
            assert!(session.await.unwrap_err().is_cancelled());
            assert_eq!(shared.logs.lock().back().unwrap().status, "Closed");
            assert_eq!(sink.strong_count(), 1);
        }).await.unwrap();
    }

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
    fn partial_startup_rolls_back_once() {
        let shared = EngineSharedState::new(AppConfig::default());
        *shared.physical_if_index.lock() = Some(123);
        let mut engine = EngineHandle {
            stop_flag: Arc::new(AtomicBool::new(false)),
            waker: Arc::new(PollWaker::new()),
            shared: shared.clone(),
            reader_thread: None,
            worker_thread: None,
            session: None,
            cleanup: Some(|_| {}),
        };
        let mut calls = 0;
        engine.stop_with(|adapter| {
            assert_eq!(adapter, TUN_ADAPTER_NAME);
            calls += 1;
        });
        engine.stop_with(|_| panic!("duplicate cleanup"));
        assert_eq!(calls, 1);
        assert!(shared.physical_if_index.lock().is_none());
        assert!(!shared.running.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn relay_cancels_blocked_peer_on_read_or_write_failure() {
        use std::future::pending;
        for direction in [true, false] {
            let blocked = async { pending::<Result<(), ()>>().await };
            let relay = async {
                if direction {
                    finish_relay(blocked, async { Err(()) }).await;
                } else {
                    finish_relay(async { Err(()) }, blocked).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(1), relay)
                .await
                .unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tcp_bridges_drain_large_responses_after_client_fin() {
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..16 {
            tasks.spawn(check_large_response());
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "long-running local streaming and idle recovery test"]
    async fn stream_survives_idle_and_slow_reader() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = EngineSharedState::new(AppConfig {
            default_action: RuleAction::Direct,
            folders: vec![],
            rules: vec![],
            ..AppConfig::default()
        });
        let (tx, from_client) = mpsc::channel(2);
        let (to_client, mut rx) = mpsc::channel(1);
        let relay = handle_tcp_connection(
            Arc::new(ProcessResolver::new()),
            std::process::id(),
            Ipv4Addr::LOCALHOST,
            0,
            Ipv4Addr::LOCALHOST,
            port,
            from_client,
            to_client,
            shared.clone(),
            Arc::new(IpDomainCache::new()),
            Arc::new(AtomicBool::new(false)),
            0,
            Arc::new(PollWaker::new()),
        );
        let server = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            for seq in 0..200u8 {
                assert_eq!(socket.read_u8().await.unwrap(), seq);
                if seq == 100 {
                    tokio::time::sleep(Duration::from_secs(35)).await;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                socket.write_all(&vec![seq; 131072]).await.unwrap();
            }
        };
        let client = async move {
            for seq in 0..200u8 {
                tx.send(vec![seq]).await.unwrap();
                if seq % 25 == 0 {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                }
                let mut received = 0;
                while received < 131072 {
                    let chunk = rx.recv().await.unwrap();
                    assert!(chunk.iter().all(|&value| value == seq));
                    received += chunk.len();
                }
                assert_eq!(received, 131072);
            }
            drop(tx);
            assert!(rx.recv().await.is_none());
        };
        tokio::time::timeout(Duration::from_secs(85), async {
            tokio::join!(relay, client, server);
        })
        .await
        .unwrap();
        assert_eq!(shared.stats.active_connections.load(Ordering::Relaxed), 0);
    }

    async fn check_large_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let cfg = AppConfig {
            default_action: RuleAction::Direct,
            folders: vec![],
            rules: vec![],
            ..AppConfig::default()
        };
        let shared = EngineSharedState::new(cfg);
        let (tx, from_client) = mpsc::channel(2);
        let (to_client, mut rx) = mpsc::channel(1);
        let relay = handle_tcp_connection(
            Arc::new(ProcessResolver::new()),
            std::process::id(),
            Ipv4Addr::LOCALHOST,
            0,
            Ipv4Addr::LOCALHOST,
            port,
            from_client,
            to_client,
            shared.clone(),
            Arc::new(IpDomainCache::new()),
            Arc::new(AtomicBool::new(false)),
            0,
            Arc::new(PollWaker::new()),
        );
        let server = async {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            s.read_to_end(&mut request).await.unwrap();
            assert_eq!(request.len(), 128 * 8192);
            for i in 0..128 {
                assert!(request[i * 8192..(i + 1) * 8192]
                    .iter()
                    .all(|&n| n == i as u8));
                s.write_all(&vec![i as u8; 32768]).await.unwrap();
            }
        };
        let client = async {
            for i in 0..128 {
                tx.send(vec![i; 8192]).await.unwrap();
            }
            drop(tx);
            let mut response = Vec::new();
            while let Some(part) = rx.recv().await {
                response.extend(part);
                tokio::task::yield_now().await;
            }
            assert_eq!(response.len(), 128 * 32768);
            for (i, block) in response.as_chunks::<32768>().0.iter().enumerate() {
                assert!(block.iter().all(|&n| n == i as u8));
            }
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(relay, client, server);
        })
        .await
        .unwrap();
        assert_eq!(shared.stats.active_connections.load(Ordering::Relaxed), 0);
        assert_eq!(shared.logs.lock()[0].status, "Closed");
    }

    #[test]
    fn dns_rejects_stale_and_unrelated_replies() {
        let q = [1, 2, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1];
        let mut reply = q;
        assert!(!dns_reply_matches(&q, &reply));
        reply[2] |= 128;
        assert!(dns_reply_matches(&q, &reply));
        reply[1] = 3;
        assert!(!dns_reply_matches(&q, &reply));
        reply[1] = 2;
        reply[13] = b'b';
        assert!(!dns_reply_matches(&q, &reply));
    }

    #[test]
    fn dns_cache_rewrites_transaction_id_and_skips_nxdomain() {
        let cache = DnsCache::new();
        let mut q = vec![
            0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1, 0, 1,
        ];
        let key = (uuid::Uuid::nil(), String::new(), q[2..].to_vec());
        let mut r = q.clone();
        r[2] = 0x81;
        r[3] = 0x83;
        cache.put(key.clone(), &r);
        assert!(cache.get(&key, &q).is_none());
        r[3] = 0x80;
        r[7] = 1;
        r.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4]);
        cache.put(key.clone(), &r);
        assert!(cache.get(&key, &q).is_none());
        r[28] = 30;
        cache.put(key.clone(), &r);
        q[..2].copy_from_slice(&[0x12, 0x34]);
        cache.entries.write().get_mut(&key).unwrap().stored -= Duration::from_secs(10);
        let hit = cache.get(&key, &q).unwrap();
        assert_eq!(hit[..2], q[..2]);
        assert_eq!(hit[28], 20);
        let mut other = key.clone();
        other.0 = uuid::Uuid::new_v4();
        assert!(cache.get(&other, &q).is_none());
        cache.entries.write().get_mut(&key).unwrap().stored -= Duration::from_secs(20);
        assert!(cache.get(&key, &q).is_none());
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
