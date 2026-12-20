use crate::config::{ProxyProfile, ProxyProtocol};
use anyhow::{anyhow, Context, Result};
use base64::Engine;
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::os::windows::io::AsRawSocket;
use std::ptr;
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{OnceCell, Semaphore};
use tokio::task::JoinSet;
use windows_sys::Win32::Networking::WinSock::{
    setsockopt, tcp_keepalive, WSAIoctl, IPPROTO_IP, IP_UNICAST_IF, SIO_KEEPALIVE_VALS, SOCKET,
    SOL_SOCKET, SO_KEEPALIVE, SO_RCVBUF, SO_SNDBUF,
};

const PROXY_DNS_CACHE_TTL: Duration = Duration::from_secs(120);
const PROXY_CONNECT_LIMIT: Duration = Duration::from_secs(8);
const PROXY_ADDRESS_STAGGER: Duration = Duration::from_millis(200);
const UDP_SOCKET_BUF_BYTES: i32 = 512 * 1024;

// Pre-warmed proxy socket pool tuning: saves 3 RTTs on SOCKS5 (TCP + Greeting + Auth)
// and 1 RTT on HTTP CONNECT (TCP) for high-latency proxies (e.g. 150-250ms RTT).
const WARM_POOL_TARGET_SIZE: usize = 4;
const WARM_POOL_MAX_SIZE: usize = 6;
const WARM_SOCKET_MAX_IDLE: Duration = Duration::from_secs(8);

type ProxyDnsKey = (String, u16, Option<u32>);
type ProxyLookup = OnceCell<Result<Vec<SocketAddr>, String>>;
enum ProxyAddrEntry {
    Cached(Vec<SocketAddr>, Instant),
    Pending(Weak<ProxyLookup>),
}
type ProxyAddrCacheMap = HashMap<ProxyDnsKey, ProxyAddrEntry>;
type ProtocolOverrideMap = HashMap<(String, u16), ProxyProtocol>;
type WarmPoolKey = (String, u16, u8, String, String, Option<u32>);

static PROXY_DNS_CACHE: OnceLock<RwLock<ProxyAddrCacheMap>> = OnceLock::new();
static PROTOCOL_OVERRIDES: OnceLock<RwLock<ProtocolOverrideMap>> = OnceLock::new();
static WARM_PROXY_POOL: OnceLock<WarmProxyPool> = OnceLock::new();

fn proxy_dns_cache() -> &'static RwLock<ProxyAddrCacheMap> {
    PROXY_DNS_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn protocol_overrides() -> &'static RwLock<ProtocolOverrideMap> {
    PROTOCOL_OVERRIDES.get_or_init(|| RwLock::new(HashMap::new()))
}

fn warm_proxy_pool() -> &'static WarmProxyPool {
    WARM_PROXY_POOL.get_or_init(WarmProxyPool::new)
}

fn effective_protocol(proxy: &ProxyProfile) -> ProxyProtocol {
    let key = (proxy.host.trim().to_ascii_lowercase(), proxy.port);
    protocol_overrides()
        .read()
        .get(&key)
        .copied()
        .unwrap_or(proxy.protocol)
}

fn record_protocol_override(proxy: &ProxyProfile, proto: ProxyProtocol) {
    let key = (proxy.host.trim().to_ascii_lowercase(), proxy.port);
    protocol_overrides().write().insert(key, proto);
}

struct WarmProxyPool {
    conns: Mutex<HashMap<WarmPoolKey, VecDeque<(TcpStream, Instant)>>>,
    replenish_slots: Semaphore,
}

impl WarmProxyPool {
    fn new() -> Self {
        Self {
            conns: Mutex::new(HashMap::new()),
            replenish_slots: Semaphore::const_new(WARM_POOL_TARGET_SIZE),
        }
    }

    fn make_key(
        proxy: &ProxyProfile,
        proto: ProxyProtocol,
        phys_if: Option<u32>,
    ) -> WarmPoolKey {
        (
            proxy.host.trim().to_ascii_lowercase(),
            proxy.port,
            proto as u8,
            proxy.username.clone(),
            proxy.password.clone(),
            phys_if,
        )
    }

    fn take(&self, key: &WarmPoolKey) -> (Option<TcpStream>, usize) {
        let mut guard = self.conns.lock();
        let Some(q) = guard.get_mut(key) else {
            return (None, 0);
        };
        q.retain(|(_, ts)| ts.elapsed() <= WARM_SOCKET_MAX_IDLE);
        while let Some((stream, _)) = q.pop_back() {
            // Verify socket has not received unexpected EOF or stray bytes while idle
            let mut probe = [0u8; 1];
            match stream.try_read(&mut probe) {
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let rem = q.len();
                    return (Some(stream), rem);
                }
                _ => continue,
            }
        }
        (None, 0)
    }

    fn put(&'static self, key: WarmPoolKey, stream: TcpStream) {
        let mut guard = self.conns.lock();
        let start_cleanup = guard.is_empty();
        if guard.len() > 16 {
            guard.clear();
        }
        let q = guard.entry(key).or_default();
        q.retain(|(_, ts)| ts.elapsed() <= WARM_SOCKET_MAX_IDLE);
        if q.len() < WARM_POOL_MAX_SIZE {
            q.push_back((stream, Instant::now()));
        }
        // Only this task removes empty queues. A new insertion starts a timer
        // exactly when the previous cleanup task has stopped owning the map.
        if start_cleanup {
            tokio::spawn(async move {
                let mut delay = WARM_SOCKET_MAX_IDLE;
                loop {
                    tokio::time::sleep(delay).await;
                    let Some(next) = self.expire_idle(Instant::now()) else {
                        return;
                    };
                    delay = next;
                }
            });
        }
    }

    fn expire_idle(&self, now: Instant) -> Option<Duration> {
        let mut guard = self.conns.lock();
        let mut next = WARM_SOCKET_MAX_IDLE;
        guard.retain(|_, queue| {
            queue.retain(|(_, ts)| now.saturating_duration_since(*ts) < WARM_SOCKET_MAX_IDLE);
            if let Some((_, ts)) = queue.front() {
                next = next.min(WARM_SOCKET_MAX_IDLE - now.saturating_duration_since(*ts));
            }
            !queue.is_empty()
        });
        (!guard.is_empty()).then_some(next)
    }

    fn trigger_replenish(
        &'static self,
        proxy: ProxyProfile,
        proto: ProxyProtocol,
        phys_if: Option<u32>,
        current_idle: usize,
    ) {
        if is_loopback_proxy_host(&proxy.host) {
            // Loopback RTT is <0.05ms; no need to pre-warm local sockets
            return;
        }
        let needed = WARM_POOL_TARGET_SIZE.saturating_sub(current_idle);
        if needed == 0 {
            return;
        }
        for _ in 0..needed.min(2) {
            let Ok(slot) = self.replenish_slots.try_acquire() else {
                break;
            };
            let p_clone = proxy.clone();
            tokio::spawn(async move {
                let res = prepare_warm_proxy_stream(&p_clone, proto, phys_if).await;
                if let Ok(stream) = res {
                    let key = Self::make_key(&p_clone, proto, phys_if);
                    self.put(key, stream);
                }
                drop(slot);
            });
        }
    }
}

async fn prepare_warm_proxy_stream(
    proxy: &ProxyProfile,
    proto: ProxyProtocol,
    phys_if: Option<u32>,
) -> Result<TcpStream> {
    let (mut stream, _) = connect_to_proxy_server(proxy, phys_if).await?;
    if proto == ProxyProtocol::Socks5 {
        tokio::time::timeout(
            Duration::from_secs(6),
            socks5_negotiate_auth(&mut stream, proxy),
        )
        .await
        .context("Warm SOCKS5 auth timed out")??;
    }
    Ok(stream)
}

#[derive(Debug, Clone)]
pub enum TargetAddr {
    Domain(String, u16),
    Ipv4(Ipv4Addr, u16),
}

impl TargetAddr {
    pub fn display(&self) -> String {
        match self {
            TargetAddr::Domain(h, p) => format!("{h}:{p}"),
            TargetAddr::Ipv4(ip, p) => format!("{ip}:{p}"),
        }
    }
}

pub fn is_loopback_proxy_host(host: &str) -> bool {
    let h = host.trim();
    h.eq_ignore_ascii_case("localhost") || h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Binds an IPv4 Windows socket to `physical_if_index` via `IP_UNICAST_IF`
/// so outbound proxy/direct traffic bypasses the Wintun adapter and never loops.
pub fn bind_socket_to_physical_if(raw_socket: u64, physical_if_index: u32) -> Result<()> {
    let idx_be = physical_if_index.to_be();
    let ret = unsafe {
        setsockopt(
            raw_socket as SOCKET,
            IPPROTO_IP,
            IP_UNICAST_IF,
            (&idx_be as *const u32) as *const u8,
            std::mem::size_of::<u32>() as i32,
        )
    };
    if ret != 0 {
        return Err(anyhow!(
            "setsockopt(IP_UNICAST_IF={physical_if_index}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

/// Enlarges WinSock UDP kernel buffers to prevent datagram drops during high-rate bursts.
/// Note: never set SO_RCVBUF manually on TCP sockets on Windows, because Windows disables
/// TCP Receive Window Auto-Tuning when SO_RCVBUF is overridden.
pub fn configure_udp_socket_buffers(raw_socket: u64) {
    let sz = UDP_SOCKET_BUF_BYTES;
    unsafe {
        let _ = setsockopt(
            raw_socket as SOCKET,
            SOL_SOCKET,
            SO_RCVBUF,
            (&sz as *const i32) as *const u8,
            std::mem::size_of::<i32>() as i32,
        );
        let _ = setsockopt(
            raw_socket as SOCKET,
            SOL_SOCKET,
            SO_SNDBUF,
            (&sz as *const i32) as *const u8,
            std::mem::size_of::<i32>() as i32,
        );
    }
}

/// Enables WinSock TCP Keep-Alive (30s idle, 10s retry) so NAT routers and proxy gateways
/// do not silently drop long-lived tunnels (WebSockets, SSE, AI streams, Discord, Telegram).
pub fn configure_tcp_keepalive(raw_socket: u64) {
    let enable: i32 = 1;
    let ka = tcp_keepalive {
        onoff: 1,
        keepalivetime: 30_000,
        keepaliveinterval: 10_000,
    };
    let mut bytes_returned: u32 = 0;
    unsafe {
        let _ = setsockopt(
            raw_socket as SOCKET,
            SOL_SOCKET,
            SO_KEEPALIVE,
            (&enable as *const i32) as *const u8,
            std::mem::size_of::<i32>() as i32,
        );
        let _ = WSAIoctl(
            raw_socket as SOCKET,
            SIO_KEEPALIVE_VALS,
            (&ka as *const tcp_keepalive) as *const _,
            std::mem::size_of::<tcp_keepalive>() as u32,
            ptr::null_mut(),
            0,
            &mut bytes_returned,
            ptr::null_mut(),
            None,
        );
    }
}

/// Creates a TCP connection bound to the physical network interface (unless `addr` is loopback,
/// allowing local proxy cores like `127.0.0.1:1080` / Xray / Sing-box / SSH to work natively).
pub async fn connect_tcp_physical(
    addr: SocketAddr,
    physical_if_index: Option<u32>,
) -> Result<TcpStream> {
    connect_tcp_physical_timeout(addr, physical_if_index, Duration::from_secs(8)).await
}

async fn connect_tcp_physical_timeout(
    addr: SocketAddr,
    physical_if_index: Option<u32>,
    timeout: Duration,
) -> Result<TcpStream> {
    let sock = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    let raw = sock.as_raw_socket();
    if let (SocketAddr::V4(v4), Some(if_idx)) = (addr, physical_if_index) {
        if !v4.ip().is_loopback() {
            bind_socket_to_physical_if(raw, if_idx)?;
        }
    }
    configure_tcp_keepalive(raw);

    let stream = tokio::time::timeout(timeout, sock.connect(addr))
        .await
        .context("TCP connect timed out")??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

async fn connect_to_proxy_server(
    proxy: &ProxyProfile,
    physical_if_index: Option<u32>,
) -> Result<(TcpStream, SocketAddr)> {
    let deadline = tokio::time::Instant::now() + PROXY_CONNECT_LIMIT;
    let addrs = tokio::time::timeout_at(
        deadline,
        resolve_proxy_addrs(&proxy.host, proxy.port, physical_if_index),
    )
    .await
    .context("Proxy DNS lookup timed out")??;
    let per_addr_timeout = if addrs.len() > 1 {
        Duration::from_secs(4)
    } else {
        PROXY_CONNECT_LIMIT
    };
    let attempts = connect_proxy_addrs(&addrs, |addr| {
        connect_tcp_physical_timeout(addr, physical_if_index, per_addr_timeout)
    });
    let cache_key = || {
        (
            proxy.host.trim().to_ascii_lowercase(),
            proxy.port,
            physical_if_index,
        )
    };
    match tokio::time::timeout_at(deadline, attempts)
        .await
        .context("Proxy TCP connect timed out")
        .and_then(|result| result)
    {
        Ok((stream, addr)) => {
            if addrs.first() != Some(&addr) {
                promote_cached_proxy_addr(&cache_key(), addr);
            }
            Ok((stream, addr))
        }
        Err(err) => {
            let key = cache_key();
            let mut cache = proxy_dns_cache().write();
            if matches!(cache.get(&key), Some(ProxyAddrEntry::Cached(ips, _)) if *ips == addrs) {
                cache.remove(&key);
            }
            Err(err).with_context(|| {
                format!("Failed to connect to proxy {}:{}", proxy.host, proxy.port)
            })
        }
    }
}

// Race only TCP establishment, never authentication or application data.
// Keep at most two sockets in flight. JoinSet cancels the loser on drop.
async fn connect_proxy_addrs<F>(
    addrs: &[SocketAddr],
    connect: impl Fn(SocketAddr) -> F,
) -> Result<(TcpStream, SocketAddr)>
where
    F: Future<Output = Result<TcpStream>> + Send + 'static,
{
    if let [addr] = addrs {
        return Ok((connect(*addr).await?, *addr));
    }
    let mut remaining = addrs.iter().copied();
    let mut active = JoinSet::new();
    loop {
        if let Some(addr) = remaining.next() {
            let attempt = connect(addr);
            active.spawn(async move { attempt.await.map(|stream| (stream, addr)) });
        }
        let completed = if active.len() == 1 && remaining.len() > 0 {
            match tokio::time::timeout(PROXY_ADDRESS_STAGGER, active.join_next()).await {
                Ok(result) => result,
                Err(_) => continue,
            }
        } else {
            active.join_next().await
        };
        match completed.context("No addresses resolved for proxy")?? {
            Ok(winner) => return Ok(winner),
            Err(err) if active.is_empty() && remaining.len() == 0 => return Err(err),
            Err(_) => continue,
        }
    }
}

#[derive(Debug)]
enum HandshakeMismatch {
    ServerIsHttp,
    ServerIsSocks5,
    Other(anyhow::Error),
}

/// Connects to a target through a configured SOCKS5 or HTTP proxy.
/// Uses pre-warmed / pre-authenticated proxy sockets when available (cutting 3 RTTs off SOCKS5!)
/// and automatically adapts if the user configured SOCKS5 on an HTTP-only port or vice versa.
pub async fn connect_via_proxy(
    proxy: &ProxyProfile,
    target: &TargetAddr,
    physical_if_index: Option<u32>,
) -> Result<TcpStream> {
    let proto = effective_protocol(proxy);
    let pool = warm_proxy_pool();
    let pool_key = WarmProxyPool::make_key(proxy, proto, physical_if_index);

    // 1. Fast path: pop pre-authenticated SOCKS5 / pre-connected HTTP stream (1 single RTT!)
    let (maybe_warm, rem_idle) = pool.take(&pool_key);
    pool.trigger_replenish(proxy.clone(), proto, physical_if_index, rem_idle);

    if let Some(mut warm_stream) = maybe_warm {
        let warm = tokio::time::timeout(Duration::from_secs(6), async {
            match proto {
                ProxyProtocol::Socks5 => socks5_send_connect(&mut warm_stream, target).await?,
                ProxyProtocol::Http => http_connect_handshake(&mut warm_stream, proxy, target).await?,
            }
            Ok::<_, anyhow::Error>(warm_stream)
        });
        tokio::pin!(warm);
        if matches!(target, TargetAddr::Domain(_, 443) | TargetAddr::Ipv4(_, 443)) {
            // Only race CONNECT. Application bytes go to the winning socket exactly once.
            static BACKUPS: Semaphore = Semaphore::const_new(2);
            tokio::select! {
                result = &mut warm => {
                    if let Ok(Ok(stream)) = result {
                        return Ok(stream);
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(750)) => {
                    if let Ok(_permit) = BACKUPS.try_acquire() {
                        let fresh = connect_fresh(proxy, target, physical_if_index, proto);
                        tokio::pin!(fresh);
                        return tokio::select! {
                            result = &mut warm => match result {
                                Ok(Ok(stream)) => Ok(stream),
                                _ => fresh.await,
                            },
                            result = &mut fresh => match result {
                                Ok(stream) => Ok(stream),
                                Err(err) => match warm.await {
                                    Ok(Ok(stream)) => Ok(stream),
                                    _ => Err(err),
                                },
                            },
                        };
                    }
                    if let Ok(Ok(stream)) = warm.await {
                        return Ok(stream);
                    }
                }
            }
        } else if let Ok(Ok(stream)) = warm.await {
            return Ok(stream);
        }
    }
    connect_fresh(proxy, target, physical_if_index, proto).await
}

async fn connect_fresh(
    proxy: &ProxyProfile,
    target: &TargetAddr,
    physical_if_index: Option<u32>,
    proto: ProxyProtocol,
) -> Result<TcpStream> {
    let pool = warm_proxy_pool();
    // 2. Cold path with automatic SOCKS5 <-> HTTP protocol mismatch recovery
    let (mut stream, proxy_addr) = connect_to_proxy_server(proxy, physical_if_index).await?;
    let res = tokio::time::timeout(
        Duration::from_secs(8),
        handshake_detecting_mismatch(&mut stream, proxy, proto, target),
    )
    .await
    .context("Proxy handshake timed out (8s)")?;

    match res {
        Ok(()) => Ok(stream),
        Err(HandshakeMismatch::ServerIsHttp) => {
            record_protocol_override(proxy, ProxyProtocol::Http);
            let mut fallback = connect_tcp_physical(proxy_addr, physical_if_index).await?;
            tokio::time::timeout(
                Duration::from_secs(8),
                http_connect_handshake(&mut fallback, proxy, target),
            )
            .await
            .context("HTTP fallback handshake timed out")??;
            pool.trigger_replenish(
                proxy.clone(),
                ProxyProtocol::Http,
                physical_if_index,
                0,
            );
            Ok(fallback)
        }
        Err(HandshakeMismatch::ServerIsSocks5) => {
            record_protocol_override(proxy, ProxyProtocol::Socks5);
            let mut fallback = connect_tcp_physical(proxy_addr, physical_if_index).await?;
            tokio::time::timeout(
                Duration::from_secs(8),
                socks5_handshake(&mut fallback, proxy, target),
            )
            .await
            .context("SOCKS5 fallback handshake timed out")??;
            pool.trigger_replenish(
                proxy.clone(),
                ProxyProtocol::Socks5,
                physical_if_index,
                0,
            );
            Ok(fallback)
        }
        Err(HandshakeMismatch::Other(e)) => Err(e),
    }
}

async fn handshake_detecting_mismatch(
    stream: &mut TcpStream,
    proxy: &ProxyProfile,
    proto: ProxyProtocol,
    target: &TargetAddr,
) -> std::result::Result<(), HandshakeMismatch> {
    match proto {
        ProxyProtocol::Socks5 => match socks5_negotiate_auth_checked(stream, proxy).await {
            Ok(()) => socks5_send_connect(stream, target)
                .await
                .map_err(HandshakeMismatch::Other),
            Err(e) => Err(e),
        },
        ProxyProtocol::Http => http_connect_handshake_checked(stream, proxy, target).await,
    }
}

fn promote_cached_proxy_addr(key: &ProxyDnsKey, working: SocketAddr) {
    let mut guard = proxy_dns_cache().write();
    if let Some(ProxyAddrEntry::Cached(addrs, _)) = guard.get_mut(key) {
        if let Some(pos) = addrs.iter().position(|&a| a == working) {
            if pos > 0 {
                addrs.swap(0, pos);
            }
        }
    }
}

async fn resolve_proxy_addrs(
    host: &str,
    port: u16,
    physical_if_index: Option<u32>,
) -> Result<Vec<SocketAddr>> {
    let trimmed = host.trim();
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(vec![SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            port,
        ))]);
    }

    let key = (trimmed.to_ascii_lowercase(), port, physical_if_index);
    cached_proxy_lookup(key, lookup_proxy_addrs(trimmed, port, physical_if_index)).await
}

async fn cached_proxy_lookup(
    key: ProxyDnsKey,
    resolve: impl Future<Output = Result<Vec<SocketAddr>>>,
) -> Result<Vec<SocketAddr>> {
    let lookup = {
        let mut cache = proxy_dns_cache().write();
        let pending = match cache.get(&key) {
            Some(ProxyAddrEntry::Cached(addrs, ts)) if ts.elapsed() <= PROXY_DNS_CACHE_TTL => {
                return Ok(addrs.clone());
            }
            Some(ProxyAddrEntry::Pending(weak)) => weak.upgrade(),
            _ => None,
        };
        if let Some(lookup) = pending {
            lookup
        } else {
            if cache.len() >= 128 {
                cache.retain(|_, entry| match entry {
                    ProxyAddrEntry::Cached(_, ts) => ts.elapsed() <= PROXY_DNS_CACHE_TTL,
                    ProxyAddrEntry::Pending(weak) => weak.strong_count() != 0,
                });
            }
            let lookup = Arc::new(ProxyLookup::new());
            cache.insert(
                key.clone(),
                ProxyAddrEntry::Pending(Arc::downgrade(&lookup)),
            );
            lookup
        }
    };
    // If the caller doing the lookup is cancelled, OnceCell lets a waiter
    // take over. With no remaining waiters the weak entry can be replaced.
    lookup
        .get_or_init(|| async {
            let result = resolve.await.map_err(|err| format!("{err:#}"));
            let mut cache = proxy_dns_cache().write();
            if let Ok(addrs) = &result {
                cache.insert(key, ProxyAddrEntry::Cached(addrs.clone(), Instant::now()));
            } else {
                cache.remove(&key);
            }
            result
        })
        .await
        .clone()
        .map_err(anyhow::Error::msg)
}

async fn lookup_proxy_addrs(
    trimmed: &str,
    port: u16,
    physical_if_index: Option<u32>,
) -> Result<Vec<SocketAddr>> {
    let mut resolved = Vec::new();
    if let Some(if_idx) = physical_if_index {
        if let Ok(ips) = resolve_ipv4_via_physical_dns(trimmed, if_idx).await {
            for ip in ips {
                resolved.push(SocketAddr::V4(SocketAddrV4::new(ip, port)));
            }
        }
    }

    if resolved.is_empty() {
        let host_owned = trimmed.to_string();
        resolved = tokio::task::spawn_blocking(move || -> Result<Vec<SocketAddr>> {
            let mut addrs: Vec<SocketAddr> =
                (host_owned.as_str(), port).to_socket_addrs()?.collect();
            addrs.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
            addrs.dedup();
            if addrs.is_empty() {
                return Err(anyhow!("Could not resolve proxy host '{host_owned}'"));
            }
            Ok(addrs)
        })
        .await??;
    }

    Ok(resolved)
}

async fn resolve_ipv4_via_physical_dns(domain: &str, phys_if_index: u32) -> Result<Vec<Ipv4Addr>> {
    let query = build_simple_a_query(domain)?;
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let raw = sock.as_raw_socket();
    bind_socket_to_physical_if(raw, phys_if_index)?;

    for dns_ip in [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
        let target = SocketAddr::V4(SocketAddrV4::new(dns_ip, 53));
        if sock.send_to(&query, target).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 1024];
        if let Ok(Ok((n, _))) =
            tokio::time::timeout(Duration::from_millis(750), sock.recv_from(&mut buf)).await
        {
            let ips = extract_a_records(&buf[..n]);
            if !ips.is_empty() {
                return Ok(ips);
            }
        }
    }
    Err(anyhow!("Direct DNS lookup failed for {domain}"))
}

fn build_simple_a_query(domain: &str) -> Result<Vec<u8>> {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(anyhow!("Invalid domain"));
    }
    let mut pkt = Vec::with_capacity(32 + trimmed.len());
    pkt.extend_from_slice(&[
        0x5A, 0xC3, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(anyhow!("Invalid domain label"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    Ok(pkt)
}

fn skip_dns_label(pkt: &[u8], pos: &mut usize) -> bool {
    let mut steps = 0usize;
    while steps < 128 {
        if *pos >= pkt.len() {
            return false;
        }
        let b = pkt[*pos];
        if b == 0 {
            *pos += 1;
            return true;
        }
        if (b & 0xC0) == 0xC0 {
            if *pos + 2 > pkt.len() {
                return false;
            }
            *pos += 2;
            return true;
        }
        if (b & 0xC0) != 0 || b > 63 || *pos + 1 + (b as usize) > pkt.len() {
            return false;
        }
        *pos += 1 + (b as usize);
        steps += 1;
    }
    false
}

fn extract_a_records(pkt: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if pkt.len() < 12 || (pkt[3] & 0x0F) != 0 {
        return out;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        if !skip_dns_label(pkt, &mut pos) || pos + 4 > pkt.len() {
            return out;
        }
        pos += 4;
    }
    for _ in 0..an {
        if !skip_dns_label(pkt, &mut pos) || pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            ));
        }
        pos += rdlen;
    }
    out
}

fn socks5_reply_reason(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by proxy ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused by destination",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}

async fn socks5_negotiate_auth(stream: &mut TcpStream, proxy: &ProxyProfile) -> Result<()> {
    match socks5_negotiate_auth_checked(stream, proxy).await {
        Ok(()) => Ok(()),
        Err(HandshakeMismatch::ServerIsHttp) => {
            Err(anyhow!("Proxy responded with HTTP instead of SOCKS5"))
        }
        Err(HandshakeMismatch::ServerIsSocks5) => Err(anyhow!("Unexpected SOCKS5 state")),
        Err(HandshakeMismatch::Other(e)) => Err(e),
    }
}

async fn socks5_negotiate_auth_checked(
    stream: &mut TcpStream,
    proxy: &ProxyProfile,
) -> std::result::Result<(), HandshakeMismatch> {
    let has_auth = !proxy.username.is_empty() || !proxy.password.is_empty();
    let methods: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(methods)
        .await
        .map_err(|e| HandshakeMismatch::Other(e.into()))?;

    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .await
        .map_err(|e| HandshakeMismatch::Other(e.into()))?;
    if resp[0] == b'H' {
        return Err(HandshakeMismatch::ServerIsHttp);
    }
    if resp[0] != 0x05 {
        return Err(HandshakeMismatch::Other(anyhow!(
            "Invalid SOCKS5 version: {}",
            resp[0]
        )));
    }
    match resp[1] {
        0x00 => Ok(()),
        0x02 => {
            if !has_auth {
                return Err(HandshakeMismatch::Other(anyhow!(
                    "SOCKS5 proxy requires authentication"
                )));
            }
            let u = proxy.username.as_bytes();
            let p = proxy.password.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(HandshakeMismatch::Other(anyhow!(
                    "SOCKS5 username/password too long"
                )));
            }
            let mut auth_req = Vec::with_capacity(3 + u.len() + p.len());
            auth_req.push(0x01);
            auth_req.push(u.len() as u8);
            auth_req.extend_from_slice(u);
            auth_req.push(p.len() as u8);
            auth_req.extend_from_slice(p);
            stream
                .write_all(&auth_req)
                .await
                .map_err(|e| HandshakeMismatch::Other(e.into()))?;

            let mut auth_resp = [0u8; 2];
            stream
                .read_exact(&mut auth_resp)
                .await
                .map_err(|e| HandshakeMismatch::Other(e.into()))?;
            if auth_resp[1] != 0x00 {
                return Err(HandshakeMismatch::Other(anyhow!(
                    "SOCKS5 authentication failed (wrong login/password)"
                )));
            }
            Ok(())
        }
        0xFF => Err(HandshakeMismatch::Other(anyhow!(
            "SOCKS5 proxy rejected authentication methods"
        ))),
        other => Err(HandshakeMismatch::Other(anyhow!(
            "Unsupported SOCKS5 auth method: {other}"
        ))),
    }
}

async fn socks5_read_reply_addr(stream: &mut TcpStream) -> Result<(Option<IpAddr>, u16)> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(anyhow!("Invalid SOCKS5 reply version"));
    }
    if hdr[1] != 0x00 {
        return Err(anyhow!(
            "SOCKS5 command failed: 0x{:02X} ({})",
            hdr[1],
            socks5_reply_reason(hdr[1])
        ));
    }

    match hdr[3] {
        0x01 => {
            let mut b = [0u8; 6];
            stream.read_exact(&mut b).await?;
            let ip = IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]));
            let port = u16::from_be_bytes([b[4], b[5]]);
            Ok((Some(ip), port))
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let n = len[0] as usize;
            let mut b = vec![0u8; n + 2];
            stream.read_exact(&mut b).await?;
            let host = std::str::from_utf8(&b[..n]).unwrap_or("");
            let ip = host.parse::<IpAddr>().ok();
            let port = u16::from_be_bytes([b[n], b[n + 1]]);
            Ok((ip, port))
        }
        0x04 => {
            let mut b = [0u8; 18];
            stream.read_exact(&mut b).await?;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&b[..16]);
            let ip = IpAddr::V6(Ipv6Addr::from(oct));
            let port = u16::from_be_bytes([b[16], b[17]]);
            Ok((Some(ip), port))
        }
        other => Err(anyhow!("Unknown SOCKS5 ATYP: {other}")),
    }
}

async fn socks5_send_connect(stream: &mut TcpStream, target: &TargetAddr) -> Result<()> {
    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    append_socks5_target(&mut req, target)?;
    stream.write_all(&req).await?;
    let _ = socks5_read_reply_addr(stream).await?;
    Ok(())
}

async fn socks5_handshake(
    stream: &mut TcpStream,
    proxy: &ProxyProfile,
    target: &TargetAddr,
) -> Result<()> {
    socks5_negotiate_auth(stream, proxy).await?;
    socks5_send_connect(stream, target).await
}

fn append_socks5_target(buf: &mut Vec<u8>, target: &TargetAddr) -> Result<()> {
    match target {
        TargetAddr::Ipv4(ip, port) => {
            buf.push(0x01);
            buf.extend_from_slice(&ip.octets());
            buf.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let hb = host.as_bytes();
            if hb.is_empty() || hb.len() > 255 {
                return Err(anyhow!("Invalid domain length for SOCKS5"));
            }
            buf.push(0x03);
            buf.push(hb.len() as u8);
            buf.extend_from_slice(hb);
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn http_connect_handshake(
    stream: &mut TcpStream,
    proxy: &ProxyProfile,
    target: &TargetAddr,
) -> Result<()> {
    match http_connect_handshake_checked(stream, proxy, target).await {
        Ok(()) => Ok(()),
        Err(HandshakeMismatch::ServerIsSocks5) => {
            Err(anyhow!("Proxy responded with SOCKS5 instead of HTTP"))
        }
        Err(HandshakeMismatch::ServerIsHttp) => Err(anyhow!("Unexpected HTTP state")),
        Err(HandshakeMismatch::Other(e)) => Err(e),
    }
}

/// Lossless HTTP CONNECT handshake that consumes ONLY up to `\r\n\r\n`,
/// preserving any server-speaks-first payload bytes that arrive in the same packet.
async fn http_connect_handshake_checked(
    stream: &mut TcpStream,
    proxy: &ProxyProfile,
    target: &TargetAddr,
) -> std::result::Result<(), HandshakeMismatch> {
    let target_str = target.display();
    let mut req = format!(
        "CONNECT {target_str} HTTP/1.1\r\nHost: {target_str}\r\nProxy-Connection: keep-alive\r\n"
    );
    if !proxy.username.is_empty() || !proxy.password.is_empty() {
        let creds = format!("{}:{}", proxy.username, proxy.password);
        let b64 = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {b64}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| HandshakeMismatch::Other(e.into()))?;

    let mut accum = Vec::with_capacity(256);
    let mut peek_buf = [0u8; 2048];

    loop {
        if accum.len() >= 8192 {
            return Err(HandshakeMismatch::Other(anyhow!(
                "HTTP proxy CONNECT response header exceeded 8 KiB"
            )));
        }
        let n = stream
            .peek(&mut peek_buf)
            .await
            .map_err(|e| HandshakeMismatch::Other(e.into()))?;
        if n == 0 {
            return Err(HandshakeMismatch::Other(anyhow!(
                "HTTP proxy closed connection during CONNECT"
            )));
        }
        if accum.is_empty() && peek_buf[0] == 0x05 {
            return Err(HandshakeMismatch::ServerIsSocks5);
        }

        if let Some(need_from_peek) = find_header_end_across(&accum, &peek_buf[..n]) {
            let prev_len = accum.len();
            accum.resize(prev_len + need_from_peek, 0);
            stream
                .read_exact(&mut accum[prev_len..])
                .await
                .map_err(|e| HandshakeMismatch::Other(e.into()))?;
            break;
        }

        let prev_len = accum.len();
        accum.resize(prev_len + n, 0);
        stream
            .read_exact(&mut accum[prev_len..])
            .await
            .map_err(|e| HandshakeMismatch::Other(e.into()))?;
    }

    let header = String::from_utf8_lossy(&accum);
    let status_line = header.lines().next().unwrap_or("");
    let is_ok = status_line
        .split_whitespace()
        .nth(1)
        .is_some_and(|code| code == "200");
    if !is_ok {
        return Err(HandshakeMismatch::Other(anyhow!(
            "HTTP proxy CONNECT rejected: {status_line}"
        )));
    }
    Ok(())
}

fn find_header_end_across(accum: &[u8], peeked: &[u8]) -> Option<usize> {
    let tail_start = accum.len().saturating_sub(3);
    let tail = &accum[tail_start..];
    let total = tail.len() + peeked.len();
    if total < 4 {
        return None;
    }
    for end_idx in 4..=total {
        let b0 = byte_at(tail, peeked, end_idx - 4);
        let b1 = byte_at(tail, peeked, end_idx - 3);
        let b2 = byte_at(tail, peeked, end_idx - 2);
        let b3 = byte_at(tail, peeked, end_idx - 1);
        if [b0, b1, b2, b3] == *b"\r\n\r\n" {
            return Some(end_idx - tail.len());
        }
    }
    None
}

#[inline]
fn byte_at(a: &[u8], b: &[u8], idx: usize) -> u8 {
    if idx < a.len() {
        a[idx]
    } else {
        b[idx - a.len()]
    }
}

/// RFC 1928 SOCKS5 `UDP ASSOCIATE` session keeping the TCP control socket alive
/// and relaying encapsulated UDP datagrams through the proxy's UDP endpoint.
pub struct Socks5UdpRelay {
    ctrl_stream: TcpStream,
    pub udp_socket: Arc<UdpSocket>,
    pub relay_addr: SocketAddr,
}

impl Socks5UdpRelay {
    pub async fn connect(proxy: &ProxyProfile, physical_if_index: Option<u32>) -> Result<Self> {
        if effective_protocol(proxy) != ProxyProtocol::Socks5 {
            return Err(anyhow!("HTTP proxies do not support UDP relay"));
        }

        let (mut ctrl_stream, proxy_addr) =
            connect_to_proxy_server(proxy, physical_if_index).await?;

        let (udp_socket, relay_addr) = tokio::time::timeout(Duration::from_secs(5), async {
            socks5_negotiate_auth(&mut ctrl_stream, proxy).await?;

            let bind_addr = match proxy_addr {
                SocketAddr::V4(v4) if v4.ip().is_loopback() => "127.0.0.1:0",
                SocketAddr::V4(_) => "0.0.0.0:0",
                SocketAddr::V6(v6) if v6.ip().is_loopback() => "[::1]:0",
                SocketAddr::V6(_) => "[::]:0",
            };
            let udp_sock = UdpSocket::bind(bind_addr).await?;
            let raw_udp = udp_sock.as_raw_socket();
            configure_udp_socket_buffers(raw_udp);
            if let (SocketAddr::V4(v4), Some(if_idx)) = (proxy_addr, physical_if_index) {
                if !v4.ip().is_loopback() {
                    bind_socket_to_physical_if(raw_udp, if_idx)?;
                }
            }

            // CMD = 0x03 (UDP ASSOCIATE) with 0.0.0.0:0 client hint (NAT-friendly per RFC 1928)
            let req = [0x05u8, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            ctrl_stream.write_all(&req).await?;

            let (bnd_ip, bnd_port) = socks5_read_reply_addr(&mut ctrl_stream).await?;
            if bnd_port == 0 {
                return Err(anyhow!("SOCKS5 UDP ASSOCIATE returned port 0"));
            }
            let effective_ip = resolve_socks5_udp_relay_ip(proxy_addr.ip(), bnd_ip);
            Ok::<_, anyhow::Error>((Arc::new(udp_sock), SocketAddr::new(effective_ip, bnd_port)))
        })
        .await
        .context("SOCKS5 UDP ASSOCIATE timed out")??;

        Ok(Self {
            ctrl_stream,
            udp_socket,
            relay_addr,
        })
    }

    /// The UDP association ends when its TCP control connection is closed.
    pub(crate) async fn wait_control_closed(&self) {
        let mut buf = [0u8; 256];
        while self.ctrl_stream.readable().await.is_ok() {
            match self.ctrl_stream.try_read(&mut buf) {
                Ok(0) => return,
                Ok(_) => continue,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(_) => return,
            }
        }
    }

    pub async fn send_datagram(&self, target: &TargetAddr, payload: &[u8]) -> Result<()> {
        let frame = encode_socks5_udp_frame(target, payload)?;
        self.udp_socket.send_to(&frame, self.relay_addr).await?;
        Ok(())
    }
}

fn resolve_socks5_udp_relay_ip(proxy_ip: IpAddr, bnd_ip: Option<IpAddr>) -> IpAddr {
    let Some(ip) = bnd_ip else {
        return proxy_ip;
    };
    if ip.is_unspecified() {
        return proxy_ip;
    }
    if let (IpAddr::V4(p4), IpAddr::V4(b4)) = (proxy_ip, ip) {
        if !p4.is_private() && !p4.is_loopback() && (b4.is_private() || b4.is_loopback()) {
            return proxy_ip;
        }
    }
    ip
}

pub fn encode_socks5_udp_frame(target: &TargetAddr, payload: &[u8]) -> Result<Vec<u8>> {
    let mut frame = Vec::with_capacity(16 + payload.len());
    frame.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG=0
    append_socks5_target(&mut frame, target)?;
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Parses an incoming SOCKS5 UDP relay frame and returns `(src_ipv4, src_port, payload_slice)`.
pub fn decode_socks5_udp_frame(frame: &[u8]) -> Option<(Ipv4Addr, u16, &[u8])> {
    if frame.len() < 10 || frame[2] != 0x00 {
        return None;
    }
    match frame[3] {
        0x01 => {
            let ip = Ipv4Addr::new(frame[4], frame[5], frame[6], frame[7]);
            let port = u16::from_be_bytes([frame[8], frame[9]]);
            Some((ip, port, &frame[10..]))
        }
        0x03 => {
            let dlen = frame[4] as usize;
            if frame.len() < 5 + dlen + 2 {
                return None;
            }
            let host = std::str::from_utf8(&frame[5..5 + dlen]).ok()?;
            let ip = host.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
            let port = u16::from_be_bytes([frame[5 + dlen], frame[6 + dlen]]);
            Some((ip, port, &frame[7 + dlen..]))
        }
        _ => None,
    }
}

/// Measures single-RTT TCP latency to the proxy server and verifies full auth + tunneling.
/// Automatically adapts protocol mismatch and falls back to domain target if raw IP is restricted.
pub async fn test_proxy(proxy: &ProxyProfile, physical_if_index: Option<u32>) -> Result<Duration> {
    tokio::time::timeout(Duration::from_secs(8), async {
        let start = Instant::now();
        let (mut stream, proxy_addr) = connect_to_proxy_server(proxy, physical_if_index).await?;
        let tcp_rtt = start.elapsed();

        let mut proto = effective_protocol(proxy);
        let ip_target = TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443);
        let first_try =
            handshake_detecting_mismatch(&mut stream, proxy, proto, &ip_target).await;

        match first_try {
            Ok(()) => return Ok(tcp_rtt),
            Err(HandshakeMismatch::ServerIsHttp) => {
                proto = ProxyProtocol::Http;
                record_protocol_override(proxy, proto);
            }
            Err(HandshakeMismatch::ServerIsSocks5) => {
                proto = ProxyProtocol::Socks5;
                record_protocol_override(proxy, proto);
            }
            Err(HandshakeMismatch::Other(ref e)) => {
                let msg = e.to_string();
                if msg.contains("authentication") || msg.contains("407") {
                    return Err(anyhow!("{e}"));
                }
            }
        }

        // Retry with detected protocol + domain target for domain-only HTTP/SOCKS5 proxies
        let mut stream2 = connect_tcp_physical(proxy_addr, physical_if_index).await?;
        let dom_target = TargetAddr::Domain("cp.cloudflare.com".to_string(), 443);
        match proto {
            ProxyProtocol::Socks5 => socks5_handshake(&mut stream2, proxy, &dom_target).await?,
            ProxyProtocol::Http => http_connect_handshake(&mut stream2, proxy, &dom_target).await?,
        }
        Ok(tcp_rtt)
    })
    .await
    .context("Proxy test timed out (8s)")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn staggered_connect_cancels_stalled_address_after_loopback_wins() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = listener.local_addr().unwrap();
        let stalled = SocketAddr::from(([127, 0, 0, 2], good.port()));
        let addrs = [stalled, good];
        let slot = Arc::new(Semaphore::new(1));
        let attempts = connect_proxy_addrs(&addrs, |addr| {
            let slot = Arc::clone(&slot);
            async move {
                if addr == stalled {
                    let _held = slot.acquire().await.unwrap();
                    return std::future::pending().await;
                }
                assert_eq!(slot.available_permits(), 0);
                connect_tcp_physical(addr, None).await
            }
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            let (stream, addr) = attempts.await.unwrap();
            assert_eq!(addr, good);
            assert_eq!(stream.peer_addr().unwrap(), good);
            let _released = slot.acquire().await.unwrap();
        })
        .await
        .expect("stalled TCP attempt was not cancelled");
    }

    #[tokio::test]
    async fn concurrent_proxy_lookups_share_one_result_and_retry_failures() {
        let key = ("shared.test".to_string(), 1080, None);
        let addr = SocketAddr::from(([127, 0, 0, 1], 1080));
        let first = cached_proxy_lookup(key.clone(), async {
            tokio::task::yield_now().await;
            Err(anyhow!("temporary lookup error"))
        });
        let second = cached_proxy_lookup(key.clone(), async {
            panic!("another lookup was started for the same host");
        });
        let (first, second) = tokio::join!(biased; first, second);
        assert_eq!(first.unwrap_err().to_string(), "temporary lookup error");
        assert_eq!(second.unwrap_err().to_string(), "temporary lookup error");
        let result = cached_proxy_lookup(key, async { Ok(vec![addr]) })
            .await
            .unwrap();
        assert_eq!(result, [addr]);
    }

    #[tokio::test]
    async fn proxy_lookup_waiter_takes_over_after_cancellation() {
        let key = ("cancelled.test".to_string(), 1080, None);
        let addr = SocketAddr::from(([127, 0, 0, 1], 1080));
        let cancelled = async {
            tokio::select! {
                biased;
                _ = cached_proxy_lookup(key.clone(), std::future::pending()) => unreachable!(),
                _ = tokio::task::yield_now() => {}
            }
        };
        let waiting = cached_proxy_lookup(key.clone(), async { Ok(vec![addr]) });
        let (_, result) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(biased; cancelled, waiting)
        })
        .await
        .expect("waiter was left blocked after cancellation");
        assert_eq!(result.unwrap(), [addr]);
    }

    #[tokio::test]
    async fn expired_warm_socket_is_closed_without_another_checkout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let pool = WarmProxyPool::new();
        let key = (
            "local".to_string(),
            addr.port(),
            0,
            String::new(),
            String::new(),
            None,
        );
        let now = Instant::now();
        pool.conns
            .lock()
            .insert(key, VecDeque::from([(stream, now)]));
        assert_eq!(pool.expire_idle(now), Some(WARM_SOCKET_MAX_IDLE));
        assert_eq!(pool.expire_idle(now + WARM_SOCKET_MAX_IDLE), None);
        assert!(pool.conns.lock().is_empty());
        let n = tokio::time::timeout(Duration::from_secs(1), peer.read(&mut [0u8]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn stalled_idle_socks_connection_uses_fresh_https_tunnel() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proxy = ProxyProfile::new("test", ProxyProtocol::Socks5, "127.0.0.1", addr.port(), "", "");
        let idle = TcpStream::connect(addr).await.unwrap();
        let (mut stalled, _) = listener.accept().await.unwrap();
        let key = WarmProxyPool::make_key(&proxy, proxy.protocol, None);
        warm_proxy_pool().put(key, idle);
        let server = async {
            let mut request = [0; 10];
            stalled.read_exact(&mut request).await.unwrap();
            let (mut fresh, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            fresh.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            fresh.write_all(&[5, 0]).await.unwrap();
            let mut retry = [0; 10];
            fresh.read_exact(&mut retry).await.unwrap();
            assert_eq!(request, retry);
            fresh.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 1, 187]).await.unwrap();
            assert_eq!(fresh.read_u8().await.unwrap(), 42);
            assert_eq!(stalled.read(&mut request).await.unwrap(), 0);
        };
        let client = async {
            let target = TargetAddr::Ipv4(Ipv4Addr::LOCALHOST, 443);
            let mut stream = connect_via_proxy(&proxy, &target, None).await.unwrap();
            stream.write_u8(42).await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(server, client);
        }).await.unwrap();
    }

    #[test]
    fn encodes_and_decodes_socks5_udp_frames_and_rewrites_nat_relay_ip() {
        let target = TargetAddr::Ipv4(Ipv4Addr::new(8, 8, 8, 8), 53);
        let payload = b"hello-udp";
        let frame = encode_socks5_udp_frame(&target, payload).unwrap();
        let (ip, port, body) = decode_socks5_udp_frame(&frame).unwrap();
        assert_eq!(ip, Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(port, 53);
        assert_eq!(body, payload);

        let mut frag = frame.clone();
        frag[2] = 1;
        assert!(decode_socks5_udp_frame(&frag).is_none());

        let pub_proxy = IpAddr::V4(Ipv4Addr::new(185, 20, 30, 40));
        assert_eq!(
            resolve_socks5_udp_relay_ip(pub_proxy, Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))),
            pub_proxy
        );
        assert_eq!(
            resolve_socks5_udp_relay_ip(
                pub_proxy,
                Some(IpAddr::V4(Ipv4Addr::new(172, 17, 0, 2)))
            ),
            pub_proxy
        );
        let dedicated_relay = IpAddr::V4(Ipv4Addr::new(185, 20, 30, 41));
        assert_eq!(
            resolve_socks5_udp_relay_ip(pub_proxy, Some(dedicated_relay)),
            dedicated_relay
        );
    }

    #[tokio::test]
    async fn http_connect_handshake_preserves_trailing_server_banner_across_split_chunks() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 256];
            let _ = sock.read(&mut req_buf).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            sock.write_all(b"\nSSH-2.0-ServerBanner\r\n").await.unwrap();
        });

        let profile = ProxyProfile::new(
            "LocalHTTP",
            ProxyProtocol::Http,
            "127.0.0.1",
            addr.port(),
            "user",
            "pass",
        );
        let target = TargetAddr::Domain("example.com".to_string(), 22);
        let mut stream = connect_via_proxy(&profile, &target, Some(99999))
            .await
            .expect("Loopback HTTP proxy should connect and complete handshake");

        let mut banner = vec![0u8; 22];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"SSH-2.0-ServerBanner\r\n");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn auto_recovers_when_socks5_profile_points_to_http_only_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1st connection receives SOCKS5 greeting [0x05, ...] -> reject with HTTP 400
            let (mut s1, _) = listener.accept().await.unwrap();
            let mut b1 = [0u8; 16];
            let _ = s1.read(&mut b1).await.unwrap();
            s1.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                .await
                .unwrap();

            // 2nd connection automatically arrives as HTTP CONNECT -> accept with 200 OK
            let (mut s2, _) = listener.accept().await.unwrap();
            let mut b2 = [0u8; 256];
            let n = s2.read(&mut b2).await.unwrap();
            let req = String::from_utf8_lossy(&b2[..n]);
            assert!(req.starts_with("CONNECT example.com:443 HTTP/1.1"));
            s2.write_all(b"HTTP/1.1 200 OK\r\n\r\npong").await.unwrap();
        });

        // Misconfigured as Socks5 on an HTTP-only port
        let profile = ProxyProfile::new(
            "MisconfiguredSocks",
            ProxyProtocol::Socks5,
            "127.0.0.1",
            addr.port(),
            "u",
            "p",
        );
        let target = TargetAddr::Domain("example.com".to_string(), 443);
        let mut stream = connect_via_proxy(&profile, &target, None)
            .await
            .expect("Should auto-detect HTTP proxy and recover seamlessly");

        let mut out = [0u8; 4];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"pong");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_udp_associate_relays_bidirectional_datagrams() {
        let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = udp_echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (n, peer) = udp_echo.recv_from(&mut buf).await.unwrap();
            udp_echo.send_to(&buf[..n], peer).await.unwrap();
        });

        let relay_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay_port = relay_udp.local_addr().unwrap().port();
        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let (n, client_udp_addr) = relay_udp.recv_from(&mut buf).await.unwrap();
            let (dst_ip, dst_port, payload) = decode_socks5_udp_frame(&buf[..n]).unwrap();
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            upstream
                .send_to(payload, SocketAddr::V4(SocketAddrV4::new(dst_ip, dst_port)))
                .await
                .unwrap();
            let (rn, _) = upstream.recv_from(&mut buf).await.unwrap();
            let resp_frame =
                encode_socks5_udp_frame(&TargetAddr::Ipv4(dst_ip, dst_port), &buf[..rn]).unwrap();
            relay_udp.send_to(&resp_frame, client_udp_addr).await.unwrap();
        });

        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_addr = socks_listener.local_addr().unwrap();
        let socks_ctrl = tokio::spawn(async move {
            let (mut s, _) = socks_listener.accept().await.unwrap();
            let mut greet = [0u8; 4];
            let _ = s.read(&mut greet).await.unwrap();
            s.write_all(&[0x05, 0x02]).await.unwrap();
            let mut auth = [0u8; 32];
            let _ = s.read(&mut auth).await.unwrap();
            s.write_all(&[0x01, 0x00]).await.unwrap();
            let mut assoc = [0u8; 10];
            s.read_exact(&mut assoc).await.unwrap();
            assert_eq!(assoc[1], 0x03);
            let mut rep = vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0];
            rep.extend_from_slice(&relay_port.to_be_bytes());
            s.write_all(&rep).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let profile = ProxyProfile::new(
            "LocalSocksUDP",
            ProxyProtocol::Socks5,
            "127.0.0.1",
            socks_addr.port(),
            "alice",
            "secret",
        );
        let relay = Socks5UdpRelay::connect(&profile, None).await.unwrap();
        assert_eq!(
            relay.relay_addr,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), relay_port)
        );

        let SocketAddr::V4(echo_v4) = echo_addr else {
            panic!("expected v4");
        };
        relay
            .send_datagram(
                &TargetAddr::Ipv4(*echo_v4.ip(), echo_v4.port()),
                b"ping-over-socks5-udp",
            )
            .await
            .unwrap();

        let mut rbuf = [0u8; 256];
        let (rn, _) = relay.udp_socket.recv_from(&mut rbuf).await.unwrap();
        let (src_ip, src_port, body) = decode_socks5_udp_frame(&rbuf[..rn]).unwrap();
        assert_eq!(src_ip, *echo_v4.ip());
        assert_eq!(src_port, echo_v4.port());
        assert_eq!(body, b"ping-over-socks5-udp");

        echo_task.await.unwrap();
        relay_task.await.unwrap();
        socks_ctrl.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), relay.wait_control_closed())
            .await
            .expect("UDP association did not observe the TCP control socket closing");
    }
}
