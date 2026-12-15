use crate::config::{ProxyProfile, ProxyProtocol};
use anyhow::{anyhow, Context, Result};
use base64::Engine;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::os::windows::io::AsRawSocket;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use windows_sys::Win32::Networking::WinSock::{setsockopt, IPPROTO_IP, IP_UNICAST_IF, SOCKET};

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

/// Creates a TCP connection explicitly bound to the physical network interface.
pub async fn connect_tcp_physical(addr: SocketAddr, physical_if_index: Option<u32>) -> Result<TcpStream> {
    let sock = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    if let (SocketAddr::V4(_), Some(if_idx)) = (addr, physical_if_index) {
        bind_socket_to_physical_if(sock.as_raw_socket() as u64, if_idx)?;
    }
    let stream = tokio::time::timeout(Duration::from_secs(10), sock.connect(addr))
        .await
        .context("TCP connect timed out")??;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Connects to a target through a configured SOCKS5 or HTTP proxy.
pub async fn connect_via_proxy(
    proxy: &ProxyProfile,
    target: &TargetAddr,
    physical_if_index: Option<u32>,
) -> Result<TcpStream> {
    let proxy_addr = resolve_proxy_addr(&proxy.host, proxy.port).await?;
    let mut stream = connect_tcp_physical(proxy_addr, physical_if_index)
        .await
        .with_context(|| format!("Failed to connect to proxy {}:{}", proxy.host, proxy.port))?;

    match proxy.protocol {
        ProxyProtocol::Socks5 => socks5_handshake(&mut stream, proxy, target).await?,
        ProxyProtocol::Http => http_connect_handshake(&mut stream, proxy, target).await?,
    }

    Ok(stream)
}

async fn resolve_proxy_addr(host: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let host_owned = host.to_string();
    tokio::task::spawn_blocking(move || {
        let addrs: Vec<SocketAddr> = (host_owned.as_str(), port).to_socket_addrs()?.collect();
        addrs
            .iter()
            .copied()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.into_iter().next())
            .ok_or_else(|| anyhow!("Could not resolve proxy host '{host_owned}'"))
    })
    .await?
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

async fn socks5_handshake(
    stream: &mut TcpStream,
    proxy: &ProxyProfile,
    target: &TargetAddr,
) -> Result<()> {
    let has_auth = !proxy.username.is_empty() || !proxy.password.is_empty();
    let methods: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream.write_all(methods).await?;

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    if resp[0] != 0x05 {
        return Err(anyhow!("Invalid SOCKS5 version: {}", resp[0]));
    }
    match resp[1] {
        0x00 => {}
        0x02 => {
            if !has_auth {
                return Err(anyhow!("SOCKS5 proxy requires authentication"));
            }
            let u = proxy.username.as_bytes();
            let p = proxy.password.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err(anyhow!("SOCKS5 username/password too long"));
            }
            let mut auth_req = Vec::with_capacity(3 + u.len() + p.len());
            auth_req.push(0x01);
            auth_req.push(u.len() as u8);
            auth_req.extend_from_slice(u);
            auth_req.push(p.len() as u8);
            auth_req.extend_from_slice(p);
            stream.write_all(&auth_req).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != 0x00 {
                return Err(anyhow!("SOCKS5 authentication failed (wrong login/password)"));
            }
        }
        0xFF => return Err(anyhow!("SOCKS5 proxy rejected authentication methods")),
        other => return Err(anyhow!("Unsupported SOCKS5 auth method: {other}")),
    }

    // CONNECT request
    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        TargetAddr::Ipv4(ip, port) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let hb = host.as_bytes();
            if hb.len() > 255 {
                return Err(anyhow!("Domain name too long for SOCKS5"));
            }
            req.push(0x03);
            req.push(hb.len() as u8);
            req.extend_from_slice(hb);
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(anyhow!("Invalid SOCKS5 reply version"));
    }
    if hdr[1] != 0x00 {
        return Err(anyhow!(
            "SOCKS5 CONNECT failed: 0x{:02X} ({})",
            hdr[1],
            socks5_reply_reason(hdr[1])
        ));
    }

    // Consume BND.ADDR + BND.PORT
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        other => return Err(anyhow!("Unknown SOCKS5 ATYP: {other}")),
    }

    Ok(())
}

async fn http_connect_handshake(
    stream: &mut TcpStream,
    proxy: &ProxyProfile,
    target: &TargetAddr,
) -> Result<()> {
    let target_str = target.display();
    let mut req = format!("CONNECT {target_str} HTTP/1.1\r\nHost: {target_str}\r\n");
    if !proxy.username.is_empty() || !proxy.password.is_empty() {
        let creds = format!("{}:{}", proxy.username, proxy.password);
        let b64 = base64::engine::general_purpose::STANDARD.encode(creds.as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {b64}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    while buf.len() < 8192 {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(anyhow!("HTTP proxy closed connection during CONNECT"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }

    let header = String::from_utf8_lossy(&buf);
    let status_line = header.lines().next().unwrap_or("");
    if !status_line.contains(" 200") {
        return Err(anyhow!("HTTP proxy CONNECT rejected: {status_line}"));
    }
    Ok(())
}

/// Measures single-RTT TCP latency to the proxy server and verifies full auth + tunneling to `1.1.1.1:443`.
pub async fn test_proxy(proxy: &ProxyProfile, physical_if_index: Option<u32>) -> Result<Duration> {
    let proxy_addr = resolve_proxy_addr(&proxy.host, proxy.port).await?;
    let target = TargetAddr::Ipv4(Ipv4Addr::new(1, 1, 1, 1), 443);

    tokio::time::timeout(Duration::from_secs(8), async {
        let start = Instant::now();
        let mut stream = connect_tcp_physical(proxy_addr, physical_if_index)
            .await
            .with_context(|| format!("Failed to connect to proxy {}:{}", proxy.host, proxy.port))?;
        let tcp_rtt = start.elapsed();

        match proxy.protocol {
            ProxyProtocol::Socks5 => socks5_handshake(&mut stream, proxy, &target).await?,
            ProxyProtocol::Http => http_connect_handshake(&mut stream, proxy, &target).await?,
        }
        Ok(tcp_rtt)
    })
    .await
    .context("Proxy test timed out (8s)")?
}
