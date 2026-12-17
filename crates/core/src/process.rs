use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::ptr;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

const TABLE_SNAPSHOT_TTL: Duration = Duration::from_millis(25);
const PID_CACHE_TTL: Duration = Duration::from_secs(45);
const LISTEN_CACHE_TTL: Duration = Duration::from_secs(2);
const MIB_TCP_STATE_LISTEN_U32: u32 = 2;

#[derive(Debug, Clone)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub path: String,
}

impl Default for ProcessInfo {
    fn default() -> Self {
        Self {
            pid: 0,
            name: "unknown".to_string(),
            path: String::new(),
        }
    }
}

struct TableSnapshot {
    buf: Vec<u8>,
    captured_at: Option<Instant>,
}

impl TableSnapshot {
    fn new(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
            captured_at: None,
        }
    }

    fn is_fresh(&self) -> bool {
        self.captured_at
            .is_some_and(|ts| ts.elapsed() <= TABLE_SNAPSHOT_TTL && !self.buf.is_empty())
    }
}

pub struct ProcessResolver {
    cache: Mutex<HashMap<u32, (ProcessInfo, Instant)>>,
    tcp_snapshot: Mutex<TableSnapshot>,
    udp_snapshot: Mutex<TableSnapshot>,
    listen_cache: Mutex<HashMap<u16, (Option<u32>, Instant)>>,
}

impl Default for ProcessResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessResolver {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            tcp_snapshot: Mutex::new(TableSnapshot::new(32768)),
            udp_snapshot: Mutex::new(TableSnapshot::new(16384)),
            listen_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn resolve_tcp(&self, src_ip: Ipv4Addr, src_port: u16) -> ProcessInfo {
        let Some(pid) = self.find_tcp_owner_pid(src_ip, src_port) else {
            return ProcessInfo::default();
        };
        self.resolve_pid(pid)
    }

    pub fn resolve_udp(&self, src_ip: Ipv4Addr, src_port: u16) -> ProcessInfo {
        let Some(pid) = self.find_udp_owner_pid(src_ip, src_port) else {
            return ProcessInfo::default();
        };
        self.resolve_pid(pid)
    }

    /// Finds the PID listening on `127.0.0.1:local_port` or `0.0.0.0:local_port`
    /// so local proxy cores (Xray / Sing-box / V2Ray / SSH) never loop back into Wintun.
    pub fn find_listening_tcp_pid(&self, local_port: u16) -> Option<u32> {
        {
            let guard = self.listen_cache.lock();
            if let Some(&(pid, ts)) = guard.get(&local_port) {
                if ts.elapsed() <= LISTEN_CACHE_TTL {
                    return pid;
                }
            }
        }

        let target_port_net = local_port.to_be() as u32;
        let loopback_net = u32::from_ne_bytes([127, 0, 0, 1]);
        let pid = {
            let mut snap = self.tcp_snapshot.lock();
            if !snap.is_fresh() && !refresh_tcp_table(&mut snap) {
                None
            } else {
                search_tcp_listening_pid(&snap.buf, loopback_net, target_port_net).or_else(|| {
                    if refresh_tcp_table(&mut snap) {
                        search_tcp_listening_pid(&snap.buf, loopback_net, target_port_net)
                    } else {
                        None
                    }
                })
            }
        };

        let mut guard = self.listen_cache.lock();
        if guard.len() > 64 {
            guard.retain(|_, (_, ts)| ts.elapsed() <= LISTEN_CACHE_TTL);
        }
        guard.insert(local_port, (pid, Instant::now()));
        pid
    }

    fn find_tcp_owner_pid(&self, src_ip: Ipv4Addr, src_port: u16) -> Option<u32> {
        let target_port_net = src_port.to_be() as u32;
        let target_ip_net = u32::from_ne_bytes(src_ip.octets());

        let mut snap = self.tcp_snapshot.lock();
        if snap.is_fresh() {
            if let Some(pid) = search_tcp_table(&snap.buf, target_ip_net, target_port_net) {
                return Some(pid);
            }
        }
        if !refresh_tcp_table(&mut snap) {
            return None;
        }
        search_tcp_table(&snap.buf, target_ip_net, target_port_net)
    }

    fn find_udp_owner_pid(&self, src_ip: Ipv4Addr, src_port: u16) -> Option<u32> {
        let target_port_net = src_port.to_be() as u32;
        let target_ip_net = u32::from_ne_bytes(src_ip.octets());

        let mut snap = self.udp_snapshot.lock();
        if snap.is_fresh() {
            if let Some(pid) = search_udp_table(&snap.buf, target_ip_net, target_port_net) {
                return Some(pid);
            }
        }
        if !refresh_udp_table(&mut snap) {
            return None;
        }
        search_udp_table(&snap.buf, target_ip_net, target_port_net)
    }

    pub fn resolve_pid(&self, pid: u32) -> ProcessInfo {
        if pid == 0 {
            return ProcessInfo {
                pid: 0,
                name: "System Idle".to_string(),
                path: String::new(),
            };
        }
        if pid == 4 {
            return ProcessInfo {
                pid: 4,
                name: "System".to_string(),
                path: String::new(),
            };
        }

        {
            let cache = self.cache.lock();
            if let Some((info, ts)) = cache.get(&pid) {
                if ts.elapsed() < PID_CACHE_TTL {
                    return info.clone();
                }
            }
        }

        let info = query_process_info(pid).unwrap_or_else(|| ProcessInfo {
            pid,
            name: format!("pid:{pid}"),
            path: String::new(),
        });

        let mut cache = self.cache.lock();
        if cache.len() > 512 {
            cache.retain(|_, (_, ts)| ts.elapsed() < PID_CACHE_TTL);
        }
        cache.insert(pid, (info.clone(), Instant::now()));
        info
    }
}

fn refresh_tcp_table(snap: &mut TableSnapshot) -> bool {
    if snap.buf.is_empty() {
        snap.buf.resize(32768, 0);
    }
    let mut size = snap.buf.len() as u32;
    for _ in 0..3 {
        let ret = unsafe {
            GetExtendedTcpTable(
                if snap.buf.is_empty() {
                    ptr::null_mut()
                } else {
                    snap.buf.as_mut_ptr() as _
                },
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            snap.buf.resize(size as usize + 4096, 0);
            size = snap.buf.len() as u32;
            continue;
        }
        if ret != NO_ERROR {
            return false;
        }
        snap.captured_at = Some(Instant::now());
        return true;
    }
    false
}

fn search_tcp_table(buf: &[u8], target_ip_net: u32, target_port_net: u32) -> Option<u32> {
    if buf.len() < std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() {
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let max_rows = (buf.len() - 4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let count = (table.dwNumEntries as usize).min(max_rows);
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };

    let mut fallback_pid = None;
    for row in rows {
        if (row.dwLocalPort & 0xFFFF) == target_port_net {
            if row.dwLocalAddr == target_ip_net {
                return Some(row.dwOwningPid);
            }
            if row.dwLocalAddr == 0 {
                fallback_pid = Some(row.dwOwningPid);
            }
        }
    }
    fallback_pid
}

fn search_tcp_listening_pid(buf: &[u8], loopback_net: u32, target_port_net: u32) -> Option<u32> {
    if buf.len() < std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() {
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
    let max_rows = (buf.len() - 4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let count = (table.dwNumEntries as usize).min(max_rows);
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };

    for row in rows {
        if row.dwState == MIB_TCP_STATE_LISTEN_U32
            && (row.dwLocalPort & 0xFFFF) == target_port_net
            && (row.dwLocalAddr == loopback_net || row.dwLocalAddr == 0)
        {
            return Some(row.dwOwningPid);
        }
    }
    None
}

fn refresh_udp_table(snap: &mut TableSnapshot) -> bool {
    if snap.buf.is_empty() {
        snap.buf.resize(16384, 0);
    }
    let mut size = snap.buf.len() as u32;
    for _ in 0..3 {
        let ret = unsafe {
            GetExtendedUdpTable(
                if snap.buf.is_empty() {
                    ptr::null_mut()
                } else {
                    snap.buf.as_mut_ptr() as _
                },
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            snap.buf.resize(size as usize + 4096, 0);
            size = snap.buf.len() as u32;
            continue;
        }
        if ret != NO_ERROR {
            return false;
        }
        snap.captured_at = Some(Instant::now());
        return true;
    }
    false
}

fn search_udp_table(buf: &[u8], target_ip_net: u32, target_port_net: u32) -> Option<u32> {
    if buf.len() < std::mem::size_of::<MIB_UDPTABLE_OWNER_PID>() {
        return None;
    }
    let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
    let max_rows = (buf.len() - 4) / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    let count = (table.dwNumEntries as usize).min(max_rows);
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };

    let mut fallback_pid = None;
    for row in rows {
        if (row.dwLocalPort & 0xFFFF) == target_port_net {
            if row.dwLocalAddr == target_ip_net {
                return Some(row.dwOwningPid);
            }
            if row.dwLocalAddr == 0 {
                fallback_pid = Some(row.dwOwningPid);
            }
        }
    }
    fallback_pid
}

fn query_process_info(pid: u32) -> Option<ProcessInfo> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 || len == 0 {
        return None;
    }
    let path = String::from_utf16_lossy(&buf[..len as usize]);
    let name = std::path::Path::new(&path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&path)
        .to_string();

    Some(ProcessInfo { pid, name, path })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    #[test]
    fn resolves_current_process_udp_and_listening_tcp_sockets() {
        let resolver = ProcessResolver::new();
        let self_pid = std::process::id();

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        let udp_info = resolver.resolve_udp(Ipv4Addr::LOCALHOST, udp_port);
        assert_eq!(udp_info.pid, self_pid);

        let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen_port = tcp_listener.local_addr().unwrap().port();
        assert_eq!(resolver.find_listening_tcp_pid(listen_port), Some(self_pid));
    }
}
