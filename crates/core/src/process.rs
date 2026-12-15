use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::ptr;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};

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

pub struct ProcessResolver {
    cache: Mutex<HashMap<u32, (ProcessInfo, Instant)>>,
    table_buf: Mutex<Vec<u8>>,
}

impl ProcessResolver {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            table_buf: Mutex::new(Vec::with_capacity(16384)),
        }
    }

    pub fn resolve_tcp(&self, src_ip: Ipv4Addr, src_port: u16) -> ProcessInfo {
        let Some(pid) = self.find_tcp_owner_pid(src_ip, src_port) else {
            return ProcessInfo::default();
        };
        self.resolve_pid(pid)
    }

    fn find_tcp_owner_pid(&self, src_ip: Ipv4Addr, src_port: u16) -> Option<u32> {
        let mut buf = self.table_buf.lock();
        let mut size = buf.len() as u32;
        let target_port_net = src_port.to_be() as u32;
        let target_ip_net = u32::from_ne_bytes(src_ip.octets());

        for _ in 0..3 {
            let ret = unsafe {
                GetExtendedTcpTable(
                    if buf.is_empty() {
                        ptr::null_mut()
                    } else {
                        buf.as_mut_ptr() as _
                    },
                    &mut size,
                    0,
                    AF_INET as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if ret == ERROR_INSUFFICIENT_BUFFER {
                buf.resize(size as usize + 1024, 0);
                continue;
            }
            if ret != NO_ERROR {
                return None;
            }

            let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
            let count = table.dwNumEntries as usize;
            let rows = unsafe {
                std::slice::from_raw_parts(
                    table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
                    count,
                )
            };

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
            return fallback_pid;
        }
        None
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
                if ts.elapsed() < Duration::from_secs(30) {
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
        if cache.len() > 256 {
            cache.retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(30));
        }
        cache.insert(pid, (info.clone(), Instant::now()));
        info
    }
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
