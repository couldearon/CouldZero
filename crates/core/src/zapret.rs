use std::mem::size_of;
use std::ptr;
use std::time::Duration;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
    ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_CONNECT,
    SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
    SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_WIN32,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};

#[derive(Debug, Clone, Copy, Default)]
pub struct ZapretStopReport {
    pub stopped_services: usize,
    pub terminated_processes: usize,
    pub still_running: bool,
    pub access_denied: bool,
}

fn utf16_cstr_slice(buf: &[u16]) -> &[u16] {
    match buf.iter().position(|&c| c == 0) {
        Some(len) => &buf[..len],
        None => buf,
    }
}

fn eq_ignore_ascii_case_utf16(slice: &[u16], ascii_lower: &[u8]) -> bool {
    slice.len() == ascii_lower.len() && starts_with_ignore_ascii_case_utf16(slice, ascii_lower)
}

fn starts_with_ignore_ascii_case_utf16(slice: &[u16], ascii_lower: &[u8]) -> bool {
    if slice.len() < ascii_lower.len() {
        return false;
    }
    slice
        .iter()
        .zip(ascii_lower.iter())
        .all(|(&ch, &expected)| ch <= 0x7F && (ch as u8).to_ascii_lowercase() == expected)
}

pub(crate) fn is_zapret_exe_utf16(buf: &[u16]) -> bool {
    let name = utf16_cstr_slice(buf);
    eq_ignore_ascii_case_utf16(name, b"winws.exe")
        || eq_ignore_ascii_case_utf16(name, b"winws2.exe")
}

pub(crate) fn is_zapret_service_name_utf16(buf: &[u16]) -> bool {
    let name = utf16_cstr_slice(buf);
    starts_with_ignore_ascii_case_utf16(name, b"zapret")
        || eq_ignore_ascii_case_utf16(name, b"winws")
        || eq_ignore_ascii_case_utf16(name, b"winws2")
}

/// Checks whether a Zapret (`winws.exe` / `winws2.exe`) process is running using
/// a stack-only ToolHelp snapshot (zero heap allocations).
pub fn is_zapret_running() -> bool {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return false;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

        let mut found = false;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                if is_zapret_exe_utf16(&entry.szExeFile) {
                    found = true;
                    break;
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snap);
        found
    }
}

fn collect_zapret_processes() -> Vec<(u32, u32)> {
    let mut result = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return result;
        }

        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;

        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                if is_zapret_exe_utf16(&entry.szExeFile) {
                    result.push((entry.th32ProcessID, entry.th32ParentProcessID));
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }

        CloseHandle(snap);
    }
    result
}

fn is_last_error_access_denied() -> bool {
    std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
}

unsafe fn stop_matching_services(procs: &[(u32, u32)], report: &mut ZapretStopReport) {
    let scm: SC_HANDLE = OpenSCManagerW(
        ptr::null(),
        ptr::null(),
        SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
    );
    if scm.is_null() {
        if is_last_error_access_denied() {
            report.access_denied = true;
        }
        return;
    }

    let mut bytes_needed: u32 = 0;
    let mut services_returned: u32 = 0;
    let mut resume_handle: u32 = 0;

    let _ = EnumServicesStatusExW(
        scm,
        SC_ENUM_PROCESS_INFO,
        SERVICE_WIN32,
        SERVICE_ACTIVE,
        ptr::null_mut(),
        0,
        &mut bytes_needed,
        &mut services_returned,
        &mut resume_handle,
        ptr::null(),
    );

    if bytes_needed > 0 {
        let total_bytes = bytes_needed as usize + 2048;
        let word_len = total_bytes.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; word_len];
        let buf_bytes = (word_len * size_of::<u64>()) as u32;

        resume_handle = 0;
        services_returned = 0;
        let ok = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            buf.as_mut_ptr() as *mut u8,
            buf_bytes,
            &mut bytes_needed,
            &mut services_returned,
            &mut resume_handle,
            ptr::null(),
        );

        if ok != 0 && services_returned > 0 {
            let max_entries = (buf_bytes as usize) / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
            let count = (services_returned as usize).min(max_entries);
            let entries = std::slice::from_raw_parts(
                buf.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                count,
            );

            for svc in entries {
                let svc_pid = svc.ServiceStatusProcess.dwProcessId;
                let pid_match = svc_pid != 0
                    && procs
                        .iter()
                        .any(|&(pid, parent_pid)| svc_pid == pid || svc_pid == parent_pid);

                let name_match = if !svc.lpServiceName.is_null() {
                    let mut len = 0usize;
                    while len < 256 && *svc.lpServiceName.add(len) != 0 {
                        len += 1;
                    }
                    let name_slice = std::slice::from_raw_parts(svc.lpServiceName, len);
                    is_zapret_service_name_utf16(name_slice)
                } else {
                    false
                };

                if !pid_match && !name_match {
                    continue;
                }

                let hsvc = OpenServiceW(
                    scm,
                    svc.lpServiceName,
                    SERVICE_STOP | SERVICE_QUERY_STATUS,
                );
                if hsvc.is_null() {
                    if is_last_error_access_denied() {
                        report.access_denied = true;
                    }
                    continue;
                }

                let mut svc_status: SERVICE_STATUS = std::mem::zeroed();
                let stopped = ControlService(hsvc, SERVICE_CONTROL_STOP, &mut svc_status);
                if stopped != 0
                    || svc_status.dwCurrentState == SERVICE_STOPPED
                    || svc_status.dwCurrentState == SERVICE_STOP_PENDING
                {
                    report.stopped_services += 1;
                } else if is_last_error_access_denied() {
                    report.access_denied = true;
                }

                CloseServiceHandle(hsvc);
            }
        }
    }

    CloseServiceHandle(scm);
}

/// Stops Zapret Windows services (if active) and terminates any remaining
/// `winws.exe` / `winws2.exe` processes.
pub fn stop_zapret() -> ZapretStopReport {
    let mut report = ZapretStopReport::default();
    let initial_procs = collect_zapret_processes();

    unsafe {
        stop_matching_services(&initial_procs, &mut report);
    }

    if report.stopped_services > 0 {
        for _ in 0..12 {
            if !is_zapret_running() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    let remaining = collect_zapret_processes();
    for (pid, _) in remaining {
        unsafe {
            let mut has_sync = true;
            let mut h = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
            if h.is_null() {
                if is_last_error_access_denied() {
                    report.access_denied = true;
                    continue;
                }
                has_sync = false;
                h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            }

            if h.is_null() {
                if is_last_error_access_denied() {
                    report.access_denied = true;
                }
                continue;
            }

            if TerminateProcess(h, 0) != 0 {
                report.terminated_processes += 1;
                if has_sync {
                    let _ = WaitForSingleObject(h, 300);
                }
            } else if is_last_error_access_denied() {
                report.access_denied = true;
            }

            CloseHandle(h);
        }
    }

    report.still_running = is_zapret_running();
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_utf16_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    #[test]
    fn matches_zapret_executables_case_insensitively() {
        assert!(is_zapret_exe_utf16(&to_utf16_nul("winws.exe")));
        assert!(is_zapret_exe_utf16(&to_utf16_nul("WINWS.EXE")));
        assert!(is_zapret_exe_utf16(&to_utf16_nul("WinWs2.exe")));

        assert!(!is_zapret_exe_utf16(&to_utf16_nul("winws.exe.bak")));
        assert!(!is_zapret_exe_utf16(&to_utf16_nul("mywinws.exe")));
        assert!(!is_zapret_exe_utf16(&to_utf16_nul("chrome.exe")));
        assert!(!is_zapret_exe_utf16(&to_utf16_nul("")));
    }

    #[test]
    fn matches_zapret_service_names() {
        assert!(is_zapret_service_name_utf16(&to_utf16_nul("zapret")));
        assert!(is_zapret_service_name_utf16(&to_utf16_nul("Zapret")));
        assert!(is_zapret_service_name_utf16(&to_utf16_nul("zapret-discord")));
        assert!(is_zapret_service_name_utf16(&to_utf16_nul("winws")));
        assert!(is_zapret_service_name_utf16(&to_utf16_nul("WINWS2")));

        assert!(!is_zapret_service_name_utf16(&to_utf16_nul("WinDefend")));
        assert!(!is_zapret_service_name_utf16(&to_utf16_nul("zap")));
        assert!(!is_zapret_service_name_utf16(&to_utf16_nul("")));
    }

    #[test]
    fn toolhelp_snapshot_smoke_test() {
        let _ = is_zapret_running();
    }
}
