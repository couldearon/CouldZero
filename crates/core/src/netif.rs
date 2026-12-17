use anyhow::{anyhow, Context, Result};
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::ptr;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetBestInterface, GetIpAddrTable, MIB_IPADDRTABLE,
};

const CREATE_NO_WINDOW: u32 = 0x08000000;

pub const TUN_ADAPTER_NAME: &str = "CouldZero";
pub const TUN_IP: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
pub const TUN_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
pub const TUN_MASK: &str = "255.255.255.0";

#[derive(Debug, Clone, Copy)]
pub struct PhysicalInterface {
    pub if_index: u32,
    pub ipv4: Option<Ipv4Addr>,
}

/// Finds the Windows interface index and primary IPv4 address of the real default
/// internet interface BEFORE we add our TUN default route.
pub fn find_default_physical_interface() -> Result<PhysicalInterface> {
    let mut if_index: u32 = 0;
    // Route to 1.1.1.1 (0x01010101)
    let dst = u32::from_ne_bytes([1, 1, 1, 1]);
    let ret = unsafe { GetBestInterface(dst, &mut if_index) };
    if ret != NO_ERROR || if_index == 0 {
        return Err(anyhow!(
            "GetBestInterface failed with error code {ret}. Check your internet connection."
        ));
    }
    let ipv4 = find_interface_ipv4(if_index);
    Ok(PhysicalInterface { if_index, ipv4 })
}

pub fn find_interface_ipv4(if_index: u32) -> Option<Ipv4Addr> {
    let mut buf = vec![0u8; 4096];
    let mut size = buf.len() as u32;
    for _ in 0..3 {
        let ret = unsafe {
            GetIpAddrTable(
                if buf.is_empty() {
                    ptr::null_mut()
                } else {
                    buf.as_mut_ptr() as *mut MIB_IPADDRTABLE
                },
                &mut size,
                0,
            )
        };
        if ret == ERROR_INSUFFICIENT_BUFFER {
            buf.resize(size as usize + 512, 0);
            continue;
        }
        if ret != NO_ERROR {
            return None;
        }
        let table = unsafe { &*(buf.as_ptr() as *const MIB_IPADDRTABLE) };
        let count = table.dwNumEntries as usize;
        let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count) };
        for row in rows {
            if row.dwIndex == if_index && row.dwAddr != 0 {
                let ip = Ipv4Addr::from(row.dwAddr.to_ne_bytes());
                if !ip.is_unspecified() && !ip.is_loopback() {
                    return Some(ip);
                }
            }
        }
        return None;
    }
    None
}

/// Configures IPv4 address, MTU, DNS and low-metric default route on the Wintun adapter.
pub fn configure_tun_interface(adapter_name: &str, dns_ip: &str) -> Result<()> {
    run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "address",
        &format!("name={adapter_name}"),
        "source=static",
        &format!("address={TUN_IP}"),
        &format!("mask={TUN_MASK}"),
        &format!("gateway={TUN_GATEWAY}"),
        "gwmetric=5",
    ])
    .context("Failed to assign IPv4 address to CouldZero TUN adapter")?;

    // Align OS subinterface MTU to 1500 so UDP/TCP apps never emit oversized packets (>1500 B)
    let _ = run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "subinterface",
        adapter_name,
        "mtu=1500",
        "store=active",
    ]);

    let dns_only_ip = dns_ip.split(':').next().unwrap_or("1.1.1.1");
    let _ = run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "dnsservers",
        &format!("name={adapter_name}"),
        "source=static",
        &format!("address={dns_only_ip}"),
        "validate=no",
    ]);

    let _ = run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "interface",
        adapter_name,
        "metric=5",
    ]);

    let gw_str = TUN_GATEWAY.to_string();
    for prefix in ["0.0.0.0/1", "128.0.0.0/1"] {
        let _ = run_netsh(&["interface", "ipv4", "delete", "route", prefix, adapter_name]);
        run_netsh(&[
            "interface",
            "ipv4",
            "add",
            "route",
            &format!("prefix={prefix}"),
            &format!("interface={adapter_name}"),
            &format!("nexthop={gw_str}"),
            "metric=5",
            "store=active",
        ])
        .with_context(|| format!("Failed to add split-default route {prefix}"))?;
    }

    flush_dns_cache();
    Ok(())
}

/// Removes any lingering routes associated with the TUN interface.
pub fn cleanup_tun_routes(adapter_name: &str) {
    for prefix in ["0.0.0.0/1", "128.0.0.0/1", "0.0.0.0/0"] {
        let _ = run_netsh(&["interface", "ipv4", "delete", "route", prefix, adapter_name]);
    }
    flush_dns_cache();
}

fn flush_dns_cache() {
    let _ = Command::new("ipconfig")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

fn run_netsh(args: &[&str]) -> Result<()> {
    let output = Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("Failed to execute netsh")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(anyhow!(
            "netsh {:?} failed ({}): {} {}",
            args,
            output.status,
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}
