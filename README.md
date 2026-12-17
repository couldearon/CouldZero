# CouldZero

CouldZero is a Windows client for your SOCKS5 or HTTP CONNECT proxy. Add your server, choose routing rules, and connect with one click. It uses Wintun to capture traffic.

## Features

- SOCKS5 and HTTP CONNECT profiles with optional username and password authentication.
- Routing rules by app, domain, IPv4 address, subnet, or port. Send matching traffic through a proxy, route it directly, or block it.
- Built-in rule sets for Discord, YouTube, Telegram, and other services, plus a live connection log.

The IPv4 tunnel handles TCP, UDP, and ICMP echo (ping). Proxied UDP requires a SOCKS5 server with UDP ASSOCIATE support. Settings are stored in `%APPDATA%\CouldZero\config.json`.

## Download

Download and extract the [Windows x64 ZIP](https://github.com/couldearon/CouldZero/releases/latest). It includes `wintun.dll` and works on Windows 10 and 11.

1. Run `CouldZero.exe` and approve the administrator prompt for Wintun.
2. Add and select your proxy on the home tab.
3. For selective routing, enable rules-only mode and add your rules or enable a preset on the rules tab.
4. Return to the home tab and click Connect.

## Build from source

Use Windows x64, the Rust `x86_64-pc-windows-msvc` toolchain, and Visual Studio Build Tools with the Desktop development with C++ workload. [Rust setup on Windows](https://learn.microsoft.com/en-us/windows/dev-environment/rust/setup).

```powershell
cargo build --release --workspace --locked
```

Copy `wintun/bin/amd64/wintun.dll` from the [Wintun download](https://www.wintun.net/) next to `target\release\couldzero.exe`.

## Tests

```powershell
cargo test --workspace --locked
```

Released under the [MIT License](LICENSE).
