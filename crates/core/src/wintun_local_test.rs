//! Opt-in Windows integration check. Uses a disposable, gateway-free adapter
//! for a TEST-NET-2 /30 only. No system-wide tunnel, DNS changes or user profiles.
use super::*;
use std::io::{Read, Write};
use std::process::Command;

const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const PEER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
const PORT: u16 = 33434;
const TRANSFERS: usize = 48;
const PARALLEL: usize = 12;
const BLOCKS: usize = 128;
const ENABLE: &str = "COULDZERO_TEST_WINTUN";

#[test]
#[ignore = "only invoked as a child of isolated_adapter"]
fn local_client() {
    if std::env::var(ENABLE).as_deref() != Ok("child") {
        return;
    }
    let dest = SocketAddrV4::new(PEER, PORT);
    let timeout = Duration::from_secs(5);
    let udp = std::net::UdpSocket::bind((LOCAL, 0)).unwrap();
    udp.set_read_timeout(Some(timeout)).unwrap();
    for n in [64, 1200, 4096, 8900, 32700] {
        let bytes = vec![0x5a; n];
        udp.send_to(&bytes, dest).unwrap();
        let mut buf = [0; 32768];
        let (len, from) = udp.recv_from(&mut buf).unwrap();
        assert_eq!(from, dest.into());
        assert_eq!(&buf[..len], &bytes);
    }
    let transfer = |index: usize| {
        let start = Instant::now();
        let mut stream = std::net::TcpStream::connect_timeout(&dest.into(), timeout).unwrap();
        assert_eq!(stream.local_addr().unwrap().ip(), LOCAL);
        stream.set_read_timeout(Some(timeout)).unwrap();
        stream.set_write_timeout(Some(timeout)).unwrap();
        stream.write_all(&vec![index as u8; 65536]).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut buf = [0u8; 65536];
        let mut first_block = 0;
        for seq in 0..BLOCKS {
            stream.read_exact(&mut buf).unwrap();
            if seq == 0 {
                first_block = start.elapsed().as_micros();
            }
            assert!(buf.iter().all(|&byte| byte == seq as u8));
        }
        assert_eq!(stream.read(&mut buf).unwrap(), 0);
        (start.elapsed().as_micros(), first_block)
    };
    let (mut times, mut first_blocks): (Vec<_>, Vec<_>) = (0..TRANSFERS).map(transfer).unzip();
    times.sort_unstable();
    first_blocks.sort_unstable();
    println!(
        "Wintun TCP 8 MiB n={} p50_us={} p95_us={} sum_us={} UDP 64/1200/4096/8900/32700 OK",
        TRANSFERS,
        (times[23] + times[24]) / 2,
        times[45],
        times.iter().sum::<u128>()
    );
    println!(
        "first 64 KiB p50_us={} p95_us={}",
        first_blocks[23], first_blocks[45]
    );
    std::thread::scope(|scope| {
        for index in 0..PARALLEL {
            scope.spawn(move || transfer(index));
        }
    });
    println!("parallel TCP streams={PARALLEL} OK");
}

async fn serve(mut control: TcpStream) {
    let mut greeting = [0; 3];
    control.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    control.write_all(&[5, 0]).await.unwrap();
    let mut req = [0; 10];
    control.read_exact(&mut req).await.unwrap();
    assert_eq!(req[3], 1);
    let mut response = [5, 0, 0, 1, 127, 0, 0, 1, 0, 80];
    if req[1] == 3 {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        response[8..].copy_from_slice(&udp.local_addr().unwrap().port().to_be_bytes());
        control.write_all(&response).await.unwrap();
        for _ in 0..5 {
            let mut buf = [0u8; 32768];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let (ip, port, _) = decode_socks5_udp_frame(&buf[..n]).unwrap();
            assert_eq!((ip, port), (PEER, PORT));
            udp.send_to(&buf[..n], from).await.unwrap();
        }
        // Keep the association open until the test ends.
        let _ = control.read_u8().await;
    } else {
        assert_eq!(req[1], 1);
        assert_eq!(req[4..8], PEER.octets());
        assert_eq!(req[8..], PORT.to_be_bytes());
        control.write_all(&response).await.unwrap();
        let mut body = Vec::new();
        control.read_to_end(&mut body).await.unwrap();
        assert_eq!(body.len(), 65536);
        assert!(body.iter().all(|&b| b == body[0]));
        for seq in 0..BLOCKS {
            control.write_all(&vec![seq as u8; 65536]).await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires administrator, installed Wintun, and COULDZERO_TEST_WINTUN=1"]
async fn isolated_adapter() {
    if std::env::var(ENABLE).as_deref() != Ok("1") {
        return;
    }
    let dll = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wintun.dll");
    let wintun = unsafe { wintun::load_from_path(dll.canonicalize().unwrap()) }.unwrap();
    let name = format!("CZTest{}", std::process::id());
    let adapter = wintun::Adapter::create(&wintun, &name, "CouldZero test", None).unwrap();
    assert_eq!(adapter.get_name().unwrap(), name);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let profile = ProxyProfile::new(
        "fixture",
        ProxyProtocol::Socks5,
        "127.0.0.1",
        listener.local_addr().unwrap().port(),
        "",
        "",
    );
    let shared = EngineSharedState::new(AppConfig {
        active_proxy_id: Some(profile.id),
        proxies: vec![profile],
        default_action: RuleAction::Block,
        rules: vec![crate::config::RoutingRule::new(
            "Local fixture",
            "",
            PEER.to_string(),
            PORT.to_string(),
            RuleAction::ActiveProxy,
        )],
        ..AppConfig::default()
    });
    let mut engine = start_on_adapter(
        shared.clone(),
        tokio::runtime::Handle::current(),
        adapter,
        PhysicalInterface {
            if_index: 0,
            ipv4: None,
        },
        || {
            let netsh = |args: &[&str]| -> Result<()> {
                let status = Command::new(r"C:\Windows\System32\netsh.exe")
                    .args(args)
                    .status()?;
                anyhow::ensure!(status.success(), "netsh failed for the disposable adapter");
                Ok(())
            };
            netsh(&[
                "interface",
                "ipv4",
                "set",
                "address",
                &name,
                "static",
                &LOCAL.to_string(),
                "255.255.255.252",
                "gateway=none",
                "store=active",
            ])?;
            let mtu = crate::netif::set_tun_mtu(&name)?;
            anyhow::ensure!(mtu == crate::netif::TUN_MTU, "preferred MTU unavailable");
            let start = Instant::now();
            while std::net::UdpSocket::bind((LOCAL, 0)).is_err() {
                anyhow::ensure!(
                    start.elapsed() < Duration::from_secs(8),
                    "test adapter not ready"
                );
                std::thread::sleep(Duration::from_millis(25));
            }
            Ok(mtu)
        },
        |_| {}, // Wintun owns the temporary adapter. Never touch the application's routes.
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let mut workers = tokio::task::JoinSet::new();
        for _ in 0..=TRANSFERS + PARALLEL {
            let (stream, _) = listener.accept().await.unwrap();
            workers.spawn(serve(stream));
        }
        while let Some(result) = workers.join_next().await {
            result.unwrap();
        }
    });
    let output = tokio::task::spawn_blocking(|| {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--nocapture",
                "--exact",
                "tun_engine::wintun_local_test::local_client",
            ])
            .env(ENABLE, "child")
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    engine.stop();
    println!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    let logs = shared.logs.lock();
    assert_eq!(logs.len(), TRANSFERS + PARALLEL + 1);
    assert!(logs
        .iter()
        .all(|log| log.is_proxied && log.process_name != "unknown"));
}
