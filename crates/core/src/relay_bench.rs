//! Opt-in local measurements. Run in release mode with --ignored --nocapture
//! and filter by relay_bench. No Wintun routes or saved profiles are used.
use super::*;
use std::hint::black_box;

fn handle_count() -> u32 {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};
    let mut n = 0;
    assert_ne!(
        unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut n) },
        0
    );
    n
}

fn private_kib() -> usize {
    use windows_sys::Win32::System::{
        ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX},
        Threading::GetCurrentProcess,
    };
    let mut counters: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    counters.cb = std::mem::size_of_val(&counters) as u32;
    let ok = unsafe {
        K32GetProcessMemoryInfo(GetCurrentProcess(), (&raw mut counters).cast(), counters.cb)
    };
    assert_ne!(ok, 0);
    counters.PrivateUsage / 1024
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "local connection churn and resource check"]
async fn short_proxy_connections() {
    let listeners = [
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
    ];
    let mut profiles = Vec::new();
    let mut peers = tokio::task::JoinSet::new();
    for (listener, protocol) in listeners
        .into_iter()
        .zip([ProxyProtocol::Http, ProxyProtocol::Socks5])
    {
        profiles.push(ProxyProfile::new(
            "local",
            protocol,
            "127.0.0.1",
            listener.local_addr().unwrap().port(),
            "",
            "",
        ));
        peers.spawn(async move {
            let mut handlers = tokio::task::JoinSet::new();
            for _ in 0..512 {
                let (mut peer, _) = listener.accept().await.unwrap();
                while let Some(result) = handlers.try_join_next() {
                    result.unwrap();
                }
                handlers.spawn(async move {
                    match protocol {
                        ProxyProtocol::Socks5 => {
                            let mut hello = [0; 3];
                            peer.read_exact(&mut hello).await.unwrap();
                            assert_eq!(hello, [5, 1, 0]);
                            peer.write_all(&[5, 0]).await.unwrap();
                            let mut req = [0; 10];
                            peer.read_exact(&mut req).await.unwrap();
                            assert_eq!(req, [5, 1, 0, 1, 192, 0, 2, 1, 1, 187]);
                            peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
                                .await
                                .unwrap();
                        }
                        ProxyProtocol::Http => {
                            let mut request = Vec::new();
                            while !request.ends_with(b"\r\n\r\n") {
                                assert!(request.len() < 1024);
                                assert_ne!(peer.read_buf(&mut request).await.unwrap(), 0);
                            }
                            assert!(request.starts_with(b"CONNECT 192.0.2.1:443 HTTP/1.1\r\n"));
                            peer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                        }
                    }
                    let mut payload = Vec::new();
                    peer.read_to_end(&mut payload).await.unwrap();
                    assert_eq!(payload.len(), 32768);
                    peer.write_all(&payload).await.unwrap();
                });
            }
            while let Some(result) = handlers.join_next().await {
                result.unwrap();
            }
        });
    }
    let mut handles = Vec::new();
    let mut memory = Vec::new();
    let start = Instant::now();
    tokio::time::timeout(Duration::from_secs(60), async {
        for batch in 0..64 {
            let mut clients = tokio::task::JoinSet::new();
            for i in 0..16 {
                let profile = profiles[i % 2].clone();
                clients.spawn(async move {
                    let target = TargetAddr::Ipv4(Ipv4Addr::new(192, 0, 2, 1), 443);
                    let mut stream = connect_via_proxy(&profile, &target, None).await.unwrap();
                    let data = vec![(batch * 16 + i) as u8; 32768];
                    stream.write_all(&data).await.unwrap();
                    stream.shutdown().await.unwrap();
                    let mut reply = Vec::new();
                    stream.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply, data);
                });
            }
            while let Some(result) = clients.join_next().await {
                result.unwrap();
            }
            if batch % 8 == 7 {
                handles.push(handle_count());
                memory.push(private_kib());
            }
        }
        while let Some(result) = peers.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    println!(
        "local_connections=1024 elapsed_ms={} handles_every_128={handles:?} private_KiB={memory:?}",
        start.elapsed().as_millis()
    );
    assert!(handle_count() <= handles[0] + 16);
}

#[test]
#[ignore = "local release benchmark"]
fn routing_snapshot() {
    let mut cfg = AppConfig::default();
    for preset in crate::presets::SERVICE_PRESETS {
        cfg.set_preset_enabled(preset.key, true);
    }
    let count = cfg.rules.len();
    let shared = EngineSharedState::new(cfg);
    black_box(shared.compiled_rules());
    let start = Instant::now();
    for _ in 0..100_000 {
        black_box(shared.compiled_rules());
    }
    println!(
        "rules={count} snapshot_100k_ms={:.3}",
        start.elapsed().as_secs_f64() * 1e3
    );
}

#[tokio::test]
#[ignore = "local release benchmark"]
async fn relay_loopback() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let shared = EngineSharedState::new(AppConfig::default());
    let resolver = Arc::new(ProcessResolver::new());
    let mut times = Vec::new();
    let mut throughput = Vec::new();
    for round in 0..32 {
        let (tx, from_client) = mpsc::channel(BRIDGE_CHANNEL_CAP);
        let (to_client, mut rx) = mpsc::channel(BRIDGE_CHANNEL_CAP);
        let relay = handle_tcp_connection(
            resolver.clone(),
            std::process::id(),
            Ipv4Addr::new(192, 0, 2, 1),
            12345,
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
        let blocks = if round < 26 { 0 } else { 1024 };
        let start = Instant::now();
        let server = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream.write_all(b"!").await.unwrap();
            assert_eq!(stream.read_u8().await.unwrap(), b'+');
            let block = vec![0xa5; 65536];
            for _ in 0..blocks {
                stream.write_all(&block).await.unwrap();
            }
        };
        let client = async {
            assert_eq!(rx.recv().await.unwrap(), b"!");
            let latency = start.elapsed();
            let transfer = Instant::now();
            tx.send(vec![b'+']).await.unwrap();
            drop(tx);
            let mut total = 0;
            while let Some(chunk) = rx.recv().await {
                total += chunk.len();
                assert!(chunk.iter().all(|&b| b == 0xa5));
            }
            assert_eq!(total, blocks * 65536);
            if blocks != 0 {
                throughput.push(total as f64 / 1048576.0 / transfer.elapsed().as_secs_f64());
            } else if round >= 1 {
                times.push(latency);
            }
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(server, relay, client);
        })
        .await
        .unwrap();
        assert_eq!(shared.stats.active_connections.load(Ordering::Relaxed), 0);
    }
    times.sort_unstable();
    throughput.sort_by(f64::total_cmp);
    println!(
        "server_first_us p50={} p95={} download_MiB_s={:.1}",
        times[12].as_micros(),
        times[23].as_micros(),
        (throughput[2] + throughput[3]) / 2.0
    );
}
