//! Item 8: Controlled weak-network verification over real Linux kernel TCP/IP + TUN L3 links.
//!
//! Runs inside an unprivileged Linux network namespace ('unshare -Urn') with two kernel TUN
//! devices ('tun0' 10.200.0.1/24 <-> 'tun1' 10.200.1.1/24) and a real IPv4 packet forwarder
//! applying packet loss, wire-rate throttling (1 kb/s), and propagation delay (10 s RTT),
//! individually and combined. No application replies are omitted and no synthetic recovery
//! signals are injected.
//!
//! All weak-network tests are marked '#[ignore]' so default CI stays fast and unprivileged.
//! Run them with:
//!   unshare -Urn cargo test --offline --locked -p getter-rpc --test peer_weak_network -- --ignored --nocapture --test-threads=1

#![cfg(target_os = "linux")]

use getter_operations::local_settings::{
    grants::{
        delivery::intent::{sign_local_enc_key, verify_and_register_peer_enc_key},
        InventoryRuntime, PeerSession,
    },
    local_node_id, local_node_key,
    pairing::Target,
};
use getter_rpc::pairing::{
    session::{
        DeliveryAttemptOutcome, DeliveryReceiptOutcome, OutboxState, PeerSessionEnd, PeerSessions,
    },
    transport::{self, Endpoint},
    Contact,
};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    ffi::{c_int, c_ulong},
    fs::{File, OpenOptions},
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    os::fd::AsRawFd,
    path::Path,
    process::Command,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tokio::net::{TcpListener, TcpStream};

const TUN0_LOCAL: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 1);
const TUN0_PEER_ALIAS: Ipv4Addr = Ipv4Addr::new(10, 200, 1, 2);
const TUN1_LOCAL: Ipv4Addr = Ipv4Addr::new(10, 200, 1, 1);
const TUN1_PEER_ALIAS: Ipv4Addr = Ipv4Addr::new(10, 200, 0, 2);

const TUNSETIFF: c_ulong = 0x4004_54ca;
const IFF_TUN: u16 = 0x0001;
const IFF_NO_PI: u16 = 0x1000;

#[repr(C)]
struct IfReq {
    ifr_name: [u8; 16],
    ifr_flags: u16,
    _pad: [u8; 22],
}

extern "C" {
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
}

#[derive(Clone, Copy, Debug)]
struct LinkProfile {
    one_way_delay: Duration,
    /// Wire rate in bits per second per direction (0 = unlimited).
    rate_bps: u64,
    /// Independent IP packet drop probability in [0.0, 100.0].
    loss_pct: f64,
    /// Max queued bytes per direction before drop-tail.
    queue_bytes: usize,
}

impl LinkProfile {
    fn healthy() -> Self {
        Self {
            one_way_delay: Duration::ZERO,
            rate_bps: 0,
            loss_pct: 0.0,
            queue_bytes: 256 * 1024,
        }
    }

    fn latency_10s_rtt() -> Self {
        Self {
            one_way_delay: Duration::from_secs(5),
            rate_bps: 0,
            loss_pct: 0.0,
            queue_bytes: 256 * 1024,
        }
    }

    fn bandwidth_1kbps() -> Self {
        Self {
            one_way_delay: Duration::ZERO,
            rate_bps: 1000,
            loss_pct: 0.0,
            queue_bytes: 16 * 1024,
        }
    }

    fn loss_90pct() -> Self {
        Self {
            one_way_delay: Duration::ZERO,
            rate_bps: 0,
            loss_pct: 90.0,
            queue_bytes: 256 * 1024,
        }
    }

    fn combined_extreme() -> Self {
        Self {
            one_way_delay: Duration::from_secs(5),
            rate_bps: 1000,
            loss_pct: 90.0,
            queue_bytes: 16 * 1024,
        }
    }
}

#[derive(Default, Debug)]
struct LinkStats {
    packets_in: AtomicU64,
    packets_dropped_loss: AtomicU64,
    packets_dropped_queue: AtomicU64,
    packets_forwarded: AtomicU64,
    bytes_forwarded: AtomicU64,
}

impl LinkStats {
    fn snapshot(&self) -> (u64, u64, u64, u64, u64) {
        (
            self.packets_in.load(Ordering::Relaxed),
            self.packets_dropped_loss.load(Ordering::Relaxed),
            self.packets_dropped_queue.load(Ordering::Relaxed),
            self.packets_forwarded.load(Ordering::Relaxed),
            self.bytes_forwarded.load(Ordering::Relaxed),
        )
    }

    fn reset(&self) {
        self.packets_in.store(0, Ordering::Relaxed);
        self.packets_dropped_loss.store(0, Ordering::Relaxed);
        self.packets_dropped_queue.store(0, Ordering::Relaxed);
        self.packets_forwarded.store(0, Ordering::Relaxed);
        self.bytes_forwarded.store(0, Ordering::Relaxed);
    }
}

/// RFC 1624 incremental 16-bit one's complement checksum update for a 4-byte IPv4 address change.
fn update_csum_ipv4(csum: u16, old_ip: [u8; 4], new_ip: [u8; 4]) -> u16 {
    let mut sum = (!csum) as u32;
    for chunk in [
        u16::from_be_bytes([old_ip[0], old_ip[1]]),
        u16::from_be_bytes([old_ip[2], old_ip[3]]),
    ] {
        sum += (!chunk) as u32;
    }
    for chunk in [
        u16::from_be_bytes([new_ip[0], new_ip[1]]),
        u16::from_be_bytes([new_ip[2], new_ip[3]]),
    ] {
        sum += chunk as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn rewrite_ipv4_nat(pkt: &mut [u8], new_src: Ipv4Addr, new_dst: Ipv4Addr) -> bool {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return false;
    }
    let old_src: [u8; 4] = pkt[12..16].try_into().unwrap();
    let old_dst: [u8; 4] = pkt[16..20].try_into().unwrap();
    let ns = new_src.octets();
    let nd = new_dst.octets();

    pkt[12..16].copy_from_slice(&ns);
    pkt[16..20].copy_from_slice(&nd);

    let ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
    let ip_csum = update_csum_ipv4(ip_csum, old_src, ns);
    let ip_csum = update_csum_ipv4(ip_csum, old_dst, nd);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let proto = pkt[9];
    if proto == 6 && pkt.len() >= ihl + 18 {
        // TCP checksum at offset 16
        let csum = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
        let csum = update_csum_ipv4(csum, old_src, ns);
        let csum = update_csum_ipv4(csum, old_dst, nd);
        pkt[ihl + 16..ihl + 18].copy_from_slice(&csum.to_be_bytes());
    } else if proto == 17 && pkt.len() >= ihl + 8 {
        // UDP checksum at offset 6 (0 means unused)
        let csum = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]);
        if csum != 0 {
            let csum = update_csum_ipv4(csum, old_src, ns);
            let csum = update_csum_ipv4(csum, old_dst, nd);
            pkt[ihl + 6..ihl + 8].copy_from_slice(&csum.to_be_bytes());
        }
    }
    true
}

fn open_tun(name: &str) -> File {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .expect("open /dev/net/tun");
    let mut req = IfReq {
        ifr_name: [0u8; 16],
        ifr_flags: IFF_TUN | IFF_NO_PI,
        _pad: [0u8; 22],
    };
    let bytes = name.as_bytes();
    req.ifr_name[..bytes.len()].copy_from_slice(bytes);
    let rc = unsafe { ioctl(file.as_raw_fd(), TUNSETIFF, &mut req) };
    assert!(
        rc >= 0,
        "TUNSETIFF failed for {name} (run inside 'unshare -Urn'): {}",
        std::io::Error::last_os_error()
    );
    file
}

fn run_ip(args: &[&str]) {
    let ip_bin = if Path::new("/usr/sbin/ip").exists() {
        "/usr/sbin/ip"
    } else {
        "ip"
    };
    let out = Command::new(ip_bin)
        .args(args)
        .output()
        .expect("spawn ip command");
    assert!(
        out.status.success(),
        "ip {:?} failed (run inside 'unshare -Urn'): {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

struct TunLink {
    profile: Arc<Mutex<LinkProfile>>,
    stats: Arc<LinkStats>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

static SHARED_TUN: OnceLock<TunLink> = OnceLock::new();

impl TunLink {
    fn shared(initial: LinkProfile) -> &'static Self {
        let link = SHARED_TUN.get_or_init(|| Self::start(LinkProfile::healthy()));
        link.set_profile(initial);
        link.reset_stats();
        link
    }

    fn start(initial: LinkProfile) -> Self {
        let tun0 = open_tun("tun0");
        let tun1 = open_tun("tun1");
        run_ip(&["link", "set", "lo", "up"]);
        run_ip(&["addr", "replace", "10.200.0.1/24", "dev", "tun0"]);
        run_ip(&["addr", "replace", "10.200.1.1/24", "dev", "tun1"]);
        run_ip(&["link", "set", "tun0", "up"]);
        run_ip(&["link", "set", "tun1", "up"]);
        run_ip(&["route", "replace", "10.200.1.2/32", "dev", "tun0"]);
        run_ip(&["route", "replace", "10.200.0.2/32", "dev", "tun1"]);

        let profile = Arc::new(Mutex::new(initial));
        let stats = Arc::new(LinkStats::default());
        let stop = Arc::new(AtomicBool::new(false));

        let tun0_w = tun0.try_clone().unwrap();
        let tun1_w = tun1.try_clone().unwrap();

        let t01 = Self::spawn_direction(
            tun0,
            tun1_w,
            TUN1_PEER_ALIAS,
            TUN1_LOCAL,
            profile.clone(),
            stats.clone(),
            stop.clone(),
            0x9e37_79b9_7f4a_7c15,
        );
        let t10 = Self::spawn_direction(
            tun1,
            tun0_w,
            TUN0_PEER_ALIAS,
            TUN0_LOCAL,
            profile.clone(),
            stats.clone(),
            stop.clone(),
            0xd1b5_4a32_d192_ed03,
        );

        Self {
            profile,
            stats,
            stop,
            threads: vec![t01, t10],
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_direction(
        mut reader: File,
        mut writer: File,
        new_src: Ipv4Addr,
        new_dst: Ipv4Addr,
        profile: Arc<Mutex<LinkProfile>>,
        stats: Arc<LinkStats>,
        stop: Arc<AtomicBool>,
        mut seed: u64,
    ) -> JoinHandle<()> {
        // Queue of (deliver_at, packet_bytes)
        type PacketQueue = Arc<Mutex<(VecDeque<(Instant, Vec<u8>)>, usize)>>;
        let queue: PacketQueue = Arc::new(Mutex::new((VecDeque::new(), 0)));
        let q_tx = queue.clone();
        let prof_tx = profile.clone();
        let stop_tx = stop.clone();
        let stats_tx = stats.clone();

        // Delivery thread: paces packets according to the CURRENT link profile (rate + delay),
        // so recovering the link drains buffered packets at the new speed immediately.
        thread::spawn(move || {
            let mut next_tx_at = Instant::now();
            while !stop_tx.load(Ordering::Relaxed) {
                let item = {
                    let mut guard = q_tx.lock().unwrap();
                    guard.0.pop_front().inspect(|(_, pkt)| {
                        guard.1 = guard.1.saturating_sub(pkt.len());
                    })
                };
                let Some((enqueued_at, pkt)) = item else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                // Wait for both wire serialization and one-way propagation delay under current profile.
                let mut sent_len_started = None;
                loop {
                    if stop_tx.load(Ordering::Relaxed) {
                        return;
                    }
                    let prof = *prof_tx.lock().unwrap();
                    let now = Instant::now();
                    let serial_done = if prof.rate_bps > 0 {
                        let start = *sent_len_started.get_or_insert_with(|| next_tx_at.max(now));
                        let nanos =
                            (pkt.len() as u128 * 8 * 1_000_000_000) / (prof.rate_bps as u128);
                        start + Duration::from_nanos(nanos as u64)
                    } else {
                        now
                    };
                    let prop_done = enqueued_at + prof.one_way_delay;
                    let due = serial_done.max(prop_done);
                    if now >= due {
                        next_tx_at = if prof.rate_bps > 0 { due } else { now };
                        break;
                    }
                    thread::sleep(
                        due.saturating_duration_since(now)
                            .min(Duration::from_millis(10)),
                    );
                }
                if writer.write_all(&pkt).is_ok() {
                    stats_tx.packets_forwarded.fetch_add(1, Ordering::Relaxed);
                    stats_tx
                        .bytes_forwarded
                        .fetch_add(pkt.len() as u64, Ordering::Relaxed);
                }
            }
        });

        // Reader thread: pulls IP packets from kernel TUN, applies loss & drop-tail queueing.
        thread::spawn(move || {
            let mut buf = [0u8; 65536];
            while !stop.load(Ordering::Relaxed) {
                let Ok(n) = reader.read(&mut buf) else {
                    break;
                };
                if n < 20 || (buf[0] >> 4) != 4 {
                    continue;
                }
                stats.packets_in.fetch_add(1, Ordering::Relaxed);
                let prof = *profile.lock().unwrap();

                // Independent random packet loss (xorshift64).
                if prof.loss_pct > 0.0 {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    let draw = ((seed >> 11) as f64) / ((1u64 << 53) as f64) * 100.0;
                    if draw < prof.loss_pct {
                        stats.packets_dropped_loss.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }

                let mut pkt = buf[..n].to_vec();
                if !rewrite_ipv4_nat(&mut pkt, new_src, new_dst) {
                    continue;
                }

                let mut guard = queue.lock().unwrap();
                if guard.1 + pkt.len() > prof.queue_bytes {
                    stats.packets_dropped_queue.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                guard.1 += pkt.len();
                guard.0.push_back((Instant::now(), pkt));
            }
        })
    }

    fn set_profile(&self, profile: LinkProfile) {
        *self.profile.lock().unwrap() = profile;
    }

    fn stats(&self) -> (u64, u64, u64, u64, u64) {
        self.stats.snapshot()
    }

    fn reset_stats(&self) {
        self.stats.reset();
    }
}

impl Drop for TunLink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Threads are blocked on TUN read; tearing down the link closes the namespace on exit.
        let _ = &self.threads;
    }
}

fn digest(dir: &Path) -> [u8; 32] {
    let key = local_node_key(dir).unwrap();
    Sha256::digest(key.key.public_key().unwrap().as_ref()).into()
}

fn pair_nodes(a: &Path, b: &Path, perms_a: Vec<&str>, perms_b: Vec<&str>) {
    let id_a = local_node_id(a).unwrap().to_string();
    let id_b = local_node_id(b).unwrap().to_string();
    PeerSession::from_transport(a, &id_a, digest(a), &id_b, digest(b))
        .unwrap()
        .commit_confirmed(perms_a.into_iter().map(str::to_owned).collect())
        .unwrap();
    PeerSession::from_transport(b, &id_b, digest(b), &id_a, digest(a))
        .unwrap()
        .commit_confirmed(perms_b.into_iter().map(str::to_owned).collect())
        .unwrap();
    let ka = local_node_key(a).unwrap();
    let kb = local_node_key(b).unwrap();
    verify_and_register_peer_enc_key(b, &id_a, &sign_local_enc_key(a, &ka).unwrap()).unwrap();
    verify_and_register_peer_enc_key(a, &id_b, &sign_local_enc_key(b, &kb).unwrap()).unwrap();
}

async fn connect_over_tun(
    dir_a: &Path,
    sessions_a: Arc<PeerSessions>,
    dir_b: &Path,
    sessions_b: Arc<PeerSessions>,
) -> (
    tokio::task::JoinHandle<PeerSessionEnd>,
    tokio::task::JoinHandle<PeerSessionEnd>,
    Duration,
) {
    let listener = TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(TUN1_LOCAL, 0)))
        .await
        .expect("bind tun1 listener");
    let port_b = listener.local_addr().unwrap().port();
    let dial_addr = SocketAddr::V4(SocketAddrV4::new(TUN0_PEER_ALIAS, port_b));

    let dir_a_owned = dir_a.to_path_buf();
    let dir_b_owned = dir_b.to_path_buf();
    let started = Instant::now();

    let server_fut = tokio::spawn(async move {
        let (tcp, peer_addr) = listener.accept().await.expect("accept on tun1");
        let contact = transport::authenticate(&dir_b_owned, Endpoint::Incoming(peer_addr), tcp)
            .await
            .expect("server authenticate over TUN");
        let Contact::Bound(admitted) = contact else {
            panic!("expected Bound contact on server");
        };
        admitted
    });

    let client_fut = tokio::spawn(async move {
        let tcp = TcpStream::connect(dial_addr)
            .await
            .expect("dial tun0->tun1");
        let target = Target::new(None, &dial_addr.to_string(), None).unwrap();
        let contact = transport::authenticate(&dir_a_owned, Endpoint::Dial(target), tcp)
            .await
            .expect("client authenticate over TUN");
        let Contact::Bound(admitted) = contact else {
            panic!("expected Bound contact on client");
        };
        admitted
    });

    let (adm_b, adm_a) = tokio::join!(server_fut, client_fut);
    let adm_b = adm_b.unwrap();
    let adm_a = adm_a.unwrap();
    let elapsed = started.elapsed();

    let task_a = tokio::spawn(async move { sessions_a.serve(adm_a.0, adm_a.1).await });
    let task_b = tokio::spawn(async move { sessions_b.serve(adm_b.0, adm_b.1).await });
    (task_a, task_b, elapsed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires unshare -Urn and real-time weak-network wall clock; run with: unshare -Urn cargo test --offline --locked -p getter-rpc --test peer_weak_network -- --ignored --nocapture --test-threads=1"]
async fn weak_network_10s_rtt_standalone() {
    let link = TunLink::shared(LinkProfile::latency_10s_rtt());
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    pair_nodes(
        dir_a.path(),
        dir_b.path(),
        vec!["control", "inventory", "cache"],
        vec!["control", "inventory", "cache"],
    );
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();

    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    let inv_b = Arc::new(InventoryRuntime::new(dir_b.path()));
    sessions_b.set_inventory_runtime(Some(inv_b));

    let (task_a, task_b, hs_dur) = connect_over_tun(
        dir_a.path(),
        sessions_a.clone(),
        dir_b.path(),
        sessions_b.clone(),
    )
    .await;
    println!(
        "[10s-RTT] TCP+TLS(ML-DSA-65) handshake completed in {:?}",
        hs_dur
    );
    assert!(
        hs_dur >= Duration::from_secs(18),
        "expected >=18s for TCP+TLS over 10s RTT, got {:?}",
        hs_dur
    );

    // Wait 12s to let startup exchanges (permissions, addresses, enc_key) finish over 10s RTT.
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(
        !task_a.is_finished(),
        "session A must survive startup over 10s RTT"
    );
    assert!(
        !task_b.is_finished(),
        "session B must survive startup over 10s RTT"
    );

    // Verify enc_key exchange over 10s RTT.
    let t0 = Instant::now();
    sessions_a
        .exchange_enc_key(dir_a.path(), &id_b)
        .await
        .expect("exchange_enc_key must succeed over 10s RTT");
    let enc_rtt = t0.elapsed();
    println!("[10s-RTT] exchange_enc_key RTT: {:?}", enc_rtt);
    assert!(
        enc_rtt >= Duration::from_secs(9),
        "expected ~10s RTT, got {:?}",
        enc_rtt
    );

    // Verify direct delivery + signed receipt over 10s RTT.
    let env = sessions_a
        .enqueue_delivery(
            dir_a.path(),
            &id_b,
            "install:android/org.example.rtt10s",
            r#"{"op":"install","object":"android/org.example.rtt10s","target_version":"1.0"}"#,
            Some(3600),
        )
        .unwrap();
    let t1 = Instant::now();
    let outcome = sessions_a
        .submit_delivery(dir_a.path(), &id_b, env.clone())
        .await
        .unwrap();
    let deliv_rtt = t1.elapsed();
    println!(
        "[10s-RTT] submit_delivery RTT: {:?}, outcome: {:?}",
        deliv_rtt, outcome
    );
    match outcome {
        DeliveryAttemptOutcome::Confirmed(receipt) => {
            assert_eq!(receipt.request_id, env.request_id);
            assert_eq!(receipt.origin, id_a);
            assert_eq!(receipt.target, id_b);
            assert_eq!(receipt.outcome, DeliveryReceiptOutcome::Received);
        }
        other => panic!("expected Confirmed over 10s RTT, got {other:?}"),
    }
    assert!(deliv_rtt >= Duration::from_secs(9));
    let stats = link.stats();
    println!(
        "[10s-RTT] TUN wire stats (in, drop_loss, drop_q, fwd, bytes): {:?}",
        stats
    );
    task_a.abort();
    task_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires unshare -Urn and real-time weak-network wall clock; run with: unshare -Urn cargo test --offline --locked -p getter-rpc --test peer_weak_network -- --ignored --nocapture --test-threads=1"]
async fn weak_network_1kbps_standalone() {
    let link = TunLink::shared(LinkProfile::healthy());
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    for d in [&dir_a, &dir_b] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    pair_nodes(
        dir_a.path(),
        dir_b.path(),
        vec!["control", "inventory", "cache"],
        vec!["control", "inventory", "cache"],
    );
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();

    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    let (task_a, task_b, hs_dur) = connect_over_tun(
        dir_a.path(),
        sessions_a.clone(),
        dir_b.path(),
        sessions_b.clone(),
    )
    .await;
    println!("[1kbps] initial healthy handshake: {:?}", hs_dur);
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Switch TUN link to strict 1 kb/s (125 B/s per direction).
    link.reset_stats();
    link.set_profile(LinkProfile::bandwidth_1kbps());

    // Submit an ~8 KB signed delivery envelope over 1 kb/s.
    // At 125 B/s, 8 KB takes ~64 s to transmit -> exceeds 12 s RPC deadline -> Unconfirmed
    // (timeout != execution failure), while session framing MUST NOT kill the connection!
    let env = sessions_a
        .enqueue_delivery(
            dir_a.path(),
            &id_b,
            "install:android/org.example.bw1k",
            r#"{"op":"install","object":"android/org.example.bw1k","target_version":"1.0"}"#,
            Some(3600),
        )
        .unwrap();
    let t0 = Instant::now();
    let first = sessions_a
        .submit_delivery(dir_a.path(), &id_b, env.clone())
        .await
        .unwrap();
    let first_dur = t0.elapsed();
    let (p_in, p_loss, p_q, p_fwd, bytes_fwd) = link.stats();
    let throughput_bps = (bytes_fwd as f64 * 8.0) / first_dur.as_secs_f64().max(0.001);
    println!(
        "[1kbps] first submit after {:?}: {:?}, outbox={:?}, wire_bps={:.1}, stats=({p_in},{p_loss},{p_q},{p_fwd},{bytes_fwd})",
        first_dur,
        first,
        sessions_a.outbox_status(dir_a.path()).unwrap()[0].state,
        throughput_bps
    );
    assert_eq!(first, DeliveryAttemptOutcome::Unconfirmed);
    assert_eq!(
        sessions_a.outbox_status(dir_a.path()).unwrap()[0].state,
        OutboxState::Unconfirmed
    );
    // Crucial check: streaming slowly at 1 kb/s must NOT kill the session via IO_LIMIT!
    assert!(
        !task_a.is_finished() && !task_b.is_finished(),
        "1 kb/s steady transfer must not kill session (IO_LIMIT progress bug)"
    );

    // Recover link to healthy -> in-flight/retried delivery completes online without duplicate execution.
    link.set_profile(LinkProfile::healthy());
    tokio::time::sleep(Duration::from_secs(2)).await;
    let retry = sessions_a
        .submit_delivery(dir_a.path(), &id_b, env.clone())
        .await
        .unwrap();
    println!("[1kbps->healthy] retry outcome: {:?}", retry);
    match retry {
        DeliveryAttemptOutcome::Confirmed(receipt) => {
            assert_eq!(receipt.request_id, env.request_id);
            assert!(
                matches!(
                    receipt.outcome,
                    DeliveryReceiptOutcome::Received | DeliveryReceiptOutcome::Duplicate
                ),
                "unexpected outcome: {:?}",
                receipt.outcome
            );
        }
        other => panic!("expected Confirmed after 1kbps recovery, got {other:?}"),
    }
    assert_eq!(
        sessions_a.outbox_status(dir_a.path()).unwrap()[0].state,
        OutboxState::Confirmed
    );
    task_a.abort();
    task_b.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires unshare -Urn and real-time weak-network wall clock; run with: unshare -Urn cargo test --offline --locked -p getter-rpc --test peer_weak_network -- --ignored --nocapture --test-threads=1"]
async fn weak_network_90pct_loss_standalone_and_recovery() {
    let link = TunLink::shared(LinkProfile::healthy());
    let dir_a = tempfile::tempdir().unwrap(); // Target A
    let dir_b = tempfile::tempdir().unwrap(); // Bridge B
    let dir_c = tempfile::tempdir().unwrap(); // Origin C
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let id_c = local_node_id(dir_c.path()).unwrap().to_string();

    // End-to-end A <-> C with control; bridge B has empty grants (router-only).
    pair_nodes(dir_a.path(), dir_c.path(), vec!["control"], vec!["control"]);
    pair_nodes(dir_a.path(), dir_b.path(), vec![], vec![]);
    pair_nodes(dir_b.path(), dir_c.path(), vec![], vec![]);

    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    let sessions_c = Arc::new(PeerSessions::default());

    // Local link C <-> B over healthy duplex.
    let (sc, sb_c) = tokio::io::duplex(128 * 1024);
    let pc_b = Arc::new(
        PeerSession::from_transport(
            dir_c.path(),
            &id_c,
            digest(dir_c.path()),
            &id_b,
            digest(dir_b.path()),
        )
        .unwrap(),
    );
    let pb_c = Arc::new(
        PeerSession::from_transport(
            dir_b.path(),
            &id_b,
            digest(dir_b.path()),
            &id_c,
            digest(dir_c.path()),
        )
        .unwrap(),
    );
    let tc = tokio::spawn({
        let s = sessions_c.clone();
        async move { s.serve(sc, pc_b).await }
    });
    let tb_c = tokio::spawn({
        let s = sessions_b.clone();
        async move { s.serve(sb_c, pb_c).await }
    });

    // Bridge B <-> Target A over real TUN L3 link.
    let (tb_a, ta_b, _) = connect_over_tun(
        dir_b.path(),
        sessions_b.clone(),
        dir_a.path(),
        sessions_a.clone(),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Engage real 90% IP packet loss on B <-> A.
    link.reset_stats();
    link.set_profile(LinkProfile::loss_90pct());

    let env = sessions_c
        .enqueue_delivery(
            dir_c.path(),
            &id_a,
            "install:android/org.example.loss90",
            r#"{"op":"install","object":"android/org.example.loss90","target_version":"1.0"}"#,
            Some(3600),
        )
        .unwrap();
    let t0 = Instant::now();
    let out = sessions_c
        .submit_delivery(dir_c.path(), &id_b, env.clone())
        .await
        .unwrap();
    let dur = t0.elapsed();
    let (p_in, p_loss, p_q, p_fwd, bytes_fwd) = link.stats();
    let drop_rate = if p_in > 0 {
        (p_loss as f64) * 100.0 / (p_in as f64)
    } else {
        0.0
    };
    println!(
        "[90%-loss] submit via bridge after {:?}: {:?}, wire=(in={p_in}, drop_loss={p_loss} [{drop_rate:.1}%], drop_q={p_q}, fwd={p_fwd}, bytes={bytes_fwd})",
        dur, out
    );
    assert!(
        p_in >= 10 && p_loss > 0,
        "expected real IP packets dropped on TUN link"
    );
    // Under 90% loss on B<->A, bridge either times out forwarding and caches offline copy
    // (CachedOffline) or outer call times out (Unconfirmed) — never a fake Confirmed or failure.
    assert!(
        matches!(out, DeliveryAttemptOutcome::CachedOffline { .. }),
        "expected bridge CachedOffline fallback under 90% loss, got: {out:?}"
    );
    assert_eq!(
        sessions_c.outbox_status(dir_c.path()).unwrap()[0].state,
        OutboxState::WaitingOnline
    );

    // Recover B <-> A link to healthy, reconnect, and verify catch-up + online completion.
    tb_a.abort();
    ta_b.abort();
    link.set_profile(LinkProfile::healthy());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (tb_a2, ta_b2, hs2) = connect_over_tun(
        dir_b.path(),
        sessions_b.clone(),
        dir_a.path(),
        sessions_a.clone(),
    )
    .await;
    println!("[90%-loss->healthy] reconnected B<->A in {:?}", hs2);

    // Wait for bridge startup flush, or trigger idempotent retry from C.
    let mut confirmed = false;
    for _ in 0..40 {
        if sessions_c.outbox_status(dir_c.path()).unwrap()[0].state == OutboxState::Confirmed {
            confirmed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !confirmed {
        let retry = sessions_c
            .submit_delivery(dir_c.path(), &id_b, env.clone())
            .await
            .unwrap();
        assert!(matches!(retry, DeliveryAttemptOutcome::Confirmed(_)));
    }
    assert_eq!(
        sessions_c.outbox_status(dir_c.path()).unwrap()[0].state,
        OutboxState::Confirmed
    );
    println!("[90%-loss->healthy] online completion verified (OutboxState::Confirmed)");

    tc.abort();
    tb_c.abort();
    tb_a2.abort();
    ta_b2.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires unshare -Urn and real-time weak-network wall clock; run with: unshare -Urn cargo test --offline --locked -p getter-rpc --test peer_weak_network -- --ignored --nocapture --test-threads=1"]
async fn weak_network_combined_10s_1kbps_90pct_and_recovery() {
    let link = TunLink::shared(LinkProfile::healthy());
    let dir_a = tempfile::tempdir().unwrap(); // Target A
    let dir_b = tempfile::tempdir().unwrap(); // Bridge B
    let dir_c = tempfile::tempdir().unwrap(); // Origin C
    for d in [&dir_a, &dir_b, &dir_c] {
        getter_operations::startup::bootstrap_data_dir(d.path()).unwrap();
    }
    let id_a = local_node_id(dir_a.path()).unwrap().to_string();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let id_c = local_node_id(dir_c.path()).unwrap().to_string();

    pair_nodes(dir_a.path(), dir_c.path(), vec!["control"], vec!["control"]);
    pair_nodes(dir_a.path(), dir_b.path(), vec![], vec![]);
    pair_nodes(dir_b.path(), dir_c.path(), vec![], vec![]);

    let sessions_a = Arc::new(PeerSessions::default());
    let sessions_b = Arc::new(PeerSessions::default());
    let sessions_c = Arc::new(PeerSessions::default());

    let (sc, sb_c) = tokio::io::duplex(128 * 1024);
    let pc_b = Arc::new(
        PeerSession::from_transport(
            dir_c.path(),
            &id_c,
            digest(dir_c.path()),
            &id_b,
            digest(dir_b.path()),
        )
        .unwrap(),
    );
    let pb_c = Arc::new(
        PeerSession::from_transport(
            dir_b.path(),
            &id_b,
            digest(dir_b.path()),
            &id_c,
            digest(dir_c.path()),
        )
        .unwrap(),
    );
    let tc = tokio::spawn({
        let s = sessions_c.clone();
        async move { s.serve(sc, pc_b).await }
    });
    let tb_c = tokio::spawn({
        let s = sessions_b.clone();
        async move { s.serve(sb_c, pb_c).await }
    });
    let (tb_a, ta_b, _) = connect_over_tun(
        dir_b.path(),
        sessions_b.clone(),
        dir_a.path(),
        sessions_a.clone(),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Engage COMBINED impairment: 10s RTT + 1 kb/s + 90% packet loss.
    link.reset_stats();
    link.set_profile(LinkProfile::combined_extreme());

    let env = sessions_c
        .enqueue_delivery(
            dir_c.path(),
            &id_a,
            "install:android/org.example.combined",
            r#"{"op":"install","object":"android/org.example.combined","target_version":"1.0"}"#,
            Some(3600),
        )
        .unwrap();
    let t0 = Instant::now();
    let out = sessions_c
        .submit_delivery(dir_c.path(), &id_b, env.clone())
        .await
        .unwrap();
    let dur = t0.elapsed();
    let stats = link.stats();
    println!(
        "[combined 10s+1kbps+90%] submit after {:?}: {:?}, stats={:?}",
        dur, out, stats
    );
    assert!(
        matches!(
            out,
            DeliveryAttemptOutcome::CachedOffline { .. } | DeliveryAttemptOutcome::Unconfirmed
        ),
        "unexpected outcome under combined impairment: {out:?}"
    );
    assert!(
        stats.0 > 0 && stats.1 > 0,
        "expected real packet loss under combined impairment"
    );

    // Recover link, reconnect, and verify catch-up + online completion.
    tb_a.abort();
    ta_b.abort();
    link.set_profile(LinkProfile::healthy());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (tb_a2, ta_b2, _) = connect_over_tun(
        dir_b.path(),
        sessions_b.clone(),
        dir_a.path(),
        sessions_a.clone(),
    )
    .await;

    let mut confirmed = false;
    for _ in 0..40 {
        if sessions_c.outbox_status(dir_c.path()).unwrap()[0].state == OutboxState::Confirmed {
            confirmed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !confirmed {
        let retry = sessions_c
            .submit_delivery(dir_c.path(), &id_b, env.clone())
            .await
            .unwrap();
        assert!(matches!(retry, DeliveryAttemptOutcome::Confirmed(_)));
    }
    assert_eq!(
        sessions_c.outbox_status(dir_c.path()).unwrap()[0].state,
        OutboxState::Confirmed
    );
    println!("[combined->healthy] recovery catch-up and online completion verified");

    tc.abort();
    tb_c.abort();
    tb_a2.abort();
    ta_b2.abort();
}
