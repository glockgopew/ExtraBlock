use crate::config::{DnsMode, DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS};
use crate::dns_cache::DnsCache;
use crate::error::{CombinerError, Result};
use crate::fetch::{build_safe_http_client, read_bounded};
use crate::ui::{render_progress_bar, CliStyle};
use rand::Rng;
use reqwest::header::ACCEPT;
use serde::de::IgnoredAny;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::sync::Mutex as TokioMutex;

pub const DNS_QTYPE_A: u16 = 1;
pub const DNS_QTYPE_AAAA: u16 = 28;
pub const DNS_RECHECK_PROBE_DOMAIN: &str = "example.com";
pub const DEFAULT_DNS_SERVERS: &[&str] = &[
    "1.1.1.1",
    "8.8.8.8",
    "9.9.9.9",
    "1.0.0.1",
    "8.8.4.4",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Alive,
    Nx,
    Dead,
    Error,
}

/// Build a standard recursion-desired DNS wire query packet for `domain` and `qtype`.
pub fn build_dns_query(domain: &str, tx_id: u16, qtype: u16) -> Result<Vec<u8>> {
    let mut pkt = Vec::with_capacity(domain.len() + 20);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00");
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(CombinerError::DnsPacket(format!(
                "Invalid DNS label in domain: {domain}"
            )));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    if pkt.len() - 12 > 255 {
        return Err(CombinerError::DnsPacket(format!(
            "DNS QNAME exceeds 255 octets: {domain}"
        )));
    }
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN class
    Ok(pkt)
}

/// Parse `(tx_id, rcode, ancount)` from a DNS wire response.
pub fn parse_dns_response(data: &[u8]) -> Result<(u16, u8, u16)> {
    if data.len() < 12 {
        return Err(CombinerError::DnsPacket("Short DNS response".into()));
    }
    let tx_id = u16::from_be_bytes([data[0], data[1]]);
    let flags = u16::from_be_bytes([data[2], data[3]]);
    if (flags & 0x8000) == 0 {
        return Err(CombinerError::DnsPacket("Packet is not a DNS response".into()));
    }
    if (flags & 0x7800) != 0 {
        return Err(CombinerError::DnsPacket("Unexpected DNS opcode".into()));
    }
    if (flags & 0x0200) != 0 {
        return Err(CombinerError::DnsPacket("Truncated DNS response (TC=1)".into()));
    }
    let rcode = (flags & 0x000F) as u8;
    let ancount = u16::from_be_bytes([data[6], data[7]]);
    Ok((tx_id, rcode, ancount))
}

/// Verify that the response echoes the exact question section we sent.
pub fn question_matches(data: &[u8], expected_question: &[u8]) -> bool {
    if data.len() < 12 + expected_question.len() {
        return false;
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]);
    qdcount == 1 && data[12..12 + expected_question.len()].eq_ignore_ascii_case(expected_question)
}

pub fn judge_a(rcode: u8, ancount: u16) -> Verdict {
    if rcode == 0 && ancount > 0 {
        Verdict::Alive
    } else if rcode == 3 {
        Verdict::Nx
    } else if rcode == 0 {
        Verdict::Dead
    } else {
        Verdict::Error
    }
}

pub fn judge_aaaa(rcode: u8, ancount: u16, a_verdict: Verdict, _drop_nodata: bool) -> Verdict {
    if rcode == 0 && ancount > 0 {
        Verdict::Alive
    } else if a_verdict == Verdict::Nx && rcode == 3 {
        Verdict::Nx
    } else if a_verdict == Verdict::Nx {
        if rcode == 0 {
            Verdict::Dead
        } else {
            Verdict::Error
        }
    } else if a_verdict == Verdict::Dead && (rcode == 0 || rcode == 3) {
        Verdict::Dead
    } else {
        Verdict::Error
    }
}

/// Check if any proper non-TLD ancestor of `domain` is in `dead_apexes`.
pub fn has_dead_apex(domain: &str, dead_apexes: &HashSet<String>) -> bool {
    if dead_apexes.is_empty() {
        return false;
    }
    let Some(last_dot) = domain.rfind('.') else {
        return false;
    };
    let mut search_from = 0usize;
    while let Some(rel) = domain[search_from..].find('.') {
        let dot = search_from + rel;
        if dot >= last_dot {
            break;
        }
        if dead_apexes.contains(&domain[dot + 1..]) {
            return true;
        }
        search_from = dot + 1;
    }
    false
}

/// Probe a single UDP DNS resolver using `example.com`.
pub fn probe_udp_dns_detail(dns_server: &str, timeout: Duration, port: u16) -> (bool, String) {
    let target: SocketAddr = if let Ok(ip) = dns_server.parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        match (dns_server, port).to_socket_addrs() {
            Ok(mut addrs) => match addrs.next() {
                Some(a) => a,
                None => return (false, "no address".to_string()),
            },
            Err(err) => return (false, err.to_string()),
        }
    };
    let bind_addr: SocketAddr = if target.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return (false, "bind failed".to_string());
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let tx_id: u16 = rand::thread_rng().gen();
    let Ok(pkt) = build_dns_query(DNS_RECHECK_PROBE_DOMAIN, tx_id, DNS_QTYPE_A) else {
        return (false, "query build failed".to_string());
    };
    if let Err(err) = sock.connect(target) {
        return (false, err.to_string());
    }
    if let Err(err) = sock.send(&pkt) {
        return (false, err.to_string());
    }
    let mut buf = [0u8; 512];
    match sock.recv(&mut buf) {
        Ok(n) => match parse_dns_response(&buf[..n]) {
            Ok((resp_id, rcode, _)) if resp_id == tx_id && question_matches(&buf[..n], &pkt[12..]) => {
                (rcode < 6, format!("rcode={rcode}"))
            }
            Ok(_) => (false, "mismatched response".to_string()),
            Err(err) => (false, err.to_string()),
        },
        Err(err) => (false, err.to_string()),
    }
}

/// Probe all configured UDP resolvers and return `(healthy, failed)`.
pub fn probe_udp_resolvers(
    dns_servers: &[String],
    timeout: Duration,
) -> (Vec<String>, Vec<(String, String)>) {
    let mut healthy = Vec::new();
    let mut failed = Vec::new();
    for srv in dns_servers {
        let (ok, detail) = probe_udp_dns_detail(srv, timeout, 53);
        if ok {
            healthy.push(srv.clone());
        } else {
            failed.push((srv.clone(), detail));
        }
    }
    (healthy, failed)
}

/// Identify the operator group of a DNS resolver (well-known provider or `/16`/`/32` prefix).
pub fn resolver_group(server: &str) -> String {
    let text = server.trim().to_ascii_lowercase();
    let stripped = text
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split('%')
        .next()
        .unwrap_or("");
    let ip_opt = stripped
        .parse::<IpAddr>()
        .ok()
        .or_else(|| {
            (text.as_str(), 53u16)
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next().map(|a| a.ip()))
        });
    let Some(ip) = ip_opt else {
        return text;
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if (o[0] == 1 && o[1] == 1 && o[2] == 1) || (o[0] == 1 && o[1] == 0 && o[2] == 0) {
                return "cloudflare".to_string();
            }
            if o[0] == 8 && o[1] == 8 && (o[2] == 8 || o[2] == 4) {
                return "google".to_string();
            }
            if (o[0] == 9 && o[1] == 9 && o[2] == 9) || (o[0] == 149 && o[1] == 112 && o[2] == 112)
            {
                return "quad9".to_string();
            }
            if o[0] == 208 && o[1] == 67 && (o[2] == 222 || o[2] == 220) {
                return "opendns".to_string();
            }
            if o[0] == 94 && o[1] == 140 && (o[2] == 14 || o[2] == 15) {
                return "adguard".to_string();
            }
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            if seg[0] == 0x2606 && seg[1] == 0x4700 && seg[2] == 0x4700 {
                return "cloudflare".to_string();
            }
            if seg[0] == 0x2001 && seg[1] == 0x4860 && seg[2] == 0x4860 {
                return "google".to_string();
            }
            if seg[0] == 0x2620 && (seg[1] == 0x00fe || seg[1] == 0x00ff) {
                return "quad9".to_string();
            }
            if seg[0] == 0x2620 && seg[1] == 0x0119 {
                return "opendns".to_string();
            }
            if seg[0] == 0x2a10 && seg[1] == 0x50c0 {
                return "adguard".to_string();
            }
            format!("{:x}:{:x}:{:x}::/48", seg[0], seg[1], seg[2])
        }
    }
}

/// Lock-free atomic pacing rate limiter for async UDP queries.
struct AsyncRateLimiter {
    start: Instant,
    interval_ns: u64,
    next_allowed_ns: AtomicU64,
}

impl AsyncRateLimiter {
    fn new(rate_per_sec: f64) -> Option<Self> {
        if !rate_per_sec.is_finite() || rate_per_sec <= 0.0 {
            return None;
        }
        let interval_ns = (1_000_000_000.0 / rate_per_sec).clamp(1_000.0, 60_000_000_000.0) as u64;
        Some(Self {
            start: Instant::now(),
            interval_ns,
            next_allowed_ns: AtomicU64::new(0),
        })
    }

    async fn acquire(&self) {
        let now_ns = self.start.elapsed().as_nanos() as u64;
        let mut cur = self.next_allowed_ns.load(Ordering::Relaxed);
        let slot_ns = loop {
            let target = if cur > now_ns { cur } else { now_ns };
            let next = target.saturating_add(self.interval_ns);
            match self.next_allowed_ns.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break target,
                Err(actual) => cur = actual,
            }
        };
        if slot_ns > now_ns {
            tokio::time::sleep(Duration::from_nanos(slot_ns - now_ns)).await;
        }
    }
}

/// Per-worker CSPRNG-seeded TX-ID generator (avoids predictable xorshift64 and per-query thread_rng locks).
struct FastRng(rand::rngs::StdRng);

impl FastRng {
    fn new(seed: u64) -> Self {
        use rand::SeedableRng;
        let mut s = [0u8; 32];
        let mut rng = rand::thread_rng();
        rng.fill(&mut s);
        for (i, b) in seed.to_le_bytes().iter().enumerate() {
            s[i] ^= b;
        }
        Self(rand::rngs::StdRng::from_seed(s))
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        self.0.gen()
    }

    #[inline]
    fn next_u16(&mut self) -> u16 {
        self.0.gen()
    }
}

async fn udp_query_on_socket(
    sock_v4: Option<&TokioUdpSocket>,
    sock_v6: Option<&TokioUdpSocket>,
    addr: SocketAddr,
    pkt: &mut [u8],
    rng: &mut FastRng,
    timeout: Duration,
) -> std::result::Result<(u8, u16), ()> {
    let sock = if addr.is_ipv6() {
        sock_v6.ok_or(())?
    } else {
        sock_v4.ok_or(())?
    };
    let tx_id = rng.next_u16();
    let id_bytes = tx_id.to_be_bytes();
    pkt[0] = id_bytes[0];
    pkt[1] = id_bytes[1];
    sock.send_to(pkt, addr).await.map_err(|_| ())?;
    let mut buf = [0u8; 512];
    let recv_res = tokio::time::timeout(timeout, async {
        let mut discarded = 0u32;
        loop {
            let (n, from) = sock.recv_from(&mut buf).await.map_err(|_| ())?;
            if from == addr {
                if let Ok((resp_id, rcode, ancount)) = parse_dns_response(&buf[..n]) {
                    if resp_id == tx_id && question_matches(&buf[..n], &pkt[12..]) {
                        return Ok((rcode, ancount));
                    }
                }
            }
            discarded += 1;
            if discarded >= 128 {
                return Err(());
            }
        }
    })
    .await;
    recv_res.map_err(|_| ())?
}

async fn query_with_retry_sock(
    sock_v4: Option<&TokioUdpSocket>,
    sock_v6: Option<&TokioUdpSocket>,
    addr: SocketAddr,
    pkt: &mut [u8],
    rng: &mut FastRng,
    timeout: Duration,
    retries: usize,
) -> std::result::Result<(u8, u16), ()> {
    let attempts = retries + 1;
    for attempt in 0..attempts {
        if let Ok(res) = udp_query_on_socket(sock_v4, sock_v6, addr, pkt, rng, timeout).await {
            return Ok(res);
        }
        if attempt + 1 < attempts {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    Err(())
}

#[allow(clippy::too_many_arguments)]
async fn check_domain_udp(
    domain: &str,
    addrs: &[SocketAddr],
    sock_v4: Option<&TokioUdpSocket>,
    sock_v6: Option<&TokioUdpSocket>,
    rng: &mut FastRng,
    timeout: Duration,
    retries: usize,
    failover_limit: usize,
    drop_nodata: bool,
    limiter: Option<&AsyncRateLimiter>,
) -> (Verdict, Option<usize>) {
    if let Some(lim) = limiter {
        lim.acquire().await;
    }
    let Ok(mut pkt) = build_dns_query(domain, 0, DNS_QTYPE_A) else {
        return (Verdict::Error, None);
    };
    let start_idx = (rng.next_u64() as usize) % addrs.len();
    let max_tries = failover_limit.max(1).min(addrs.len());
    let mut a_verdict = Verdict::Error;
    let mut winning_idx: Option<usize> = None;

    for offset in 0..max_tries {
        let idx = (start_idx + offset) % addrs.len();
        if let Ok((rcode, ancount)) =
            query_with_retry_sock(sock_v4, sock_v6, addrs[idx], &mut pkt, rng, timeout, retries)
                .await
        {
            let v = judge_a(rcode, ancount);
            if v != Verdict::Error {
                a_verdict = v;
                winning_idx = Some(idx);
                break;
            }
        }
    }

    if a_verdict == Verdict::Alive {
        return (Verdict::Alive, winning_idx);
    }
    if a_verdict == Verdict::Error {
        return (Verdict::Error, None);
    }

    // Mutate QTYPE in-place from A (1) to AAAA (28) to avoid rebuilding the packet.
    let qlen = pkt.len();
    let qtype_bytes = DNS_QTYPE_AAAA.to_be_bytes();
    pkt[qlen - 4] = qtype_bytes[0];
    pkt[qlen - 3] = qtype_bytes[1];

    let aaaa_start = winning_idx.unwrap_or(start_idx);
    for offset in 0..max_tries {
        let idx = (aaaa_start + offset) % addrs.len();
        if let Ok((rcode, ancount)) =
            query_with_retry_sock(sock_v4, sock_v6, addrs[idx], &mut pkt, rng, timeout, retries)
                .await
        {
            let v = judge_aaaa(rcode, ancount, a_verdict, drop_nodata);
            if v != Verdict::Error {
                return (v, winning_idx.or(Some(idx)));
            }
        }
    }

    (Verdict::Error, None)
}

/// Options for `filter_dead_domains`.
#[derive(Debug, Clone)]
pub struct DnsFilterOptions {
    pub concurrency: usize,
    pub timeout_secs: f64,
    pub dns_servers: Vec<String>,
    pub retries: usize,
    pub failover_threshold: usize,
    pub max_domains_per_sec: f64,
    pub drop_nodata: bool,
    pub dns_mode: DnsMode,
    pub label: String,
    pub quiet: bool,
    pub collect_nx_groups: bool,
}

impl Default for DnsFilterOptions {
    fn default() -> Self {
        Self {
            concurrency: 64,
            timeout_secs: 2.0,
            dns_servers: DEFAULT_DNS_SERVERS.iter().map(|s| s.to_string()).collect(),
            retries: 1,
            failover_threshold: 2,
            max_domains_per_sec: 2000.0,
            drop_nodata: false,
            dns_mode: DnsMode::Auto,
            label: "DNS".to_string(),
            quiet: false,
            collect_nx_groups: false,
        }
    }
}

/// Output of `filter_dead_domains`.
#[derive(Debug, Default)]
pub struct DnsFilterResult {
    pub alive: Vec<String>,
    pub dropped_count: usize,
    pub dropped_domains: Vec<String>,
    pub dropped_nodata_domains: Vec<String>,
    pub prior_nx_groups: HashMap<String, HashSet<String>>,
    pub used_doh: bool,
}

/// Filter out dead domains using UDP DNS (with automatic or explicit DoH fallback).
pub fn filter_dead_domains(
    domains: &[String],
    opts: &DnsFilterOptions,
    cache: Option<&DnsCache>,
    interrupt_flag: Option<&Arc<AtomicBool>>,
) -> Result<DnsFilterResult> {
    if domains.is_empty() {
        return Ok(DnsFilterResult::default());
    }

    let servers: Vec<String> = if opts.dns_servers.is_empty() {
        DEFAULT_DNS_SERVERS.iter().map(|s| s.to_string()).collect()
    } else {
        opts.dns_servers.clone()
    };

    let probe_timeout = Duration::from_secs_f64(if opts.timeout_secs.is_finite() {
        opts.timeout_secs.clamp(0.5, 60.0)
    } else {
        2.0
    });
    let (use_doh, pre_probed_healthy) = match opts.dns_mode {
        DnsMode::Doh => (true, None),
        DnsMode::Udp => (false, None),
        DnsMode::Auto => {
            let (healthy, _) = probe_udp_resolvers(&servers, probe_timeout);
            let doh = healthy.is_empty();
            (doh, Some(healthy))
        }
    };

    if use_doh {
        return filter_dead_domains_doh(domains, &servers, opts, cache, interrupt_flag);
    }

    let healthy_servers = match pre_probed_healthy {
        Some(h) => h,
        None => probe_udp_resolvers(&servers, probe_timeout).0,
    };
    let active_servers = if healthy_servers.is_empty() {
        servers.clone()
    } else {
        healthy_servers
    };

    let mut server_addrs = Vec::new();
    let mut server_groups = Vec::new();
    for srv in &active_servers {
        let addr_opt = if let Ok(ip) = srv.parse::<IpAddr>() {
            Some(SocketAddr::new(ip, 53))
        } else {
            (srv.as_str(), 53u16)
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
        };
        if let Some(addr) = addr_opt {
            server_addrs.push(addr);
            server_groups.push(resolver_group(srv));
        }
    }
    if server_addrs.is_empty() {
        return Err(CombinerError::Runtime(
            "No valid DNS resolver addresses could be resolved.".into(),
        ));
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let timeout = Duration::from_secs_f64(if opts.timeout_secs.is_finite() { opts.timeout_secs.clamp(0.2, 60.0) } else { 2.0 });
    let total = domains.len();
    let style = CliStyle::detect();
    let start = Instant::now();
    let completed = Arc::new(AtomicUsize::new(0));
    let alive_count = Arc::new(AtomicUsize::new(0));
    let dead_count = Arc::new(AtomicUsize::new(0));

    let workers = opts.concurrency.max(1).min(total);
    let limiter = AsyncRateLimiter::new(opts.max_domains_per_sec).map(Arc::new);
    let addrs_arc = Arc::new(server_addrs);
    let has_v4 = addrs_arc.iter().any(|a| a.is_ipv4());
    let has_v6 = addrs_arc.iter().any(|a| a.is_ipv6());
    let domains_arc: Arc<[String]> = Arc::from(domains.to_vec().into_boxed_slice());
    let cursor = Arc::new(AtomicUsize::new(0));
    let out_slots: Arc<TokioMutex<Vec<(Verdict, Option<usize>)>>> =
        Arc::new(TokioMutex::new(vec![(Verdict::Error, None); total]));
    let interrupt_arc = interrupt_flag.cloned();
    let failover_limit = if opts.failover_threshold == 0 {
        addrs_arc.len()
    } else {
        opts.failover_threshold
    };

    let verdicts: Vec<(Verdict, Option<usize>)> = rt.block_on(async {
        let mut handles = Vec::with_capacity(workers);
        for w_id in 0..workers {
            let addrs = Arc::clone(&addrs_arc);
            let doms = Arc::clone(&domains_arc);
            let cur = Arc::clone(&cursor);
            let slots = Arc::clone(&out_slots);
            let lim = limiter.clone();
            let comp = Arc::clone(&completed);
            let alive_c = Arc::clone(&alive_count);
            let dead_c = Arc::clone(&dead_count);
            let intr = interrupt_arc.clone();
            let quiet = opts.quiet;
            let retries = opts.retries;
            let drop_nodata = opts.drop_nodata;
            let st = style;

            handles.push(tokio::spawn(async move {
                let sock_v4 = if has_v4 {
                    TokioUdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
                        .await
                        .ok()
                } else {
                    None
                };
                let sock_v6 = if has_v6 {
                    TokioUdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
                        .await
                        .ok()
                } else {
                    None
                };
                let seed = rand::thread_rng().gen::<u64>() ^ ((w_id as u64).wrapping_mul(0x9e37_79b9));
                let mut rng = FastRng::new(seed);
                let mut local_results: Vec<(usize, Verdict, Option<usize>)> = Vec::with_capacity(64);

                loop {
                    if intr.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)) {
                        break;
                    }
                    let idx = cur.fetch_add(1, Ordering::Relaxed);
                    if idx >= total {
                        break;
                    }
                    let (v, win_idx) = check_domain_udp(
                        &doms[idx],
                        &addrs,
                        sock_v4.as_ref(),
                        sock_v6.as_ref(),
                        &mut rng,
                        timeout,
                        retries,
                        failover_limit,
                        drop_nodata,
                        lim.as_deref(),
                    )
                    .await;
                    local_results.push((idx, v, win_idx));
                    let done = comp.fetch_add(1, Ordering::Relaxed) + 1;
                    match v {
                        Verdict::Alive | Verdict::Error => {
                            alive_c.fetch_add(1, Ordering::Relaxed);
                        }
                        Verdict::Nx | Verdict::Dead => {
                            dead_c.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    if !quiet && (done % 500 == 0 || done == total) {
                        render_progress_bar(
                            &st,
                            done,
                            total,
                            alive_c.load(Ordering::Relaxed),
                            dead_c.load(Ordering::Relaxed),
                            start.elapsed().as_secs_f64(),
                        );
                    }
                    if local_results.len() >= 256 {
                        let mut guard = slots.lock().await;
                        for (i, rv, rw) in local_results.drain(..) {
                            guard[i] = (rv, rw);
                        }
                    }
                }
                if !local_results.is_empty() {
                    let mut guard = slots.lock().await;
                    for (i, rv, rw) in local_results.drain(..) {
                        guard[i] = (rv, rw);
                    }
                }
            }));
        }

        for h in handles {
            let _ = h.await;
        }
        let mut guard = out_slots.lock().await;
        std::mem::take(&mut *guard)
    });

    if interrupt_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
        return Err(CombinerError::Interrupted);
    }

    let mut result = DnsFilterResult::default();
    let track_cache = cache.is_some_and(|c| c.enabled);
    let mut newly_alive = if track_cache {
        Vec::with_capacity(domains.len() / 2)
    } else {
        Vec::new()
    };
    for (dom, (v, win_idx)) in domains.iter().zip(verdicts.into_iter()) {
        match v {
            Verdict::Alive => {
                result.alive.push(dom.clone());
                if track_cache {
                    newly_alive.push(dom.clone());
                }
            }
            Verdict::Error => {
                // Fail-open on transient DNS errors so live domains aren't lost.
                result.alive.push(dom.clone());
            }
            Verdict::Nx => {
                result.dropped_count += 1;
                result.dropped_domains.push(dom.clone());
                if opts.collect_nx_groups {
                    if let Some(idx) = win_idx {
                        if let Some(grp) = server_groups.get(idx) {
                            result
                                .prior_nx_groups
                                .entry(dom.clone())
                                .or_default()
                                .insert(grp.clone());
                        }
                    }
                }
            }
            Verdict::Dead => {
                if opts.drop_nodata {
                    result.dropped_count += 1;
                    result.dropped_nodata_domains.push(dom.clone());
                } else {
                    result.alive.push(dom.clone());
                    if track_cache {
                        newly_alive.push(dom.clone());
                    }
                }
            }
        }
    }

    if let Some(c) = cache {
        c.mark_alive(newly_alive);
    }
    Ok(result)
}

#[derive(Debug, Deserialize)]
struct DohResponse {
    #[serde(rename = "Status")]
    status: Option<u8>,
    #[serde(rename = "Answer")]
    answer: Option<Vec<IgnoredAny>>,
}

fn doh_endpoint_for_server(server: &str) -> Option<(&'static str, &'static str)> {
    match server {
        "1.1.1.1" | "1.0.0.1" => Some(("https://cloudflare-dns.com/dns-query", "cloudflare")),
        "8.8.8.8" | "8.8.4.4" => Some(("https://dns.google/resolve", "google")),
        "94.140.14.14" | "94.140.15.15" => Some(("https://dns.adguard-dns.com/resolve", "adguard")),
        _ => None,
    }
}

fn filter_dead_domains_doh(
    domains: &[String],
    servers: &[String],
    opts: &DnsFilterOptions,
    cache: Option<&DnsCache>,
    interrupt_flag: Option<&Arc<AtomicBool>>,
) -> Result<DnsFilterResult> {
    let client = build_safe_http_client(Duration::from_secs_f64(if opts.timeout_secs.is_finite() { opts.timeout_secs.clamp(1.0, 60.0) } else { 2.0 }))?;
    let mut endpoints: Vec<(&'static str, String)> = Vec::new();
    let mut seen_ep: HashSet<&'static str> = HashSet::new();
    for srv in servers {
        if let Some((ep, grp)) = doh_endpoint_for_server(srv.as_str()) {
            if seen_ep.insert(ep) {
                endpoints.push((ep, grp.to_string()));
            }
        }
    }
    if endpoints.is_empty() {
        endpoints.push(("https://cloudflare-dns.com/dns-query", "cloudflare".to_string()));
    }
    let mut result = DnsFilterResult {
        used_doh: true,
        ..Default::default()
    };
    let track_cache = cache.is_some_and(|c| c.enabled);
    let mut newly_alive = Vec::new();
    let style = CliStyle::detect();
    let start = Instant::now();
    let total = domains.len();

    for (idx, dom) in domains.iter().enumerate() {
        if interrupt_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            if let Some(c) = cache {
                c.mark_alive(newly_alive);
            }
            return Err(CombinerError::Interrupted);
        }
        let (endpoint, doh_group) = &endpoints[idx % endpoints.len()];
        let query_doh = |qtype: &str| -> Option<(u8, u16)> {
            let r = client
                .get(*endpoint)
                .query(&[("name", dom.as_str()), ("type", qtype)])
                .header(ACCEPT, "application/dns-json")
                .send()
                .ok()?;
            if !r.status().is_success() {
                return None;
            }
            if let Some(ct) = r.headers().get(reqwest::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) {
                if !ct.to_ascii_lowercase().contains("json") {
                    return None;
                }
            }
            let bytes = read_bounded(r, 64 * 1024).ok()?;
            let data: DohResponse = serde_json::from_slice(&bytes).ok()?;
            let rcode = data.status.unwrap_or(2);
            let ancount = data.answer.map(|a| a.len().min(u16::MAX as usize) as u16).unwrap_or(0);
            Some((rcode, ancount))
        };
        let a_verdict = match query_doh("A") {
            Some((rcode, ancount)) => judge_a(rcode, ancount),
            None => Verdict::Error,
        };
        let verdict = match a_verdict {
            Verdict::Alive | Verdict::Error => a_verdict,
            Verdict::Nx | Verdict::Dead => match query_doh("AAAA") {
                Some((rcode, ancount)) => judge_aaaa(rcode, ancount, a_verdict, opts.drop_nodata),
                None => Verdict::Error,
            },
        };
        match verdict {
            Verdict::Alive => {
                result.alive.push(dom.clone());
                if track_cache {
                    newly_alive.push(dom.clone());
                }
            }
            Verdict::Error => {
                result.alive.push(dom.clone());
            }
            Verdict::Nx => {
                result.dropped_count += 1;
                result.dropped_domains.push(dom.clone());
                if opts.collect_nx_groups {
                    result
                        .prior_nx_groups
                        .entry(dom.clone())
                        .or_default()
                        .insert(doh_group.clone());
                }
            }
            Verdict::Dead => {
                if opts.drop_nodata {
                    result.dropped_count += 1;
                    result.dropped_nodata_domains.push(dom.clone());
                } else {
                    result.alive.push(dom.clone());
                    if track_cache {
                        newly_alive.push(dom.clone());
                    }
                }
            }
        }
        let done = idx + 1;
        if !opts.quiet && (done % 100 == 0 || done == total) {
            render_progress_bar(
                &style,
                done,
                total,
                result.alive.len(),
                result.dropped_count,
                start.elapsed().as_secs_f64(),
            );
        }
    }

    if let Some(c) = cache {
        c.mark_alive(newly_alive);
    }
    Ok(result)
}

/// Output of `confirm_dead_domains`.
#[derive(Debug, Default)]
pub struct ConfirmDeadResult {
    pub confirmed_dead: Vec<String>,
    pub alive: Vec<String>,
    pub inconclusive: Vec<String>,
    pub skipped_reason: Option<String>,
}

/// Re-check candidate dead domains across independent DNS provider groups, carrying over `prior_nx_groups`.
pub fn confirm_dead_domains(
    domains: &[String],
    resolvers: &[String],
    timeout_secs: f64,
    required_resolvers: usize,
    concurrency: usize,
    drop_nodata: bool,
    prior_nx_groups: Option<&HashMap<String, HashSet<String>>>,
) -> Result<ConfirmDeadResult> {
    if domains.is_empty() {
        return Ok(ConfirmDeadResult::default());
    }
    let required = if required_resolvers == 0 {
        DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS.max(1)
    } else {
        required_resolvers
    };
    let mut seen_srv: HashSet<&str> = HashSet::with_capacity(resolvers.len());
    let mut srv_addrs: Vec<(String, SocketAddr, String)> = Vec::with_capacity(resolvers.len());
    for srv in resolvers {
        if srv.is_empty() || !seen_srv.insert(srv.as_str()) {
            continue;
        }
        let addr_opt = if let Ok(ip) = srv.parse::<IpAddr>() {
            Some(SocketAddr::new(ip, 53))
        } else {
            (srv.as_str(), 53u16)
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
        };
        if let Some(addr) = addr_opt {
            let grp = resolver_group(srv);
            srv_addrs.push((srv.clone(), addr, grp));
        }
    }
    let distinct_groups: HashSet<&str> = srv_addrs.iter().map(|(_, _, g)| g.as_str()).collect();
    if distinct_groups.len() < required {
        return Ok(ConfirmDeadResult {
            inconclusive: domains.to_vec(),
            skipped_reason: Some(format!(
                "only {} different DNS provider(s) are reachable/configured and {} are needed",
                distinct_groups.len(),
                required
            )),
            ..Default::default()
        });
    }

    // Short-circuit domains already confirmed by prior_nx_groups without building a Tokio runtime.
    let mut res = ConfirmDeadResult::default();
    let mut remaining: Vec<String> = Vec::with_capacity(domains.len());
    for dom in domains {
        let prior_len = prior_nx_groups
            .and_then(|m| m.get(dom))
            .map(|s| s.len())
            .unwrap_or(0);
        if prior_len >= required {
            res.confirmed_dead.push(dom.clone());
        } else {
            remaining.push(dom.clone());
        }
    }
    if remaining.is_empty() {
        return Ok(res);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let timeout = Duration::from_secs_f64(if timeout_secs.is_finite() { timeout_secs.clamp(0.2, 60.0) } else { 2.0 });
    let rem_len = remaining.len();
    let workers = concurrency.max(1).min(rem_len);
    let addrs_arc = Arc::new(srv_addrs);
    let has_v4 = addrs_arc.iter().any(|(_, a, _)| a.is_ipv4());
    let has_v6 = addrs_arc.iter().any(|(_, a, _)| a.is_ipv6());
    let prior_arc = Arc::new(prior_nx_groups.cloned().unwrap_or_default());
    let rem_arc: Arc<[String]> = Arc::from(remaining.into_boxed_slice());
    let cursor = Arc::new(AtomicUsize::new(0));
    let out_slots: Arc<TokioMutex<Vec<Verdict>>> = Arc::new(TokioMutex::new(vec![Verdict::Error; rem_len]));

    let verdicts: Vec<Verdict> = rt.block_on(async {
        let mut handles = Vec::with_capacity(workers);
        for w_id in 0..workers {
            let addrs = Arc::clone(&addrs_arc);
            let prior = Arc::clone(&prior_arc);
            let doms = Arc::clone(&rem_arc);
            let cur = Arc::clone(&cursor);
            let slots = Arc::clone(&out_slots);

            handles.push(tokio::spawn(async move {
                let sock_v4 = if has_v4 {
                    TokioUdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
                        .await
                        .ok()
                } else {
                    None
                };
                let sock_v6 = if has_v6 {
                    TokioUdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0))
                        .await
                        .ok()
                } else {
                    None
                };
                let seed = rand::thread_rng().gen::<u64>() ^ ((w_id as u64).wrapping_mul(0x9e37_79b9));
                let mut rng = FastRng::new(seed);
                let mut local: Vec<(usize, Verdict)> = Vec::with_capacity(64);

                loop {
                    let idx = cur.fetch_add(1, Ordering::Relaxed);
                    if idx >= rem_len {
                        break;
                    }
                    let dom = &doms[idx];
                    let mut nx_groups: HashSet<String> =
                        prior.get(dom).cloned().unwrap_or_default();
                    let mut saw_alive = false;
                    if let Ok(mut pkt) = build_dns_query(dom, 0, DNS_QTYPE_A) {
                        for (_srv, addr, grp) in addrs.iter() {
                            if nx_groups.contains(grp) {
                                continue;
                            }
                            if nx_groups.len() >= required {
                                break;
                            }
                            let qlen = pkt.len();
                            let a_bytes = DNS_QTYPE_A.to_be_bytes();
                            pkt[qlen - 4] = a_bytes[0];
                            pkt[qlen - 3] = a_bytes[1];
                            if let Ok((rcode, ancount)) = query_with_retry_sock(
                                sock_v4.as_ref(),
                                sock_v6.as_ref(),
                                *addr,
                                &mut pkt,
                                &mut rng,
                                timeout,
                                1,
                            )
                            .await
                            {
                                let va = judge_a(rcode, ancount);
                                if va == Verdict::Alive {
                                    saw_alive = true;
                                    break;
                                }
                                if va == Verdict::Nx || va == Verdict::Dead {
                                    let aaaa_bytes = DNS_QTYPE_AAAA.to_be_bytes();
                                    pkt[qlen - 4] = aaaa_bytes[0];
                                    pkt[qlen - 3] = aaaa_bytes[1];
                                    if let Ok((rcode6, ancount6)) = query_with_retry_sock(
                                        sock_v4.as_ref(),
                                        sock_v6.as_ref(),
                                        *addr,
                                        &mut pkt,
                                        &mut rng,
                                        timeout,
                                        1,
                                    )
                                    .await
                                    {
                                        let v6 = judge_aaaa(rcode6, ancount6, va, drop_nodata);
                                        if v6 == Verdict::Alive {
                                            saw_alive = true;
                                            break;
                                        }
                                        if v6 == Verdict::Nx || (drop_nodata && v6 == Verdict::Dead) {
                                            nx_groups.insert(grp.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let final_v = if saw_alive {
                        Verdict::Alive
                    } else if nx_groups.len() >= required {
                        Verdict::Nx
                    } else {
                        Verdict::Error
                    };
                    local.push((idx, final_v));
                }
                if !local.is_empty() {
                    let mut guard = slots.lock().await;
                    for (i, v) in local {
                        guard[i] = v;
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.await;
        }
        let mut guard = out_slots.lock().await;
        std::mem::take(&mut *guard)
    });

    for (i, v) in verdicts.into_iter().enumerate() {
        let dom = rem_arc[i].clone();
        match v {
            Verdict::Alive => res.alive.push(dom),
            Verdict::Nx | Verdict::Dead => res.confirmed_dead.push(dom),
            Verdict::Error => res.inconclusive.push(dom),
        }
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_query_packet_and_response_roundtrip() {
        let pkt = build_dns_query("example.com", 0x1234, DNS_QTYPE_A).unwrap();
        assert_eq!(u16::from_be_bytes([pkt[0], pkt[1]]), 0x1234);
        // Simulate a response with QR=1, RCODE=3 (NXDOMAIN), QDCOUNT=1, ANCOUNT=0
        let mut resp = pkt.clone();
        resp[2] = 0x81;
        resp[3] = 0x83;
        let (tx, rcode, ancount) = parse_dns_response(&resp).unwrap();
        assert_eq!(tx, 0x1234);
        assert_eq!(rcode, 3);
        assert_eq!(ancount, 0);
        assert!(question_matches(&resp, &pkt[12..]));
        assert_eq!(judge_a(rcode, ancount), Verdict::Nx);
    }

    #[test]
    fn dead_apex_detection() {
        let dead: HashSet<String> = ["dead.example".into()].into_iter().collect();
        assert!(has_dead_apex("sub.dead.example", &dead));
        assert!(has_dead_apex("a.b.dead.example", &dead));
        assert!(!has_dead_apex("dead.example", &dead));
        assert!(!has_dead_apex("alive.example", &dead));
    }

    #[test]
    fn resolver_groups_distinct_providers() {
        assert_eq!(resolver_group("1.1.1.1"), "cloudflare");
        assert_eq!(resolver_group("1.0.0.1"), "cloudflare");
        assert_eq!(resolver_group("8.8.8.8"), "google");
        assert_eq!(resolver_group("9.9.9.9"), "quad9");
        assert_eq!(resolver_group("208.67.222.222"), "opendns");
        assert_eq!(resolver_group("94.140.14.14"), "adguard");
    }
}
