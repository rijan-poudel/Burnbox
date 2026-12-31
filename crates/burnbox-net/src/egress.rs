//! Capability-scoped HTTP/CONNECT egress proxy.
//!
//! Every outbound request is authenticated with a per-run CSPRNG token, checked
//! against always-blocked private/LAN/loopback/metadata/CGNAT CIDRs, resolved
//! exactly once inside the proxy (DNS-rebinding defense), and subject to a
//! read-only vs upload capability split.

use burnbox_core::profiles::domain_in_list;
use burnbox_core::types::NetMode;
use burnbox_core::util::{now_iso8601, write_atomic};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const BLOCKED_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cidr {
    V4 { ip: Ipv4Addr, prefix: u8 },
    V6 { ip: Ipv6Addr, prefix: u8 },
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr_s, prefix_s) = s
            .split_once('/')
            .ok_or_else(|| format!("CIDR '{s}' missing /prefix"))?;
        let prefix: u8 = prefix_s
            .parse()
            .map_err(|_| format!("invalid CIDR prefix in '{s}'"))?;
        match addr_s.parse::<IpAddr>().map_err(|e| e.to_string())? {
            IpAddr::V4(ip) if prefix <= 32 => Ok(Cidr::V4 { ip, prefix }),
            IpAddr::V6(ip) if prefix <= 128 => Ok(Cidr::V6 { ip, prefix }),
            _ => Err(format!("invalid CIDR '{s}'")),
        }
    }

    /// Matches `ip` against the CIDR. IPv4-mapped IPv6 addresses
    /// (`::ffff:a.b.c.d`) are unwrapped to IPv4 first so a mapped loopback or
    /// metadata address can never slip past the IPv4 CIDR list.
    pub fn contains(&self, ip: &IpAddr) -> bool {
        let ip = &canonical_ip(ip);
        match (self, ip) {
            (Cidr::V4 { ip: base, prefix }, IpAddr::V4(target)) => {
                let mask = if *prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - *prefix)
                };
                (u32::from(*base) & mask) == (u32::from(*target) & mask)
            }
            (Cidr::V6 { ip: base, prefix }, IpAddr::V6(target)) => {
                let mask = if *prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - *prefix)
                };
                (u128::from(*base) & mask) == (u128::from(*target) & mask)
            }
            _ => false,
        }
    }
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1` → `127.0.0.1`) and
/// returns every other address unchanged.
pub fn canonical_ip(ip: &IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(*v6),
        },
        other => *other,
    }
}

pub fn blocked_cidrs() -> Vec<Cidr> {
    BLOCKED_CIDRS.iter().map(|s| Cidr::parse(s).unwrap()).collect()
}

/// True if `ip` falls in any always-blocked range. IPv4-mapped IPv6 addresses
/// are unwrapped before matching.
pub fn is_blocked_ip(ip: &IpAddr) -> bool {
    let canonical = canonical_ip(ip);
    blocked_cidrs().iter().any(|c| c.contains(&canonical))
}

/// Strips an optional `:port` or `[ipv6]:port` suffix and normalizes casing.
///
/// The implementation lives in `burnbox_core::profiles` so `--allow` patterns
/// and the proxy's request host are normalized by the exact same code.
pub use burnbox_core::profiles::normalize_host;

#[derive(Debug, Clone)]
pub struct EgressPolicy {
    pub mode: NetMode,
    pub read_only_domains: Vec<String>,
    pub upload_domains: Vec<String>,
    pub token: String,
    pub log_path: Option<PathBuf>,
    pub max_connections: usize,
    pub active_connections: Arc<AtomicUsize>,
}

impl EgressPolicy {
    pub fn new(
        mode: NetMode,
        read_only_domains: Vec<String>,
        upload_domains: Vec<String>,
        token: String,
        log_path: Option<PathBuf>,
    ) -> Self {
        Self {
            mode,
            read_only_domains,
            upload_domains,
            token,
            log_path,
            max_connections: 256,
            active_connections: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn token_ok(&self, supplied: &str) -> bool {
        let a = self.token.as_bytes();
        let b = supplied.as_bytes();
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    fn log_denial(&self, host: &str, method: &str, reason: &str) {
        let Some(path) = &self.log_path else { return };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let line = format!(
            "{} DENY host={} method={} reason={}\n",
            now_iso8601(),
            host,
            method,
            reason
        );
        if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = f.write_all(line.as_bytes());
        }
    }

    /// Authorization gate shared by HTTP and CONNECT requests.
    pub fn authorize(&self, raw_host: &str, method: &str, supplied_token: &str) -> Result<(), String> {
        let host = normalize_host(raw_host)?;
        if !self.token_ok(supplied_token) {
            self.log_denial(&host, method, "missing or invalid per-run token");
            return Err("missing or invalid per-run proxy token".into());
        }
        if self.active_connections.load(Ordering::Relaxed) >= self.max_connections {
            self.log_denial(&host, method, "connection cap reached");
            return Err("egress connection cap reached".into());
        }
        if self.mode == NetMode::None {
            self.log_denial(&host, method, "network disabled (--net none)");
            return Err("network is disabled (--net none)".into());
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            let canonical = canonical_ip(&ip);
            if is_blocked_ip(&canonical) {
                self.log_denial(&host, method, "blocked private/loopback/metadata CIDR");
                return Err(format!("blocked destination IP {ip}"));
            }
        }
        let read_only = domain_in_list(&self.read_only_domains, &host);
        let upload_ok = domain_in_list(&self.upload_domains, &host);
        if self.mode == NetMode::Allowlist && !read_only && !upload_ok {
            self.log_denial(&host, method, "not in allowlist");
            return Err(format!("domain '{host}' is not allowlisted"));
        }
        if read_only && !upload_ok {
            let m = method.to_ascii_uppercase();
            if m != "GET" && m != "HEAD" && m != "CONNECT" && m != "OPTIONS" {
                self.log_denial(&host, method, "read-only capability (upload blocked)");
                return Err(format!(
                    "method {method} to '{host}' requires --allow-upload {host}"
                ));
            }
        }
        Ok(())
    }

    /// Resolves DNS once and validates *all* returned IPs before dialing the
    /// validated numeric address (prevents DNS rebinding / TOCTOU).
    pub fn resolve_and_dial(&self, raw_host: &str, port: u16) -> Result<TcpStream, String> {
        let host = normalize_host(raw_host)?;
        let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(canonical_ip(&ip), port)]
        } else {
            (host.as_str(), port)
                .to_socket_addrs()
                .map_err(|e| format!("DNS resolution failed for '{host}': {e}"))?
                .collect()
        };
        if addrs.is_empty() {
            return Err(format!("no addresses resolved for '{host}'"));
        }
        for addr in &addrs {
            if is_blocked_ip(&canonical_ip(&addr.ip())) {
                self.log_denial(&host, "DIAL", "DNS resolved to blocked CIDR");
                return Err(format!(
                    "DNS-rebinding defense: '{host}' resolved to blocked IP {}",
                    addr.ip()
                ));
            }
        }
        let mut last_err = String::new();
        for addr in &addrs {
            match TcpStream::connect_timeout(addr, Duration::from_secs(10)) {
                Ok(stream) => return Ok(stream),
                Err(e) => last_err = e.to_string(),
            }
        }
        Err(format!("connect to {host}:{port} failed: {last_err}"))
    }
}

/// Decodes standard base64 (used for `Proxy-Authorization: Basic`).
fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Extracts the per-run token from proxy request headers.
///
/// Accepts the header forms real tools emit:
/// * `Proxy-Authorization: Bearer <token>` / `X-Burnbox-Token: <token>`
/// * `Proxy-Authorization: Basic base64(<token>:)` — what curl, npm, pip and
///   git send when the proxy URL embeds credentials (`http://<token>@host:port`).
pub fn extract_token(headers: &str) -> String {
    for line in headers.lines() {
        let (name, value) = line.split_once(':').unwrap_or((line, ""));
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "proxy-authorization" {
            if let Some(tok) = value
                .strip_prefix("bearer ")
                .or_else(|| value.strip_prefix("Bearer "))
            {
                return tok.trim().to_string();
            }
            if value
                .get(..6)
                .is_some_and(|p| p.eq_ignore_ascii_case("basic "))
            {
                let decoded = base64_decode(value.get(6..).unwrap_or("")).unwrap_or_default();
                let text = String::from_utf8_lossy(&decoded).into_owned();
                // `Basic base64(user:password)` — the token is the user part.
                return text.split(':').next().unwrap_or("").trim().to_string();
            }
            return value.to_string();
        }
        if name == "x-burnbox-token" {
            return value.to_string();
        }
    }
    String::new()
}

fn read_request_head(stream: &mut TcpStream) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while buf.len() < 16 * 1024 {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                buf.push(byte[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    String::from_utf8(buf).map_err(|e| e.to_string())
}

/// Copies bytes in both directions between two TCP streams until both halves close.
pub fn bridge_streams(mut a: TcpStream, mut b: TcpStream) {
    let mut a_read = match a.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut b_read = match b.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let t1 = thread::spawn(move || {
        let mut buf = [0u8; 32 * 1024];
        loop {
            match a_read.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if b.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = b.shutdown(std::net::Shutdown::Write);
    });
    let t2 = thread::spawn(move || {
        let mut buf = [0u8; 32 * 1024];
        loop {
            match b_read.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if a.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = a.shutdown(std::net::Shutdown::Write);
    });
    let _ = t1.join();
    let _ = t2.join();
}

fn deny_response(stream: &mut TcpStream, status: &str, reason: &str) {
    let body = format!("Burnbox egress denied: {reason}\n");
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_client(mut client: TcpStream, policy: EgressPolicy) {
    // The listener is non-blocking; on macOS/BSD the accepted socket inherits
    // O_NONBLOCK (Linux clears it). Without this the 30s read timeout below is
    // ignored and every read returns `WouldBlock` at once, so CONNECT tunnels
    // close immediately on macOS.
    if client.set_nonblocking(false).is_err() {
        return;
    }
    let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
    let head = match read_request_head(&mut client) {
        Ok(h) if !h.is_empty() => h,
        _ => return,
    };
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 3 {
        return;
    }
    let method = parts[0];
    let target = parts[1];
    let token = extract_token(&head);
    let token = token.as_str();
    let guard = ConnectionGuard::new(&policy);

    if method.eq_ignore_ascii_case("CONNECT") {
        let authority = target;
        let (host, port) = split_authority(authority, 443);
        if let Err(reason) = policy.authorize(&host, "CONNECT", token) {
            deny_response(&mut client, "403 Forbidden", &reason);
            return;
        }
        match policy.resolve_and_dial(&host, port) {
            Ok(upstream) => {
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: burnbox\r\n\r\n")
                    .is_ok()
                {
                    bridge_streams(client, upstream);
                }
            }
            Err(reason) => deny_response(&mut client, "502 Bad Gateway", &reason),
        }
        return;
    }

    // Plain HTTP proxy request: absolute-form URI.
    let uri = if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        rest
    } else {
        deny_response(&mut client, "400 Bad Request", "absolute HTTP URI required");
        return;
    };
    let (authority, path) = match uri.find('/') {
        Some(idx) => (&uri[..idx], &uri[idx..]),
        None => (uri, "/"),
    };
    let default_port = if target.starts_with("https://") { 443 } else { 80 };
    let (host, port) = split_authority(authority, default_port);
    if let Err(reason) = policy.authorize(&host, method, token) {
        deny_response(&mut client, "403 Forbidden", &reason);
        return;
    }
    let mut upstream = match policy.resolve_and_dial(&host, port) {
        Ok(s) => s,
        Err(reason) => {
            deny_response(&mut client, "502 Bad Gateway", &reason);
            return;
        }
    };
    let mut forwarded = format!("{method} {path} HTTP/1.1\r\n");
    let mut has_host = false;
    for line in head.lines().skip(1) {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-authorization:")
            || lower.starts_with("proxy-connection:")
            || lower.starts_with("proxy-host:")
            || lower.starts_with("connection:")
        {
            continue;
        }
        if lower.starts_with("host:") {
            has_host = true;
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    if !has_host {
        forwarded.push_str(&format!("Host: {host}\r\n"));
    }
    forwarded.push_str("Connection: close\r\n\r\n");
    if upstream.write_all(forwarded.as_bytes()).is_ok() {
        bridge_streams(client, upstream);
    }
    drop(guard);
}

fn split_authority(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, port_s)) = rest.split_once("]:") {
            return (host.to_string(), port_s.parse().unwrap_or(default_port));
        }
        return (rest.trim_end_matches(']').to_string(), default_port);
    }
    if let Some((host, port_s)) = authority.rsplit_once(':') {
        return (host.to_string(), port_s.parse().unwrap_or(default_port));
    }
    (authority.to_string(), default_port)
}

struct ConnectionGuard(Arc<AtomicUsize>);
impl ConnectionGuard {
    fn new(policy: &EgressPolicy) -> Self {
        policy.active_connections.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(&policy.active_connections))
    }
}
impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct ProxyHandle {
    pub addr: SocketAddr,
    policy: EgressPolicy,
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ProxyHandle {
    pub fn spawn(bind: SocketAddr, policy: EgressPolicy) -> Result<Self, String> {
        let listener = TcpListener::bind(bind)
            .map_err(|e| format!("bind egress proxy {bind}: {e}"))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        listener
            .set_nonblocking(true)
            .map_err(|e| e.to_string())?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);
        let server_policy = policy.clone();
        let thread = thread::spawn(move || {
            while !shutdown_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let p = server_policy.clone();
                        thread::spawn(move || handle_client(stream, p));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            addr,
            policy,
            shutdown,
            thread: Some(thread),
        })
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        let _ = &self.policy;
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

/// Writes a compact proxy configuration receipt next to the run log.
pub fn write_proxy_receipt(path: &Path, addr: SocketAddr, mode: NetMode) -> Result<(), String> {
    let data = format!("addr={addr}\nmode={}\n", mode.as_str());
    write_atomic(path, data.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(mode: NetMode) -> EgressPolicy {
        EgressPolicy::new(
            mode,
            vec![
                "registry.npmjs.org".into(),
                "*.npmjs.org".into(),
                "pypi.org".into(),
            ],
            vec!["upload.example.com".into()],
            "test-token".into(),
            None,
        )
    }

    #[test]
    fn normalize_host_strips_ports_from_bare_hosts_urls_and_ipv6() {
        assert_eq!(normalize_host("Example.COM").unwrap(), "example.com");
        assert_eq!(normalize_host("example.com.").unwrap(), "example.com");
        assert_eq!(normalize_host("example.com:8443").unwrap(), "example.com");
        assert_eq!(normalize_host("https://example.com").unwrap(), "example.com");
        // A URL with an explicit port must yield the host only, not `host:port`.
        assert_eq!(
            normalize_host("https://example.com:8443/path?q=1").unwrap(),
            "example.com"
        );
        assert_eq!(normalize_host("http://example.com/x").unwrap(), "example.com");
        // IPv6 literals (bracketed, with or without a port) stay intact.
        assert_eq!(normalize_host("[2606:4700:4700::1111]").unwrap(), "2606:4700:4700::1111");
        assert_eq!(
            normalize_host("[2606:4700:4700::1111]:443").unwrap(),
            "2606:4700:4700::1111"
        );
        // Bare IPv6 (multiple colons) is not mistaken for host:port.
        assert_eq!(normalize_host("2606:4700:4700::1111").unwrap(), "2606:4700:4700::1111");
        assert!(normalize_host("").is_err());
        assert!(normalize_host("bad host").is_err());
        assert!(normalize_host("[not-closed").is_err());
    }

    #[test]
    fn cidr_blocks_all_required_ranges() {
        for ip in [
            "127.0.0.1", "10.0.0.1", "172.16.0.5", "172.31.255.255", "192.168.1.1",
            "169.254.169.254", "100.64.0.1", "::1", "fc00::1", "fe80::1",
        ] {
            assert!(
                is_blocked_ip(&ip.parse().unwrap()),
                "{ip} should be blocked"
            );
        }
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            assert!(!is_blocked_ip(&ip.parse().unwrap()), "{ip} should be allowed");
        }
    }

    #[test]
    fn ipv4_mapped_ipv6_is_unwrapped_before_cidr_blocking() {
        // ::ffff:127.0.0.1, ::ffff:169.254.169.254, ::ffff:192.168.1.1, etc.
        for mapped in [
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:192.168.1.1",
            "::ffff:10.0.0.1",
            "::ffff:172.16.0.1",
            "::ffff:100.64.0.1",
        ] {
            let ip: IpAddr = mapped.parse().unwrap();
            assert!(is_blocked_ip(&ip), "{mapped} must be blocked after unwrapping");
            assert!(
                matches!(canonical_ip(&ip), IpAddr::V4(_)),
                "{mapped} must canonicalize to IPv4"
            );
        }
        // A mapped public address stays allowed and unwraps cleanly.
        let public: IpAddr = "::ffff:93.184.216.34".parse().unwrap();
        assert!(!is_blocked_ip(&public));
        assert_eq!(canonical_ip(&public).to_string(), "93.184.216.34");
        // Native IPv6 handling is unchanged.
        assert!(is_blocked_ip(&"::1".parse().unwrap()));
        assert!(!is_blocked_ip(&"2606:4700:4700::1111".parse().unwrap()));
        // The authorize() gate rejects the mapped literal directly too.
        let p = policy(NetMode::Nat);
        assert!(p.authorize("::ffff:127.0.0.1", "GET", "test-token").is_err());
        assert!(p.authorize("::ffff:169.254.169.254", "GET", "test-token").is_err());
        assert!(p.authorize("::ffff:192.168.1.1", "GET", "test-token").is_err());
        assert!(p.resolve_and_dial("::ffff:127.0.0.1", 80).is_err());
    }

    #[test]
    fn dns_rebinding_validation_checks_every_ip() {
        let addrs: Vec<SocketAddr> = vec![
            "93.184.216.34:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
        ];
        for addr in &addrs {
            assert!(is_blocked_ip(&addr.ip()) || addr.ip().to_string() == "93.184.216.34");
        }
        assert!(addrs.iter().any(|a| is_blocked_ip(&a.ip())));
        // A literal blocked IP is rejected before any socket is dialed.
        let p = policy(NetMode::Nat);
        assert!(p.resolve_and_dial("169.254.169.254", 80).is_err());
        assert!(p.resolve_and_dial("127.0.0.1", 80).is_err());
    }

    #[test]
    fn token_allowlist_and_capability_split() {
        let p = policy(NetMode::Allowlist);
        assert!(p.authorize("registry.npmjs.org", "GET", "test-token").is_ok());
        assert!(p.authorize("registry.npmjs.org", "HEAD", "test-token").is_ok());
        assert!(p.authorize("registry.npmjs.org", "POST", "test-token").is_err());
        assert!(p.authorize("registry.npmjs.org", "PUT", "test-token").is_err());
        assert!(p.authorize("upload.example.com", "POST", "test-token").is_ok());
        assert!(p.authorize("evil.example.com", "GET", "test-token").is_err());
        assert!(p.authorize("registry.npmjs.org", "GET", "wrong").is_err());
        assert!(p.authorize("registry.npmjs.org", "GET", "").is_err());
        assert!(p.authorize("127.0.0.1", "GET", "test-token").is_err());
        assert_eq!(extract_token("Proxy-Authorization: Bearer test-token\r\n"), "test-token");
        assert_eq!(extract_token("X-Burnbox-Token: test-token\r\n"), "test-token");
        // Tools given `http://<token>@host:port` send Basic auth; the token is
        // the user part. base64("test-token:") = "dGVzdC10b2tlbjo=".
        assert_eq!(
            extract_token("Proxy-Authorization: Basic dGVzdC10b2tlbjo=\r\n"),
            "test-token"
        );
        // base64("test-token") without a colon also works.
        assert_eq!(
            extract_token("Proxy-Authorization: Basic dGVzdC10b2tlbg==\r\n"),
            "test-token"
        );
        // A malformed Basic header yields no token (never the raw header text).
        assert_eq!(extract_token("Proxy-Authorization: Basic !!!not-base64\r\n"), "");
        // Multi-byte characters must never panic the header scan: a value whose
        // 6th byte is not a char boundary is not "Basic ", so it fails closed
        // (that string can never equal the run token in `authorize`).
        assert_ne!(
            extract_token("Proxy-Authorization: basic\u{00e1}\u{00e2}\u{20ac}ic dGVzdA==\r\n"),
            "test-token"
        );
        // Case-insensitive scheme — npm lowercases the header name and value.
        assert_eq!(
            extract_token("proxy-authorization: BASIC dGVzdC10b2tlbjo=\r\n"),
            "test-token"
        );
    }

    #[test]
    fn nat_mode_allows_public_domains_but_still_blocks_lan() {
        let p = policy(NetMode::Nat);
        assert!(p.authorize("example.com", "POST", "test-token").is_ok());
        assert!(p.authorize("10.1.2.3", "GET", "test-token").is_err());
        assert!(p.authorize("[::1]", "CONNECT", "test-token").is_err());
        let none = policy(NetMode::None);
        assert!(none.authorize("registry.npmjs.org", "GET", "test-token").is_err());
    }

    #[test]
    fn proxy_denies_unauthenticated_connect_to_loopback() {
        let p = EgressPolicy::new(
            NetMode::Allowlist,
            vec![],
            vec![],
            "secret".into(),
            None,
        );
        let handle = ProxyHandle::spawn("127.0.0.1:0".parse().unwrap(), p).unwrap();
        let mut client = TcpStream::connect(handle.addr).unwrap();
        client
            .write_all(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("403 Forbidden"), "{resp}");
        handle.stop();
    }

    /// The proxy's listener is non-blocking; on macOS/BSD the accepted socket
    /// inherits O_NONBLOCK, so a client that connects and then takes a moment
    /// to send its request must still be served (not dropped on WouldBlock).
    #[test]
    fn proxy_waits_for_a_client_that_connects_before_sending() {
        use std::time::Duration;
        let p = EgressPolicy::new(NetMode::Allowlist, vec![], vec![], "secret".into(), None);
        let handle = ProxyHandle::spawn("127.0.0.1:0".parse().unwrap(), p).unwrap();
        let mut client = TcpStream::connect(handle.addr).unwrap();
        std::thread::sleep(Duration::from_millis(80));
        client
            .write_all(b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("403 Forbidden"), "proxy dropped a slow client: {resp:?}");
        handle.stop();
    }
}
