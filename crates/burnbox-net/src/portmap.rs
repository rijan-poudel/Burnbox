//! Zero-config host `127.0.0.1` auto-proxy with busy-port fallback.
//!
//! Host ports are bound strictly on loopback (never `0.0.0.0` unless `--expose-lan`)
//! and bridged as raw TCP bytes so HTTP/2, WebSockets, SSE, and Vite HMR work
//! without protocol-aware proxies.

use crate::egress::bridge_streams;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub trait PortBridge: Send + Sync {
    fn bridge(&self, guest_port: u16, host_stream: TcpStream) -> Result<(), String>;
}

impl<F> PortBridge for F
where
    F: Fn(u16, TcpStream) -> Result<(), String> + Send + Sync,
{
    fn bridge(&self, guest_port: u16, host_stream: TcpStream) -> Result<(), String> {
        self(guest_port, host_stream)
    }
}

/// Default bridge: bare TCP connect to `127.0.0.1:<port>` inside the sandbox
/// network namespace (used by Tier 1 backends and tests).
pub struct LoopbackBridge;

impl PortBridge for LoopbackBridge {
    fn bridge(&self, guest_port: u16, host_stream: TcpStream) -> Result<(), String> {
        let guest = TcpStream::connect((Ipv4Addr::LOCALHOST, guest_port))
            .map_err(|e| format!("connect guest :{guest_port}: {e}"))?;
        bridge_streams(host_stream, guest);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ForwardResult {
    pub guest_port: u16,
    pub host_addr: SocketAddr,
    /// Set when the preferred host port was busy and a fallback port was chosen.
    pub fallback_from: Option<u16>,
}

impl ForwardResult {
    pub fn url(&self) -> String {
        let host = if self.host_addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST)
            || self.host_addr.ip() == IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        {
            "localhost".to_string()
        } else {
            self.host_addr.ip().to_string()
        };
        format!("http://{host}:{}", self.host_addr.port())
    }
    pub fn display_line(&self) -> String {
        match self.fallback_from {
            Some(preferred) => format!(
                "[proxy] listening → {}  (guest :{} — host :{preferred} busy)",
                self.url(),
                self.guest_port
            ),
            None => format!(
                "[proxy] listening → {}  (guest :{})",
                self.url(),
                self.guest_port
            ),
        }
    }
}

struct ActiveForward {
    result: ForwardResult,
    shutdown: Arc<AtomicBool>,
    /// Address a self-connect is sent to so a blocking `accept()` wakes up.
    wake_addr: SocketAddr,
    thread: Option<JoinHandle<()>>,
}

pub struct PortMap {
    host_bind: IpAddr,
    forwards: Mutex<Vec<ActiveForward>>,
    global_shutdown: Arc<AtomicBool>,
}

impl PortMap {
    pub fn new(host_bind: IpAddr) -> Self {
        Self {
            host_bind,
            forwards: Mutex::new(Vec::new()),
            global_shutdown: Arc::new(AtomicBool::new(false)),
        }
    }

    fn bind_listener(&self, desired: Option<u16>) -> Result<(TcpListener, Option<u16>), String> {
        let mut tried = Vec::new();
        if let Some(port) = desired {
            match TcpListener::bind(SocketAddr::new(self.host_bind, port)) {
                Ok(l) => return Ok((l, None)),
                Err(_) => tried.push(port),
            }
        }
        for port in 13000u16..=14000 {
            if tried.contains(&port) {
                continue;
            }
            if let Ok(l) = TcpListener::bind(SocketAddr::new(self.host_bind, port)) {
                return Ok((l, desired));
            }
        }
        TcpListener::bind(SocketAddr::new(self.host_bind, 0))
            .map(|l| (l, desired))
            .map_err(|e| format!("bind localhost proxy on {}: {e}", self.host_bind))
    }

    pub fn forward(
        &self,
        guest_port: u16,
        desired_host_port: Option<u16>,
        bridge: Arc<dyn PortBridge>,
    ) -> Result<ForwardResult, String> {
        let (listener, fallback_from) = self.bind_listener(desired_host_port)?;
        let host_addr = listener
            .local_addr()
            .map_err(|e| e.to_string())?;
        // Blocking accept: the previous loop made the listener non-blocking and
        // slept 20 ms whenever nothing was pending, so every first request to
        // an idle proxy paid up to 20 ms of pure latency. `stop()` now wakes the
        // blocked `accept()` with a self-connect instead (see below), which is
        // both instant for clients and cheap for the CPU. A blocking listener
        // also means accepted sockets are blocking on macOS too (accept inherits
        // the listener's flags there), so bridges always get a blocking stream.
        let wake_host = match host_addr.ip() {
            IpAddr::V4(ip) if ip == Ipv4Addr::UNSPECIFIED => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(ip) if ip == Ipv6Addr::UNSPECIFIED => IpAddr::V6(Ipv6Addr::LOCALHOST),
            other => other,
        };
        let wake_addr = SocketAddr::new(wake_host, host_addr.port());
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&shutdown);
        let global = Arc::clone(&self.global_shutdown);
        let result = ForwardResult {
            guest_port,
            host_addr,
            fallback_from,
        };
        let thread = thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) && !global.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((host_stream, _)) => {
                        if stop.load(Ordering::Relaxed) || global.load(Ordering::Relaxed) {
                            // The self-connect wake-up from `stop()`: drop it and exit.
                            break;
                        }
                        // On macOS/BSD `accept()` inherits the listener's flags;
                        // make sure a bridge never sees a non-blocking stream even
                        // if something upstream flips the mode.
                        if let Err(e) = host_stream.set_nonblocking(false) {
                            eprintln!("[proxy] guest :{guest_port} accept: {e}");
                            continue;
                        }
                        let b = Arc::clone(&bridge);
                        thread::spawn(move || {
                            if let Err(e) = b.bridge(guest_port, host_stream) {
                                eprintln!("[proxy] guest :{guest_port} bridge: {e}");
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
        self.forwards.lock().unwrap().push(ActiveForward {
            result: result.clone(),
            shutdown,
            wake_addr,
            thread: Some(thread),
        });
        Ok(result)
    }

    pub fn forwarded_ports(&self) -> Vec<(u16, SocketAddr)> {
        self.forwards
            .lock()
            .unwrap()
            .iter()
            .map(|f| (f.result.guest_port, f.result.host_addr))
            .collect()
    }

    pub fn stop(&self) {
        self.global_shutdown.store(true, Ordering::Relaxed);
        let mut forwards = self.forwards.lock().unwrap();
        for f in forwards.drain(..) {
            f.shutdown.store(true, Ordering::Relaxed);
            // Wake the accept loop: it is blocked in `accept()`, and the flag is
            // only checked after a connection returns.
            let _ = TcpStream::connect_timeout(&f.wake_addr, Duration::from_millis(200));
            if let Some(t) = f.thread {
                let _ = t.join();
            }
        }
    }
}

impl Drop for PortMap {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn start_echo(port: u16) -> (TcpListener, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let l = listener.try_clone().unwrap();
        let handle = thread::spawn(move || {
            for stream in l.incoming() {
                let mut s = stream.unwrap();
                thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = s.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (listener, handle)
    }

    #[test]
    fn auto_bind_busy_port_fallback_and_roundtrip() {
        let (_echo_listener, echo_thread) = start_echo(0);
        let echo_port = _echo_listener.local_addr().unwrap().port();
        // Occupy a separate preferred host port to force fallback.
        let blocker = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let preferred = blocker.local_addr().unwrap().port();

        let map = PortMap::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let f = map
            .forward(echo_port, Some(preferred), Arc::new(LoopbackBridge))
            .unwrap();
        assert_eq!(f.fallback_from, Some(preferred));
        assert_ne!(f.host_addr.port(), preferred);
        assert!(f.display_line().contains("busy"));

        let mut client = TcpStream::connect(f.host_addr).unwrap();
        client.write_all(b"hello burnbox").unwrap();
        let mut resp = [0u8; 13];
        client.read_exact(&mut resp).unwrap();
        assert_eq!(&resp, b"hello burnbox");
        map.stop();
        drop(blocker);
        drop(echo_thread);
    }

    #[test]
    fn full_http_body_roundtrip() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let guest_port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with("GET /ping"));
            let body = "pong";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).unwrap();
        });
        let map = PortMap::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let f = map
            .forward(guest_port, None, Arc::new(LoopbackBridge))
            .unwrap();
        let mut client = TcpStream::connect(f.host_addr).unwrap();
        client.write_all(b"GET /ping HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        assert!(resp.ends_with("pong"));
        map.stop();
        server.join().unwrap();
    }

    /// True when `stream`'s file description has O_NONBLOCK set. Uses fcntl(2)
    /// directly: zero external crates, and O_NONBLOCK differs per OS.
    #[cfg(unix)]
    fn is_nonblocking(stream: &TcpStream) -> Option<bool> {
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        }
        const F_GETFL: i32 = 3;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        const O_NONBLOCK: i32 = 0o4000;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        const O_NONBLOCK: i32 = 0x0004;
        let flags = unsafe { fcntl(stream.as_raw_fd(), F_GETFL) };
        (flags >= 0).then_some(flags & O_NONBLOCK != 0)
    }

    /// Bridges must always be handed a blocking stream: on macOS/BSD `accept()`
    /// inherits the listener's flags, and a non-blocking stream made every
    /// bridge read fail with `WouldBlock` the moment the peer had not written
    /// yet — the response was truncated mid-flight. The listener is blocking
    /// now; this test pins the guarantee and also measures that `stop()` wakes
    /// a parked accept loop promptly (no sleep-poll).
    #[test]
    fn bridges_receive_blocking_streams_and_stop_wakes_the_accept_loop() {
        use std::sync::mpsc;
        let (tx, rx) = mpsc::channel::<&'static str>();
        let probe = move |_guest_port: u16, host_stream: TcpStream| -> Result<(), String> {
            #[cfg(unix)]
            if is_nonblocking(&host_stream) == Some(true) {
                let _ = tx.send("nonblocking");
                return Ok(());
            }
            let mut read = host_stream.try_clone().map_err(|e| e.to_string())?;
            let mut buf = [0u8; 8];
            // A non-blocking stream returns WouldBlock immediately here — the
            // macOS bug that truncated every bridged response.
            let outcome = match read.read(&mut buf) {
                Ok(n) => {
                    let mut w = host_stream;
                    let _ = w.write_all(&buf[..n]);
                    if n > 0 { "blocked-until-data" } else { "eof" }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => "wouldblock",
                Err(_) => "error",
            };
            let _ = tx.send(outcome);
            Ok(())
        };
        let map = PortMap::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let f = map.forward(1, None, Arc::new(probe)).unwrap();
        let mut client = TcpStream::connect(f.host_addr).unwrap();
        // Delay the write so a non-blocking bridge races ahead of the request.
        thread::sleep(Duration::from_millis(50));
        client.write_all(b"ping").unwrap();
        let mut resp = [0u8; 4];
        client.read_exact(&mut resp).unwrap();
        assert_eq!(&resp, b"ping");
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            "blocked-until-data",
            "bridge read returned early — accepted socket inherited O_NONBLOCK"
        );
        // The accept loop is parked in a blocking accept right now; stop() must
        // wake and join it well under the old 20ms poll period, and never hang.
        let t = std::time::Instant::now();
        map.stop();
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "stop() must wake the blocked accept loop: {:?}",
            t.elapsed()
        );
    }

    #[test]
    fn idle_proxy_roundtrip_has_no_poll_delay() {
        // First-request latency through a fresh idle forward: with the old
        // 20 ms non-blocking poll this measured ~20 ms on average; a blocking
        // accept makes it sub-millisecond. Keep the bound generous (CI hosts).
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let guest_port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"pong");
        });
        let map = PortMap::new(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let f = map.forward(guest_port, None, Arc::new(LoopbackBridge)).unwrap();
        // Give the accept loop a moment to park in accept().
        thread::sleep(Duration::from_millis(100));
        let t = std::time::Instant::now();
        let mut client = TcpStream::connect(f.host_addr).unwrap();
        client.write_all(b"ping").unwrap();
        let mut resp = [0u8; 4];
        client.read_exact(&mut resp).unwrap();
        let elapsed = t.elapsed();
        assert_eq!(&resp, b"pong");
        assert!(
            elapsed < Duration::from_millis(15),
            "idle proxy first-byte took {elapsed:?} (poll delay?)"
        );
        map.stop();
        let _ = server.join();
    }
}
