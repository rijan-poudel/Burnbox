//! `/proc/net/tcp{,6}` listener parser and watchers for zero-config localhost
//! auto-forwarding.
//!
//! Two watchers share one contract (`on_change(Vec<u16>)` only when the set of
//! listening ports changes):
//!
//! * [`PortWatcher`] polls a probe on an interval (Tier 1 reads the host
//!   `/proc` directly; no child process).
//! * [`StreamingPortWatcher`] consumes **one** long-lived stream of lines
//!   instead of spawning a fresh `tart exec` per poll: the guest runs a small
//!   shell loop that prints `/proc/net/tcp{,6}` every 250 ms, and the host
//!   parses the framed `@@burnbox-ports` records as they arrive. If the stream
//!   drops (guest reboot, exec failure) the watcher reports it once and the
//!   caller can fall back to polling without losing already-forwarded ports.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const TCP_LISTEN: &str = "0A";
pub const DEFAULT_IGNORE_PORTS: &[u16] = &[22, 53, 68, 631, 5353];

/// Parses listening (`0A`) TCP ports from a `/proc/net/tcp` or `/proc/net/tcp6`
/// formatted table.
pub fn parse_proc_net_tcp(contents: &str, ignore: &[u16]) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in contents.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Header rows ("sl local_address ...") and short/blank lines fail the
        // state check below; tcp+tcp6 can be concatenated, so skip nothing by
        // position.
        if fields.len() < 4 || fields[3] != TCP_LISTEN {
            continue;
        }
        let Some((_, port_hex)) = fields[1].rsplit_once(':') else {
            continue;
        };
        if let Ok(port) = u16::from_str_radix(port_hex, 16) {
            if port > 0 && !ignore.contains(&port) && !ports.contains(&port) {
                ports.push(port);
            }
        }
    }
    ports.sort_unstable();
    ports
}

/// Reads live listening TCP ports from a guest `/proc` mount (or host `/proc`
/// in tests). Returns an empty list on non-Linux hosts.
pub fn read_listening_ports(
    proc_dir: Option<&Path>,
    ignore: &[u16],
) -> Vec<u16> {
    let base = proc_dir.map(Path::to_path_buf).unwrap_or_else(|| Path::new("/proc").to_path_buf());
    let mut ports = Vec::new();
    for file in ["net/tcp", "net/tcp6"] {
        if let Ok(contents) = fs::read_to_string(base.join(file)) {
            for p in parse_proc_net_tcp(&contents, ignore) {
                if !ports.contains(&p) {
                    ports.push(p);
                }
            }
        }
    }
    ports.sort_unstable();
    ports
}

/// How often the guest-side streaming loop refreshes the listener table.
pub const STREAM_INTERVAL_MS: u64 = 250;
/// Line that introduces a listener snapshot on the stream.
pub const STREAM_PORTS_BEGIN: &str = "@@burnbox-ports";
/// Line that closes a listener snapshot on the stream.
pub const STREAM_PORTS_END: &str = "@@end";

/// The guest-side script for one persistent streaming `tart exec`.
///
/// Prints a framed snapshot of `/proc/net/tcp{,6}` every `interval_ms`, then
/// sleeps. `exec 2>/dev/null` keeps a missing `/proc/net/tcp6` (IPv4-only
/// kernels) from spamming the stream. The loop exits when the exec stream is
/// killed; nothing on the guest has to clean up.
pub fn stream_ports_script(interval_ms: u64) -> String {
    let interval = interval_ms.max(50);
    let sleep = format!("{}.{:03}", interval / 1000, interval % 1000);
    format!(
        "while :; do \
           echo {STREAM_PORTS_BEGIN}; \
           cat /proc/net/tcp /proc/net/tcp6 2>/dev/null; \
           echo {STREAM_PORTS_END}; \
           sleep {sleep}; \
         done"
    )
}

/// Incremental parser for the `@@burnbox-ports` framed stream.
///
/// Feed it lines as they arrive; it returns `Some(ports)` exactly when a
/// complete frame has been read. Lines outside a frame are ignored, so the
/// parser is robust against the guest agent's own noise.
#[derive(Debug, Default)]
pub struct StreamParser {
    in_frame: bool,
    buf: Vec<String>,
    /// Complete frames seen so far (diagnostics/tests).
    pub frames: usize,
}

impl StreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes one line. Returns the parsed listening ports when the line
    /// completed a frame.
    pub fn feed(&mut self, line: &str, ignore: &[u16]) -> Option<Vec<u16>> {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.trim() == STREAM_PORTS_BEGIN {
            self.in_frame = true;
            self.buf.clear();
            return None;
        }
        if line.trim() == STREAM_PORTS_END {
            if !self.in_frame {
                return None;
            }
            self.in_frame = false;
            self.frames += 1;
            // `tcp` and `tcp6` are concatenated, each with its own header row;
            // `parse_proc_net_tcp` skips a line starting with "sl", so skip the
            // header rows by filtering non-data lines and join the rest.
            let joined = self.buf.join("\n");
            let mut ports = parse_proc_net_tcp(&joined, ignore);
            ports.sort_unstable();
            ports.dedup();
            return Some(ports);
        }
        if self.in_frame {
            self.buf.push(line.to_string());
        }
        None
    }
}

/// Watches listening ports from a single long-lived line stream.
///
/// `open` is called on the watcher thread to (re)establish the stream; it is
/// called again after a drop so a transient `tart exec` failure self-heals.
/// `on_drop` fires once per drop (so the caller can log it). After
/// `max_open_failures` consecutive failures to even start a stream the watcher
/// gives up: it calls `on_give_up` and stops, so the caller can fall back to
/// polling without leaking a thread. `on_change` fires only when the set of
/// ports changes — exactly like [`PortWatcher`].
pub struct StreamingPortWatcher {
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl StreamingPortWatcher {
    /// Drives a streaming port watch.
    ///
    /// * `first` — an already-opened stream to use for the first connection
    ///   (lets a caller open it synchronously, e.g. to detect "no streaming
    ///   support" before spawning the thread).
    /// * `open` — establishes a fresh stream after a drop.
    /// * `ignore` — ports filtered out of every frame.
    /// * `max_open_failures` — consecutive failed `open()` calls before giving up.
    /// * `on_change` — called only when the listener set changes.
    /// * `on_drop` — called when a stream ends or errors (before reconnect).
    /// * `on_give_up` — called once when failures exhaust the retry budget.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn<O, F, D, G>(
        first: Option<burnbox_core::procstream::ExecStream>,
        mut open: O,
        ignore: Vec<u16>,
        max_open_failures: usize,
        mut on_change: F,
        mut on_drop: D,
        mut on_give_up: G,
    ) -> Self
    where
        O: FnMut() -> Result<burnbox_core::procstream::ExecStream, String> + Send + 'static,
        F: FnMut(Vec<u16>) + Send + 'static,
        D: FnMut(String) + Send + 'static,
        G: FnMut() + Send + 'static,
    {
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&shutdown);
        let thread = thread::spawn(move || {
            use burnbox_core::procstream::LineRead;
            let mut previous: Vec<u16> = Vec::new();
            let mut parser = StreamParser::new();
            let mut fails = 0usize;
            let mut pending_first = first;
            while !stop.load(Ordering::Relaxed) {
                let opened = match pending_first.take() {
                    Some(s) => Ok(s),
                    None => open(),
                };
                let stream = match opened {
                    Ok(s) => {
                        fails = 0;
                        s
                    }
                    Err(e) => {
                        fails += 1;
                        on_drop(e);
                        if fails >= max_open_failures.max(1) {
                            on_give_up();
                            break;
                        }
                        thread::sleep(Duration::from_millis(500));
                        continue;
                    }
                };
                loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    match stream.next_line(Duration::from_millis(250)) {
                        LineRead::Line(line) => {
                            if let Some(mut current) = parser.feed(&line, &ignore) {
                                current.sort_unstable();
                                current.dedup();
                                if current != previous {
                                    on_change(current.clone());
                                    previous = current;
                                }
                            }
                        }
                        LineRead::Timeout => {}
                        LineRead::Closed => {
                            on_drop("stream ended; reconnecting".to_string());
                            break;
                        }
                    }
                }
                drop(stream);
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(250));
            }
        });
        Self {
            shutdown,
            thread: Some(thread),
        }
    }

    /// Signals the watcher to stop and waits for its thread to finish.
    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for StreamingPortWatcher {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub struct PortWatcher {
    shutdown: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PortWatcher {
    /// Polls a local `/proc` mount for listening TCP ports (Tier 1).
    pub fn spawn<F>(
        poll_interval_ms: u64,
        proc_dir: Option<std::path::PathBuf>,
        ignore: Vec<u16>,
        on_change: F,
    ) -> Self
    where
        F: FnMut(Vec<u16>) + Send + 'static,
    {
        Self::spawn_with(
            poll_interval_ms,
            move || read_listening_ports(proc_dir.as_deref(), &ignore),
            on_change,
        )
    }

    /// Polls an arbitrary port probe (e.g. the guest's `/proc/net/tcp{,6}` read
    /// over `tart exec`) and reports port-list changes to `on_change`.
    pub fn spawn_with<P, F>(poll_interval_ms: u64, mut probe: P, mut on_change: F) -> Self
    where
        P: FnMut() -> Vec<u16> + Send + 'static,
        F: FnMut(Vec<u16>) + Send + 'static,
    {
        let shutdown = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&shutdown);
        let thread = thread::spawn(move || {
            let mut previous: Vec<u16> = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                let mut current = probe();
                current.sort_unstable();
                current.dedup();
                if current != previous {
                    on_change(current.clone());
                    previous = current;
                }
                thread::sleep(Duration::from_millis(poll_interval_ms.max(50)));
            }
        });
        Self {
            shutdown,
            thread: Some(thread),
        }
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for PortWatcher {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12346 1 0000000000000000 100 0 0 10 0
   2: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12347 1 0000000000000000 100 0 0 10 0
   3: 0100007F:0BB8 0100007F:C001 01 00000000:00000000 00:00000000 00000000     0        0 12348 1 0000000000000000 100 0 0 10 0
";

    #[test]
    fn parses_listen_state_and_ignores_noise() {
        let ports = parse_proc_net_tcp(SAMPLE, DEFAULT_IGNORE_PORTS);
        assert_eq!(ports, vec![3000, 8080]);
    }

    #[test]
    fn parser_skips_both_headers_when_tcp_and_tcp6_are_concatenated() {
        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
        let row = "   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0";
        let both = format!("{header}\n{row}\n{header}\n{row}\n   1: 00000000:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0000000000000000 100 0 0 10 0\n");
        assert_eq!(parse_proc_net_tcp(&both, DEFAULT_IGNORE_PORTS), vec![8080, 8081]);
    }

    #[test]
    fn stream_parser_emits_one_port_list_per_complete_frame_only() {
        let mut p = StreamParser::new();
        assert_eq!(p.feed("noise before any frame", DEFAULT_IGNORE_PORTS), None);
        assert_eq!(p.feed(STREAM_PORTS_BEGIN, DEFAULT_IGNORE_PORTS), None);
        // A half frame (no END yet) must not emit.
        assert_eq!(
            p.feed(
                "  sl  local_address rem_address   st",
                DEFAULT_IGNORE_PORTS
            ),
            None
        );
        assert_eq!(
            p.feed(
                "   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0 0 1 1 0 100 0 0 10 0",
                DEFAULT_IGNORE_PORTS
            ),
            None
        );
        let ports = p
            .feed(STREAM_PORTS_END, DEFAULT_IGNORE_PORTS)
            .expect("END closes the frame");
        assert_eq!(ports, vec![3000]);
        assert_eq!(p.frames, 1);
        // A second frame replaces the set (ports that closed disappear).
        p.feed(STREAM_PORTS_BEGIN, DEFAULT_IGNORE_PORTS);
        p.feed(
            "   0: 0100007F:1435 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0 0 3 1 0 100 0 0 10 0",
            DEFAULT_IGNORE_PORTS,
        );
        assert_eq!(
            p.feed(STREAM_PORTS_END, DEFAULT_IGNORE_PORTS),
            Some(vec![5173])
        );
        // An END without a BEGIN is ignored, not an empty frame.
        assert_eq!(p.feed(STREAM_PORTS_END, DEFAULT_IGNORE_PORTS), None);
    }

    #[test]
    fn stream_script_prints_framed_proc_tables_every_interval() {
        let script = stream_ports_script(STREAM_INTERVAL_MS);
        assert!(script.contains("echo @@burnbox-ports"), "{script}");
        assert!(script.contains("cat /proc/net/tcp /proc/net/tcp6"), "{script}");
        assert!(script.contains("sleep 0.250"), "{script}");
        assert!(script.starts_with("while :; do"), "{script}");
        // Sub-second and whole-second intervals format as shell decimals.
        assert!(stream_ports_script(1000).contains("sleep 1.000"));
        assert!(stream_ports_script(1).contains("sleep 0.050"), "floor is 50ms");
        // Validation: the script is real POSIX shell that emits a complete
        // frame when run by `sh -c`. The script targets the Linux GUEST (where
        // /proc/net/tcp{,6} always exist); run on the host it still has to
        // frame correctly — on a non-Linux host the `cat` is empty, so the
        // frame closes immediately instead of hanging or failing.
        #[cfg(unix)]
        {
            use burnbox_core::procstream::{ExecStream, LineRead};
            let stream = ExecStream::spawn("sh", &["-c".to_string(), script.clone()], false).unwrap();
            let mut rows: Vec<String> = Vec::new();
            let mut saw_begin = false;
            let mut closed = false;
            let mut saw_header = false;
            // A busy host can have thousands of sockets, so read until the
            // frame closes rather than assuming a row count.
            for _ in 0..200_000 {
                match stream.next_line(Duration::from_secs(5)) {
                    LineRead::Line(l) => {
                        if l.trim() == "@@burnbox-ports" {
                            saw_begin = true;
                        } else if l.trim() == "@@end" {
                            closed = true;
                            break;
                        } else {
                            if l.contains("sl") || l.contains("local_address") {
                                saw_header = true;
                            }
                            rows.push(l);
                        }
                    }
                    _ => break,
                }
            }
            stream.kill();
            assert!(saw_begin, "script produced no @@burnbox-ports frame");
            assert!(
                closed,
                "frame never closed with @@end ({} rows read)",
                rows.len()
            );
            if cfg!(target_os = "linux") {
                // /proc exists on the host: the frame carries the table header.
                assert!(saw_header, "frame must carry the /proc table header on Linux");
            }
            // Off Linux the `cat` is empty and the frame still closes at once —
            // it must never hang waiting for a table that does not exist.
        }
    }

    #[cfg(unix)]
    #[test]
    fn streaming_watcher_diffs_ports_from_a_live_stream_and_reconnects_on_drop() {
        use std::sync::mpsc;
        use std::sync::Mutex;
        // A fake stream: prints frame A, then frame B (one port closed), then exits
        // so the watcher must drop + reopen and get frame C.
        let opens = std::sync::Arc::new(Mutex::new(0usize));
        let opens_c = std::sync::Arc::clone(&opens);
        let (tx, rx) = mpsc::channel::<Vec<u16>>();
        let (dtx, drx) = mpsc::channel::<String>();
        let watcher = StreamingPortWatcher::spawn(
            None,
            move || {
                let mut n = opens_c.lock().unwrap();
                *n += 1;
                let round = *n;
                drop(n);
                let script = match round {
                    1 => "echo @@burnbox-ports; \
                           printf '  sl  local_address rem_address   st\n'; \
                           printf '   0: 0100007F:0BB8 00000000:0000 0A 0:0 00:0 0 0 0 1 1 0\n'; \
                           echo @@end; \
                           sleep 0.15; \
                           echo @@burnbox-ports; \
                           printf '  sl  local_address rem_address   st\n'; \
                           printf '   0: 0100007F:1435 00000000:0000 0A 0:0 00:0 0 0 0 1 1 0\n'; \
                           echo @@end; \
                           sleep 0.05",
                    _ => "echo @@burnbox-ports; \
                          printf '  sl  local_address rem_address   st\n'; \
                          printf '   0: 0100007F:1436 00000000:0000 0A 0:0 00:0 0 0 0 1 1 0\n'; \
                          echo @@end; \
                          sleep 30",
                };
                burnbox_core::procstream::ExecStream::spawn(
                    "sh",
                    &["-c".to_string(), script.to_string()],
                    false,
                )
            },
            DEFAULT_IGNORE_PORTS.to_vec(),
            3,
            move |ports| {
                let _ = tx.send(ports);
            },
            move |why| {
                let _ = dtx.send(why);
            },
            || {},
        );
        // Frame A, then the diff to frame B (3000 closed, 5173 open).
        let a = rx.recv_timeout(Duration::from_secs(5)).expect("frame A");
        assert_eq!(a, vec![3000]);
        let b = rx.recv_timeout(Duration::from_secs(5)).expect("frame B");
        assert_eq!(b, vec![5173]);
        // Stream 1 ended -> drop reported -> stream 2 reopens with frame C.
        let why = drx.recv_timeout(Duration::from_secs(5)).expect("drop report");
        assert!(why.contains("reconnect"), "{why}");
        let c = rx.recv_timeout(Duration::from_secs(5)).expect("frame C");
        assert_eq!(c, vec![5174]);
        assert_eq!(*opens.lock().unwrap(), 2, "watcher must reopen the stream once");
        watcher.stop();
    }

    #[test]
    fn streaming_watcher_gives_up_after_repeated_open_failures() {
        use std::sync::mpsc;
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        let attempts = std::sync::Arc::new(AtomicUsize::new(0));
        let attempts_c = std::sync::Arc::clone(&attempts);
        let (gtx, grx) = mpsc::channel::<()>();
        let _watcher = StreamingPortWatcher::spawn(
            None,
            move || {
                attempts_c.fetch_add(1, AtomicOrdering::SeqCst);
                Err("tart exec gone".to_string())
            },
            DEFAULT_IGNORE_PORTS.to_vec(),
            2, // give up after 2 failed opens
            |_ports| {},
            |_why| {},
            move || {
                let _ = gtx.send(());
            },
        );
        grx.recv_timeout(Duration::from_secs(5))
            .expect("watcher must report give-up so the caller can fall back to polling");
        assert_eq!(attempts.load(AtomicOrdering::SeqCst), 2);
    }
}
