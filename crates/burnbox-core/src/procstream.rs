//! Line-oriented streaming child processes (std only).
//!
//! One long-lived guest command (e.g. a `tart exec` shell loop that prints
//! `/proc/net/tcp{,6}` every 250 ms) replaces N short-lived polls. The child's
//! stdout is drained line by line on a reader thread into a channel so the
//! consumer can wait with a timeout and the pipe can never fill and stall the
//! guest.

use std::io::{BufRead, BufReader, Read};
use std::process::{Child, ChildStdin, Command};
use std::sync::mpsc::{self, RecvTimeoutError, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Outcome of asking a stream for its next line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineRead {
    /// One line of guest stdout (without the trailing newline).
    Line(String),
    /// No line arrived within the timeout; the child is still alive.
    Timeout,
    /// stdout closed — the child exited (or was killed).
    Closed,
}

/// Handle to a long-running child whose stdout is delivered line by line.
///
/// The child is killed and reaped when the handle drops; `kill()` does it
/// eagerly. Dropping the handle is what stops a streaming watcher's guest loop.
pub struct ExecStream {
    child: Arc<Mutex<Option<Child>>>,
    lines: Receiver<String>,
    stdin: Option<ChildStdin>,
}

impl ExecStream {
    /// Wraps a spawned child: stdout is drained line-by-line into a channel,
    /// stderr is drained to a sink (so it can never block the guest on a full
    /// pipe), and stdin stays available to the caller (`close_stdin()`).
    pub fn from_child(mut child: Child) -> Self {
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let stdin = child.stdin.take();
        let child = Arc::new(Mutex::new(Some(child)));
        let (tx, rx) = mpsc::channel::<String>();
        if let Some(mut err) = stderr {
            thread::spawn(move || {
                let mut sink = [0u8; 4096];
                while let Ok(n) = err.read(&mut sink) {
                    if n == 0 {
                        break;
                    }
                }
            });
        }
        thread::spawn(move || {
            if let Some(out) = stdout {
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
            }
        });
        Self {
            child,
            lines: rx,
            stdin,
        }
    }

    /// Spawns `program args...` with stdin closed (or piped when `with_stdin`)
    /// and wraps it as a stream. stdout and stderr are both piped.
    ///
    /// On Unix the child leads its own process group, so [`ExecStream::kill`]
    /// can take down the whole tree: killing only `sh` would leave a `sleep`
    /// grandchild holding the stdout pipe open, and the reader thread would
    /// never see EOF (which would wedge a watcher's reconnect loop).
    pub fn spawn(
        program: &str,
        args: &[String],
        with_stdin: bool,
    ) -> Result<Self, String> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(if with_stdin {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let child = cmd
            .spawn()
            .map_err(|e| format!("spawn '{program}': {e}"))?;
        Ok(Self::from_child(child))
    }

    /// The next line of stdout, a timeout, or `Closed` when the child is done.
    pub fn next_line(&self, timeout: Duration) -> LineRead {
        match self.lines.recv_timeout(timeout) {
            Ok(line) => LineRead::Line(line),
            Err(RecvTimeoutError::Timeout) => LineRead::Timeout,
            Err(RecvTimeoutError::Disconnected) => LineRead::Closed,
        }
    }

    /// Closes the child's stdin (some guests wait on it before exiting).
    pub fn close_stdin(&mut self) {
        self.stdin.take();
    }

    /// Kills the child and reaps it. On Unix the whole process group is
    /// signalled first (the child leads its own group, see [`ExecStream::spawn`])
    /// so grandchildren cannot keep the stdout pipe open.
    pub fn kill(&self) {
        let mut slot = self.child.lock().unwrap();
        if let Some(mut c) = slot.take() {
            #[cfg(unix)]
            {
                extern "C" {
                    fn kill(pid: i32, sig: i32) -> i32;
                }
                const SIGKILL: i32 = 9;
                // SAFETY: `kill` with a negative pid signals the process group
                // whose id is |pid|; the id came from a child we spawned.
                unsafe {
                    kill(-(c.id() as i32), SIGKILL);
                }
            }
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ExecStream {
    fn drop(&mut self) {
        self.stdin.take();
        self.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn streams_lines_until_the_child_exits() {
        let s = ExecStream::spawn("sh", &["-c".into(), "echo one; echo two; sleep 0.05; echo three".into()], false)
            .unwrap();
        let mut got = Vec::new();
        loop {
            match s.next_line(Duration::from_secs(5)) {
                LineRead::Line(l) => got.push(l),
                LineRead::Timeout => panic!("timed out waiting for lines"),
                LineRead::Closed => break,
            }
        }
        assert_eq!(got, vec!["one", "two", "three"]);
    }

    #[cfg(unix)]
    #[test]
    fn idle_child_times_out_then_closed_after_kill() {
        let s = ExecStream::spawn("sh", &["-c".into(), "sleep 30".into()], false).unwrap();
        assert_eq!(s.next_line(Duration::from_millis(80)), LineRead::Timeout);
        s.kill();
        // After the reader thread sees EOF the channel disconnects.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match s.next_line(Duration::from_millis(50)) {
                LineRead::Closed => break,
                _ if std::time::Instant::now() > deadline => panic!("stream never closed"),
                _ => {}
            }
        }
    }
}
