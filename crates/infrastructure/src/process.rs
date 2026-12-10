//! Subprocess execution seam.
//!
//! SECURITY: commands are built as an **argv vector** and run via
//! `std::process::Command` - never a shell, never string concatenation. This
//! eliminates command injection. The `CommandRunner` trait lets tests inject
//! canned output without spawning a process.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Upper bound on how long a single read-path CLI call may run before it is
/// killed. Generous enough for a slow-but-working `tsh`/`tctl` listing, low
/// enough that a wedged command (dead network, stuck proxy) frees its worker
/// thread instead of hanging the pool forever.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// A command to execute: an absolute binary path plus discrete arguments.
#[derive(Debug, Clone)]
pub struct CommandRequest {
    pub bin: PathBuf,
    pub args: Vec<String>,
}

impl CommandRequest {
    pub fn new(bin: impl Into<PathBuf>, args: impl IntoIterator<Item = String>) -> Self {
        Self {
            bin: bin.into(),
            args: args.into_iter().collect(),
        }
    }

    /// Raw, **unredacted** rendering of the argv (NOT for exec). The name is
    /// deliberate: this may contain secrets (e.g. a `--token` value). Callers
    /// that log it MUST pipe it through [`crate::redact::redact_command`] first.
    #[must_use]
    pub fn unredacted_display(&self) -> String {
        let mut s = self.bin.display().to_string();
        for a in &self.args {
            s.push(' ');
            s.push_str(a);
        }
        s
    }
}

#[derive(Debug, Clone)]
pub struct CommandOutcome {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutcome {
    #[must_use]
    pub fn succeeded(&self) -> bool {
        self.status == Some(0)
    }
}

/// Seam over process execution.
pub trait CommandRunner: std::fmt::Debug + Send + Sync {
    /// # Errors
    /// Returns an `io::Error` if the process could not be spawned.
    fn run(&self, req: &CommandRequest) -> std::io::Result<CommandOutcome>;
}

/// Real implementation backed by `std::process::Command`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(&self, req: &CommandRequest) -> std::io::Result<CommandOutcome> {
        run_with_timeout(req, COMMAND_TIMEOUT)
    }
}

/// Run `req` to completion, bounded by `timeout` (a parameter so tests can use a
/// short one).
fn run_with_timeout(req: &CommandRequest, timeout: Duration) -> std::io::Result<CommandOutcome> {
    run_with_env(req, &[], timeout)
}

/// Like the default runner, with extra environment variables set on the
/// child (on top of the inherited environment).
///
/// # Errors
/// Returns an error if the process can't spawn, overruns `timeout`, or its
/// output pipes never close.
pub fn run_with_env(
    req: &CommandRequest,
    envs: &[(&str, &str)],
    timeout: Duration,
) -> std::io::Result<CommandOutcome> {
    run_in(&CHILDREN, req, envs, timeout)
}

/// [`run_with_env`] with its child listed in `registry` (a parameter so tests
/// can use a private one).
fn run_in(
    registry: &ChildRegistry,
    req: &CommandRequest,
    envs: &[(&str, &str)],
    timeout: Duration,
) -> std::io::Result<CommandOutcome> {
    // No shell (argv vector). `stdin` is detached so a read-path command can
    // never block on - or steal keystrokes from - the terminal the TUI owns on
    // another thread. `LC_ALL=C` pins tsh's human-readable messages to the
    // English form `classify_failure` matches, regardless of the user's locale.
    let mut cmd = Command::new(&req.bin);
    cmd.args(&req.args)
        .envs(envs.iter().copied())
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Own process group (any helper the command forks, which inherits our
    // pipes, dies with it), and listed so the TUI's exit kills it even while
    // this worker is still waiting: being out of the terminal's foreground
    // group, it would not get the terminal's SIGHUP and could outlive the TUI.
    let mut child = registry.spawn(&mut cmd)?;

    // Drain both pipes on their own threads: a command whose output fills the
    // pipe buffer would otherwise block on write and never exit while we wait.
    let out_rx = drain(child.stdout.take());
    let err_rx = drain(child.stderr.take());

    // Wait with a deadline. The exit is only *peeked* ([`has_exited`]): the
    // child stays unreaped - its pid, also its group id, can't be recycled -
    // until the group is no longer needed below.
    let deadline = Instant::now() + timeout;
    let exited = loop {
        if has_exited(&mut child) {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if !exited {
        // Overran: kill the whole group so the worker frees.
        registry.stop(&mut child);
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "command timed out",
        ));
    }

    // The readers finish at EOF, i.e. once every holder of the pipes' write end
    // is gone. That is normally the command itself, but a helper it forked may
    // outlive it with the pipes inherited. Give such a helper only a short grace
    // (not the rest of the timeout) to close them, then kill the group and keep
    // the output. Never block unbounded on a reader - if one is still stuck (a
    // helper escaped the group) it is abandoned rather than hanging the worker.
    let readers_deadline = deadline.min(Instant::now() + EXIT_GRACE);
    let outputs = match (
        recv_until(&out_rx, readers_deadline),
        recv_until(&err_rx, readers_deadline),
    ) {
        (Some(out), Some(err)) => Some((out, err)),
        (out, err) => {
            kill_process_tree(child.id());
            let grace = Instant::now() + READER_GRACE;
            match (
                out.or_else(|| recv_until(&out_rx, grace)),
                err.or_else(|| recv_until(&err_rx, grace)),
            ) {
                (Some(out), Some(err)) => Some((out, err)),
                _ => None,
            }
        }
    };
    // Unlist, then reap (the exit status is ready: this does not block).
    registry.forget(child.id());
    let status = child.wait()?;
    let Some((stdout, stderr)) = outputs else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "command output did not close",
        ));
    };
    Ok(CommandOutcome {
        status: status.code(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

/// How long a command that has exited may leave its output pipes open (held
/// by a forked helper) before the process group is killed.
const EXIT_GRACE: Duration = Duration::from_secs(2);

/// How long to wait for the output readers after killing the process group.
const READER_GRACE: Duration = Duration::from_secs(2);

/// Read a pipe to EOF on its own thread; the bytes arrive on the returned channel.
fn drain(pipe: Option<impl Read + Send + 'static>) -> Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = pipe {
            let _ = p.read_to_end(&mut buf);
        }
        let _ = tx.send(buf);
    });
    rx
}

/// A reader's output, if it finishes by `deadline`.
fn recv_until(rx: &Receiver<Vec<u8>>, deadline: Instant) -> Option<Vec<u8>> {
    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .ok()
}

/// Forcibly kill every process descended from `pid`, a still-unreaped child
/// spawned as its own process-group leader. Errors (already gone) are ignored.
///
/// - **Unix**: `SIGKILL` to the process group (the leader's pgid is its pid),
///   which also reaches helpers that outlived the leader.
/// - **Windows**: `taskkill /T /F /PID <pid>`, run by absolute path (no `PATH`
///   lookup), which walks the parent→child tree from the leader. No `unsafe`
///   Job Object needed (the workspace forbids `unsafe`); the trade-off is that
///   a helper whose parent already exited is no longer reachable from the tree.
pub fn kill_process_tree(pid: u32) {
    #[cfg(unix)]
    {
        if let Some(pgid) = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
        }
    }
    #[cfg(windows)]
    {
        let system_root = std::env::var_os("SystemRoot")
            .map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        let _ = Command::new(system_root.join("System32").join("taskkill.exe"))
            .args(["/T", "/F", "/PID", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(any(unix, windows)))]
    let _ = pid;
}

/// Put `cmd`'s child in its **own process group** (leader = the child).
///
/// Its whole tree can then be killed together ([`kill_process_tree`]): `tsh` may fork
/// helpers, which a kill of the direct child alone would orphan. It also keeps
/// the child out of the terminal's foreground group, so a Ctrl-C typed in the
/// TUI never reaches it. No-op off Unix (`taskkill /T` walks the tree instead).
#[cfg_attr(
    not(unix),
    expect(
        clippy::missing_const_for_fn,
        reason = "empty off Unix; must keep the non-const Unix signature"
    )
)]
pub fn own_group(cmd: &mut Command) -> &mut Command {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd
}

/// Whether `child` has exited, **without reaping it**.
///
/// On Unix this peeks with `waitid(WNOWAIT)`: the dead child stays a zombie, so
/// its pid - which is also its process group id - can't be recycled for an
/// unrelated process before the group is signalled (a helper may outlive the
/// leader) and the child is reaped. Off Unix `try_wait` is used: Windows keeps
/// the pid reserved while the `Child`'s handle is open.
pub fn has_exited(child: &mut Child) -> bool {
    #[cfg(all(unix, not(target_os = "openbsd")))]
    {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
        i32::try_from(child.id())
            .ok()
            .and_then(Pid::from_raw)
            .is_some_and(|pid| {
                matches!(
                    waitid(
                        WaitId::Pid(pid),
                        WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
                    ),
                    Ok(Some(_))
                )
            })
    }
    #[cfg(not(all(unix, not(target_os = "openbsd"))))]
    {
        matches!(child.try_wait(), Ok(Some(_)))
    }
}

/// Pids of the live background children: CLI reads, launch hooks, proxies,
/// forwards.
///
/// Each is the leader of its own process group ([`own_group`]). A worker thread blocked on a child owns its `Child`, and quitting just
/// abandons that thread (std's `Child` drop doesn't kill), so nothing else
/// could reach those children: [`ChildRegistry::shutdown`] kills every group
/// still listed.
///
/// A pid stays listed until its owner reaps it, so it cannot have been
/// recycled for an unrelated process when the shutdown signals it.
#[derive(Debug)]
pub struct ChildRegistry(Mutex<Tracked>);

#[derive(Debug)]
struct Tracked {
    /// Set by [`ChildRegistry::shutdown`]: a worker still retrying after it
    /// must not start a fresh child nobody would stop.
    closed: bool,
    pids: Vec<u32>,
}

impl ChildRegistry {
    #[must_use]
    pub const fn new() -> Self {
        Self(Mutex::new(Tracked {
            closed: false,
            pids: Vec::new(),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, Tracked> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Spawn `cmd` in its own process group and list it. Spawning under the lock
    /// means a concurrent [`Self::shutdown`] either sees the child or refuses it.
    ///
    /// # Errors
    /// Returns an error once shut down, or if the spawn fails.
    pub fn spawn(&self, cmd: &mut Command) -> std::io::Result<Child> {
        let mut tracked = self.lock();
        if tracked.closed {
            return Err(std::io::Error::other("shutting down"));
        }
        let child = own_group(cmd).spawn()?;
        tracked.pids.push(child.id());
        // End of the critical section: the child is listed, so a shutdown
        // taking the lock from here on will see it.
        drop(tracked);
        Ok(child)
    }

    /// Drop `pid` from the list (the caller is about to reap it).
    pub fn forget(&self, pid: u32) {
        self.lock().pids.retain(|&p| p != pid);
    }

    /// Stop a listed child: unlist it, kill its whole tree (signalled before
    /// reaping, while the pid is still valid), then kill and reap it.
    pub fn stop(&self, child: &mut Child) {
        self.forget(child.id());
        kill_process_tree(child.id());
        let _ = child.kill();
        let _ = child.wait();
    }

    /// Refuse further spawns and kill the process tree of every listed child.
    pub fn shutdown(&self) {
        let mut tracked = self.lock();
        tracked.closed = true;
        for pid in tracked.pids.drain(..) {
            kill_process_tree(pid);
        }
    }
}

impl Default for ChildRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Every background child of this process (see [`ChildRegistry`]). The TUI
/// calls [`ChildRegistry::shutdown`] on it once, as it exits.
pub static CHILDREN: ChildRegistry = ChildRegistry::new();

#[cfg(test)]
mod request_tests {
    use super::{CommandOutcome, CommandRequest};

    #[test]
    fn unredacted_display_joins_bin_and_args_with_spaces() {
        let req = CommandRequest::new(
            "/usr/bin/tsh",
            ["ls".to_owned(), "--format=json".to_owned()],
        );
        assert_eq!(req.unredacted_display(), "/usr/bin/tsh ls --format=json");
        assert_eq!(
            CommandRequest::new("tsh", Vec::new()).unredacted_display(),
            "tsh"
        );
    }

    #[test]
    fn only_exit_code_zero_is_success() {
        let outcome = |status| CommandOutcome {
            status,
            stdout: String::new(),
            stderr: String::new(),
        };
        assert!(outcome(Some(0)).succeeded());
        assert!(!outcome(Some(1)).succeeded());
        // Killed by a signal: no exit code, never a success.
        assert!(!outcome(None).succeeded());
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{CommandRequest, run_with_timeout};
    use std::time::{Duration, Instant};

    fn sh(script: &str) -> CommandRequest {
        CommandRequest::new("/bin/sh", ["-c".to_owned(), script.to_owned()])
    }

    #[test]
    fn timeout_kills_the_whole_group_even_with_a_forked_helper() {
        // The backgrounded `sleep` inherits the pipes: killing only `sh` would
        // leave the readers waiting on it forever.
        let started = Instant::now();
        let err = run_with_timeout(&sh("sleep 100 & sleep 100"), Duration::from_millis(300))
            .expect_err("should time out");
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10), "must not hang");
    }

    #[test]
    fn helper_holding_the_pipes_after_exit_is_killed_and_output_kept() {
        let started = Instant::now();
        let out = run_with_timeout(&sh("echo hi; sleep 100 &"), Duration::from_millis(300))
            .expect("the command itself succeeded");
        assert!(out.succeeded());
        assert_eq!(out.stdout, "hi\n");
        assert!(started.elapsed() < Duration::from_secs(10), "must not hang");
    }

    #[test]
    fn helper_holding_the_pipes_does_not_wait_for_the_full_timeout() {
        // The command exits at once but its helper keeps the pipes: we must
        // return after the short exit grace, not the (long) command timeout.
        let started = Instant::now();
        let out = run_with_timeout(&sh("echo hi; sleep 100 &"), Duration::from_secs(60))
            .expect("the command itself succeeded");
        assert!(out.succeeded());
        assert_eq!(out.stdout, "hi\n");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "waited {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_missing_binary_is_a_spawn_error() {
        let req = CommandRequest::new("/nonexistent/teleport-tui-test-bin", Vec::new());
        let err = run_with_timeout(&req, Duration::from_secs(10)).expect_err("no such binary");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn args_are_passed_verbatim_without_a_shell() {
        // Shell metacharacters in an argv element reach the program literally.
        let req = CommandRequest::new(
            "/bin/sh",
            [
                "-c".to_owned(),
                r#"printf '%s' "$1""#.to_owned(),
                "sh".to_owned(),
                "a; echo pwned $(id) `id` | x".to_owned(),
            ],
        );
        let out = run_with_timeout(&req, Duration::from_secs(10)).expect("runs");
        assert_eq!(out.stdout, "a; echo pwned $(id) `id` | x");
    }

    #[test]
    fn stdin_is_detached_so_a_reader_sees_eof() {
        // `cat` would block forever on an inherited terminal stdin.
        let out = run_with_timeout(&sh("cat; echo done"), Duration::from_secs(10)).expect("runs");
        assert_eq!(out.stdout, "done\n");
    }

    #[test]
    fn locale_is_pinned_to_c() {
        let out = run_with_timeout(&sh("printf '%s' \"$LC_ALL\""), Duration::from_secs(10))
            .expect("runs");
        assert_eq!(out.stdout, "C");
    }

    #[test]
    fn output_larger_than_the_pipe_buffer_does_not_deadlock() {
        // ~1 MiB on each pipe, well past the usual 64 KiB pipe buffer.
        let out = run_with_timeout(
            &sh("head -c 1048576 /dev/zero; head -c 1048576 /dev/zero >&2"),
            Duration::from_secs(20),
        )
        .expect("runs");
        assert!(out.succeeded());
        assert_eq!(out.stdout.len(), 1_048_576);
        assert_eq!(out.stderr.len(), 1_048_576);
    }

    #[test]
    fn invalid_utf8_output_is_decoded_lossily() {
        let out = run_with_timeout(&sh(r"printf 'a\377b'"), Duration::from_secs(10)).expect("runs");
        assert_eq!(out.stdout, "a\u{fffd}b");
    }

    #[test]
    fn a_quick_command_returns_its_output() {
        let out = run_with_timeout(
            &sh("echo out; echo err >&2; exit 3"),
            Duration::from_secs(10),
        )
        .expect("runs");
        assert_eq!(out.status, Some(3));
        assert_eq!(out.stdout, "out\n");
        assert_eq!(out.stderr, "err\n");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn registry_shutdown_kills_tracked_groups_and_refuses_new_spawns() {
        use super::ChildRegistry;
        use std::io::{BufRead, BufReader};
        use std::path::Path;
        use std::process::{Command, Stdio};
        use std::thread::sleep;
        use std::time::Duration;

        // A local registry: shutting down the global one would break other tests.
        let registry = ChildRegistry::new();
        let mut child = registry
            .spawn(
                Command::new("sh")
                    .args(["-c", "sleep 30 & echo $!; sleep 30"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null()),
            )
            .expect("spawn sh");
        let stdout = child.stdout.take().expect("stdout");
        let mut line = String::new();
        BufReader::new(stdout)
            .read_line(&mut line)
            .expect("read grandchild pid");
        let gpid: u32 = line.trim().parse().expect("grandchild pid");
        let alive = format!("/proc/{gpid}");
        assert!(Path::new(&alive).exists(), "grandchild should start alive");

        // As if a worker thread still held `child` when the TUI quit.
        registry.shutdown();

        let status = child.wait().expect("reap leader");
        assert!(!status.success(), "leader should have been killed");
        let gone = (0..100).any(|_| {
            if Path::new(&alive).exists() {
                sleep(Duration::from_millis(20));
                false
            } else {
                true
            }
        });
        assert!(gone, "grandchild {gpid} should die with the group");
        assert!(
            registry.spawn(&mut Command::new("true")).is_err(),
            "no new child once shut down"
        );
    }

    #[test]
    fn a_finished_command_is_unlisted() {
        let registry = super::ChildRegistry::new();
        let out = super::run_in(&registry, &sh("echo ok"), &[], Duration::from_secs(5)).unwrap();
        assert_eq!(out.stdout.trim(), "ok");
        assert!(
            registry.lock().pids.is_empty(),
            "reaped child must be unlisted"
        );
    }

    // The TUI exits while a worker still waits on a wedged command (a `tsh`
    // stuck on the network): the shutdown must kill it and its helpers rather
    // than leave them running after the TUI is gone.
    #[test]
    fn shutdown_kills_a_command_a_worker_is_still_waiting_on() {
        let registry = std::sync::Arc::new(super::ChildRegistry::new());
        let worker = {
            let registry = std::sync::Arc::clone(&registry);
            std::thread::spawn(move || {
                super::run_in(
                    &registry,
                    &sh("sleep 100 & sleep 100"),
                    &[],
                    Duration::from_secs(60),
                )
            })
        };
        // Wait until the command is listed, then shut down.
        let listed = (0..250).any(|_| {
            let n = registry.lock().pids.len();
            if n == 0 {
                std::thread::sleep(Duration::from_millis(20));
            }
            n > 0
        });
        assert!(listed, "the command should be listed while it runs");
        let started = Instant::now();
        registry.shutdown();
        let result = worker.join().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the worker should return promptly, took {:?}",
            started.elapsed()
        );
        // Killed by a signal: no exit code.
        assert_eq!(result.unwrap().status, None);
        assert_eq!(registry.lock().pids, [] as [u32; 0]);
    }
}
