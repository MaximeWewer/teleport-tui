//! teleport-tui - a terminal UI wrapping the Teleport client CLIs.
//!
//! Composition root: locates `tsh`, wires concrete adapters into the `App`
//! (dependency injection), runs the event loop, and restores the terminal on
//! every exit path (quit, error, panic).

#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

// In a binary crate nothing is exported, so an item shared across these
// modules can only be `pub(crate)`: `pub` trips `unreachable_pub`, and
// `redundant_pub_crate` checks the resolved visibility, so `pub(super)` or
// `pub(in crate)` from a top-level module is flagged just the same. The two
// lints conflict here; `unreachable_pub` wins and items stay `pub(crate)`
// unless a narrower visibility (e.g. `pub(super)` inside `app`) is enough.
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary crate: shared items must be pub(crate), pub trips unreachable_pub"
)]
mod app;
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary crate: shared items must be pub(crate), pub trips unreachable_pub"
)]
mod forms;
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary crate: shared items must be pub(crate), pub trips unreachable_pub"
)]
mod proxy;
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary crate: shared items must be pub(crate), pub trips unreachable_pub"
)]
mod signals;
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary crate: shared items must be pub(crate), pub trips unreachable_pub"
)]
mod ssh;
#[expect(
    clippy::redundant_pub_crate,
    reason = "binary crate: shared items must be pub(crate), pub trips unreachable_pub"
)]
mod ui;

use std::io::{self, Stdout};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event, KeyEvent, KeyEventKind, MouseEventKind,
};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use std::time::Duration;

use domain::port::{AdminRepository, CapabilityProbe, ErrorLog};
use domain::value::{ClusterName, ResourceName};
use infrastructure::capability::TshCapabilityProbe;
use infrastructure::config::{Config, ConfigFileStore, default_kube_tools};
use infrastructure::launch_env::{self, LaunchContext, LaunchEnvHook};
use infrastructure::logging::NdjsonLogger;
use infrastructure::platform::{locate_tctl, locate_tsh};
use infrastructure::process::SystemCommandRunner;
use infrastructure::redact::redact_message;
use infrastructure::tctl::{TctlAdminRepository, UnavailableAdmin};
use infrastructure::tsh::{
    TshAppRepository, TshAuthGateway, TshClusterRepository, TshDatabaseRepository,
    TshKubeRepository, TshNodeRepository, TshRecordingRepository, TshRequestRepository,
    TshSessionRepository,
};

use crate::app::{App, Outcome, Repositories};

type Tui = Terminal<CrosstermBackend<Stdout>>;

fn main() -> ExitCode {
    install_panic_hook();
    match real_main() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Fatal setup/teardown error: the TUI never started (or already tore
            // down), so writing to stderr is safe - the alternate screen isn't up.
            #[allow(clippy::print_stderr)]
            {
                eprintln!("teleport-tui: {e}");
            }
            ExitCode::FAILURE
        }
    }
}

fn real_main() -> Result<(), String> {
    // From the first spawn on (the tsh probe, the bootstrap reads), any way out
    // of here - an early error, a panic unwinding the UI thread - kills the
    // background children still running; a normal exit does it in `run` too.
    let _children = ChildrenGuard;
    let (config, system_config, mut warnings) = Config::load_layered_default();
    let tsh: PathBuf = locate_tsh(config.tsh_path.clone()).map_err(|e| e.to_string())?;
    // tctl is optional - admin features degrade gracefully if it's absent. But
    // an explicit `tctl_path` that doesn't resolve is a config mistake: warn
    // instead of letting the admin features silently vanish.
    let tctl: Option<PathBuf> = locate_tctl(config.tctl_path.clone()).ok();
    if let (None, Some(p)) = (&tctl, &config.tctl_path) {
        warnings.push(redact_message(&format!(
            "tctl_path `{}` is not an absolute path to an existing file: admin features disabled",
            p.display()
        )));
    }
    let admin: Box<dyn AdminRepository> = match &tctl {
        Some(path) => Box::new(TctlAdminRepository::new(SystemCommandRunner, path.clone())),
        None => Box::new(UnavailableAdmin),
    };

    // Dependency injection: concrete adapters behind the domain ports.
    let repos = Repositories {
        clusters: Box::new(TshClusterRepository::new(SystemCommandRunner, tsh.clone())),
        nodes: Box::new(TshNodeRepository::new(SystemCommandRunner, tsh.clone())),
        kube: Box::new(TshKubeRepository::new(SystemCommandRunner, tsh.clone())),
        databases: Box::new(TshDatabaseRepository::new(SystemCommandRunner, tsh.clone())),
        apps: Box::new(TshAppRepository::new(SystemCommandRunner, tsh.clone())),
        requests: Box::new(TshRequestRepository::new(SystemCommandRunner, tsh.clone())),
        recordings: Box::new(TshRecordingRepository::new(
            SystemCommandRunner,
            tsh.clone(),
        )),
        sessions: Box::new(TshSessionRepository::new(SystemCommandRunner, tsh.clone())),
        auth: Box::new(TshAuthGateway::new(SystemCommandRunner, tsh.clone())),
        admin,
    };
    let logger = Box::new(NdjsonLogger::at_default_path());

    let mut prefs = config.preferences();
    if prefs.kube_tools.is_empty() {
        prefs.kube_tools = default_kube_tools();
    }
    // Like `tctl_path`, the hook must be an absolute path to an existing file:
    // anything else is a config mistake, reported instead of silently ignored.
    let launch_env = config.launch_env_command.clone().and_then(|command| {
        if command.is_absolute() && command.is_file() {
            Some(LaunchEnvHook {
                command,
                tools: config.launch_env_tools.clone(),
            })
        } else {
            warnings.push(redact_message(&format!(
                "launch_env_command `{}` is not an absolute path to an existing file: hook disabled",
                command.display()
            )));
            None
        }
    });
    let settings = app::Settings {
        prefs,
        // Probe the installed tsh once so the UI hides unsupported actions.
        capabilities: TshCapabilityProbe::new(SystemCommandRunner, tsh.clone()).probe(),
        launch_env,
    };
    let store = Box::new(ConfigFileStore::at_default_path().with_base(system_config));
    let mut application = App::new(repos, logger, store, run_id(), tsh, settings, false);
    application.warn_startup(&warnings);
    application.bootstrap();

    let refresh = config.refresh_seconds.map(Duration::from_secs);
    // Before the terminal is taken over: from here on SIGHUP/SIGTERM/SIGINT only
    // raise a flag the event loop polls, so shutdown always goes through Drop.
    signals::install().map_err(|e| e.to_string())?;
    // Last line of defence if the event loop can't get back to its shutdown
    // check (a terminal read stuck on a dead pty): stop every child, then exit.
    signals::spawn_watchdog(emergency_shutdown);

    let _guard = TerminalGuard::enter().map_err(|e| e.to_string())?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend).map_err(|e| e.to_string())?;
    run(&mut terminal, &mut application, refresh).map_err(|e| e.to_string())
}

/// The watchdog's cleanup when the event loop is stuck: kill every background
/// child, then try to put the terminal back (it is usually gone already).
fn emergency_shutdown() {
    proxy::shutdown();
    let _ = execute!(
        io::stdout(),
        DisableBracketedPaste,
        DisableMouseCapture,
        LeaveAlternateScreen
    );
    let _ = disable_raw_mode();
}

/// Kills every background child on drop (see [`proxy::shutdown`]). Idempotent,
/// so it is harmless after `run` already did it.
struct ChildrenGuard;

impl Drop for ChildrenGuard {
    fn drop(&mut self) {
        proxy::shutdown();
    }
}

/// Run the event loop, then - however it ended - stop the background proxy
/// children that `App`'s drop can't reach: those still owned by a start-up
/// worker thread, and those in launch results nobody will handle any more.
fn run(terminal: &mut Tui, app: &mut App, refresh: Option<Duration>) -> io::Result<()> {
    let result = event_loop(terminal, app, refresh);
    proxy::shutdown();
    for ev in app.drain_proxy_events() {
        discard_proxy_event(ev);
    }
    result
}

/// Stop the child carried by a launch result that arrived too late to attach
/// (dropping a std `Child` does not kill it).
fn discard_proxy_event(ev: app::ProxyEvent) {
    match ev {
        app::ProxyEvent::AppReady {
            result: Ok((mut child, _)),
            ..
        }
        | app::ProxyEvent::KubeReady {
            result: Ok((mut child, _)),
            ..
        }
        | app::ProxyEvent::ForwardReady {
            result: Ok(mut child),
            ..
        } => proxy::stop_child(&mut child),
        _ => {}
    }
}

fn event_loop(terminal: &mut Tui, app: &mut App, refresh: Option<Duration>) -> io::Result<()> {
    let mut last_refresh = Instant::now();
    // Redraw only when something changed (a key, a resize, an auto-refresh, or a
    // background result/spinner tick), instead of unconditionally every poll
    // cycle - saves the ~8 idle redraws/sec the 120ms poll would otherwise force.
    let mut dirty = true;
    loop {
        // SIGHUP (terminal closed) / SIGTERM / SIGINT: return normally, so the
        // `App` drop stops every background proxy/forward and the guard restores
        // the terminal, rather than dying and orphaning the tunnels.
        if signals::shutdown_requested() {
            return Ok(());
        }
        // Apply any finished background jobs and animate the spinner.
        if app.tick() {
            dirty = true;
        }
        // A background result that needs the terminal (an expired profile's
        // interactive login after a failed silent switch).
        if let Some(outcome) = app.take_deferred() {
            dirty = true;
            if handle_outcome(terminal, app, outcome) {
                return Ok(());
            }
        }
        // Handle any background proxy launches that have completed.
        for ev in app.drain_proxy_events() {
            handle_proxy_event(terminal, app, ev);
            dirty = true;
        }
        if dirty {
            terminal.draw(|f| ui::render(f, app))?;
            dirty = false;
        }

        // Optional auto-refresh of the active tab (opt-in via config).
        if let Some(interval) = refresh
            && last_refresh.elapsed() >= interval
        {
            app.refresh();
            last_refresh = Instant::now();
            dirty = true;
        }

        // Short poll so the spinner animates and background results land promptly.
        if event::poll(Duration::from_millis(120))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    // Any handled key may change the view → redraw next loop.
                    dirty = true;
                    if handle_key(terminal, app, key) {
                        return Ok(());
                    }
                }
                // Mouse wheel scrolls the focused list - routed through the same
                // path as ↑/↓ so every mode (table, pickers, sessions/MFA) reacts.
                Event::Mouse(m) => {
                    let scroll = match m.kind {
                        MouseEventKind::ScrollDown => Some(true),
                        MouseEventKind::ScrollUp => Some(false),
                        _ => None,
                    };
                    if let Some(down) = scroll {
                        app.on_scroll(down);
                        dirty = true;
                    }
                }
                // A bracketed paste: insert the text into the active input field
                // (control chars dropped, so a pasted newline can't submit).
                Event::Paste(text) => {
                    app.on_paste(&text);
                    dirty = true;
                }
                // A resize invalidates the rendered layout.
                Event::Resize(_, _) => dirty = true,
                _ => {}
            }
        }
    }
}

/// Hand the terminal to an interactive `tsh` subcommand, then refresh and surface
/// a non-zero exit. `pause` holds a finished command's output until a keypress.
fn run_and_report(terminal: &mut Tui, app: &mut App, args: &[String], label: &str, pause: bool) {
    let result = ssh::run_interactive(terminal, &app.tsh, args, label, &[], pause);
    app.after_action();
    if let Ok(status) = result
        && !status.success()
    {
        app.note_command_exit(status.code());
    }
}

/// Dispatch the [`Outcome`] of a key press. Returns `true` when the app should
/// quit (see [`handle_outcome`]).
fn handle_key(terminal: &mut Tui, app: &mut App, key: KeyEvent) -> bool {
    let outcome = app.on_key(key);
    handle_outcome(terminal, app, outcome)
}

/// Act on an [`Outcome`]. Returns `true` when the app should quit; every other
/// outcome is handled here (interactive handoff, background proxy launches,
/// kube exec, recording replay) and returns `false`.
fn handle_outcome(terminal: &mut Tui, app: &mut App, outcome: Outcome) -> bool {
    match outcome {
        Outcome::Quit => return true,
        Outcome::Continue => {}
        Outcome::Run { args, label } => run_and_report(terminal, app, &args, &label, false),
        // A one-off command finishes on its own - pause on its output (a keypress
        // returns) so a fast command's result isn't wiped by the TUI redraw.
        Outcome::RunCommand { args, label } => run_and_report(terminal, app, &args, &label, true),
        Outcome::OpenApp {
            name,
            cluster,
            port,
        } => launch_in_background(app, &format!("Connecting to app {name}…"), move |tsh| {
            app::ProxyEvent::AppReady {
                result: proxy::open_app(tsh, &name, &cluster, port),
                name: name.to_string(),
                kind: app::ProxyKind::App,
            }
        }),
        Outcome::OpenDbProxy { name, cluster } => {
            let label = format!("Starting db proxy for {name}…");
            launch_in_background(app, &label, move |tsh| app::ProxyEvent::AppReady {
                // Random local port; the endpoint is shown in the overlay.
                result: proxy::open_db(tsh, &name, &cluster, None),
                name: name.to_string(),
                kind: app::ProxyKind::Db,
            });
        }
        Outcome::OpenKube {
            kube,
            cluster,
            user,
            tool,
        } => {
            let hook = app.launch_env.clone().filter(|h| h.applies_to(&tool));
            launch_in_background(app, &format!("Opening {tool} on {kube}…"), move |tsh| {
                // The helper (e.g. an API-key fetch) runs alongside the proxy start.
                let env = hook.map(|hook| {
                    let (tsh, kube, cluster, tool, user) = (
                        tsh.to_path_buf(),
                        kube.clone(),
                        cluster.clone(),
                        tool.clone(),
                        user.clone(),
                    );
                    thread::spawn(move || {
                        launch_env::run(
                            &hook,
                            &LaunchContext {
                                kind: "kube",
                                tool: &tool,
                                cluster: cluster.as_str(),
                                kube_cluster: kube.as_str(),
                                kube_user: user.as_ref().map(domain::value::Identifier::as_str),
                                tsh: &tsh,
                            },
                        )
                    })
                });
                let result = proxy::start_kube_proxy(tsh, &kube, &cluster, user.as_ref());
                let env = env.map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err("launch_env_command crashed".to_owned()))
                });
                app::ProxyEvent::KubeReady {
                    result,
                    kube: kube.to_string(),
                    tool,
                    env,
                }
            });
        }
        Outcome::OpenForward {
            cluster,
            user,
            host,
            spec,
            label,
        } => {
            let target = user
                .as_ref()
                .map_or_else(|| host.to_string(), |u| format!("{u}@{host}"));
            launch_in_background(app, &label, move |tsh| app::ProxyEvent::ForwardReady {
                result: proxy::start_ssh_forward(tsh, &cluster, user.as_ref(), &host, &spec),
                spec,
                target,
                cluster: cluster.to_string(),
            });
        }
        Outcome::KubeExec {
            cluster,
            kube,
            exec,
            label,
        } => handle_kube_exec(terminal, app, &cluster, &kube, &exec, &label),
        Outcome::PlayRecording { args, label } => {
            handle_play(terminal, app, &args, &label);
        }
    }
    false
}

/// Show `label`, then run a proxy launch on a worker thread: launches block
/// (port wait / kubeconfig handshake) for up to several seconds, so the UI must
/// not wait on them. The resulting [`app::ProxyEvent`] is handled by the event
/// loop once it lands (see [`App::drain_proxy_events`]).
fn launch_in_background(
    app: &mut App,
    label: &str,
    launch: impl FnOnce(&Path) -> app::ProxyEvent + Send + 'static,
) {
    app.note_connecting(label);
    let tx = app.proxy_sender();
    let tsh = app.tsh.clone();
    thread::spawn(move || {
        let _ = tx.send(launch(&tsh));
    });
}

/// Replay a recording interruptibly (Esc/q returns to the TUI); surface a
/// non-zero natural exit in the status bar.
fn handle_play(terminal: &mut Tui, app: &mut App, args: &[String], label: &str) {
    if let Ok(Some(status)) = ssh::play_recording(terminal, &app.tsh, args, label)
        && !status.success()
    {
        app.note_command_exit(status.code());
    }
    app.after_action();
}

/// `tsh kube exec` has no cluster flag, so select the kube context first
/// (`tsh kube login`); only run the exec if that succeeds. Two sequential
/// terminal hand-offs, both on the UI thread (they own the terminal).
fn handle_kube_exec(
    terminal: &mut Tui,
    app: &mut App,
    cluster: &ClusterName,
    kube: &ResourceName,
    exec: &[String],
    label: &str,
) {
    let login = application::command::kube_login(cluster, kube);
    let login_label = format!("Selecting kube cluster {kube}…");
    let logged_in = matches!(
        ssh::run_interactive(terminal, &app.tsh, &login, &login_label, &[], false),
        Ok(status) if status.success()
    );
    if logged_in {
        // The exec is a one-off command → pause on its output before resuming.
        if let Ok(status) = ssh::run_interactive(terminal, &app.tsh, exec, label, &[], true)
            && !status.success()
        {
            app.note_command_exit(status.code());
        }
    } else {
        app.report_app_error(&format!("could not select kube cluster {kube}"));
    }
    app.after_action();
}

/// React to a completed background proxy launch. Runs on the UI thread, which
/// owns the terminal - required for the kube shell handoff (`run_interactive`).
fn handle_proxy_event(terminal: &mut Tui, app: &mut App, ev: app::ProxyEvent) {
    match ev {
        app::ProxyEvent::AppReady { name, kind, result } => match result {
            Ok((child, url)) => app.attach_proxy(app::AppProxy::new(child, name, url, kind)),
            Err(e) => app.report_app_error(&e.to_string()),
        },
        app::ProxyEvent::KubeReady {
            kube,
            tool,
            result,
            env,
        } => match result {
            Ok((mut child, kubeconfig)) => {
                let (program, pargs) = proxy::tool_command(&tool);
                let label = format!("Opening {tool} on {kube} (proxy ready)…");
                // KUBECONFIG first; the hook can't set it (rejected when parsed).
                let mut envs = vec![("KUBECONFIG", kubeconfig.as_str())];
                let hook_error = match &env {
                    Some(Ok(vars)) => {
                        envs.extend(vars.pairs());
                        None
                    }
                    Some(Err(e)) => Some(e.as_str()),
                    None => None,
                };
                let r = ssh::run_interactive(
                    terminal,
                    Path::new(&program),
                    &pargs,
                    &label,
                    &envs,
                    false,
                );
                // Stop the background kube proxy (and its process group) now the
                // shell has exited.
                proxy::stop_child(&mut child);
                match r {
                    Ok(status) if !status.success() => app.note_command_exit(status.code()),
                    _ => app.note_session_ended(),
                }
                if let Some(e) = hook_error {
                    app.note_launch_env_failed(e);
                }
            }
            Err(e) => app.report_app_error(&e.to_string()),
        },
        app::ProxyEvent::ForwardReady {
            spec,
            target,
            cluster,
            result,
        } => match result {
            Ok(child) => app.attach_forward(app::Forward::new(child, spec, target, cluster)),
            Err(e) => app.report_forward_error(&e.to_string()),
        },
    }
}

/// Best-effort unique id for correlating log lines within a run.
fn run_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{:x}", nanos ^ u128::from(std::process::id()))
}

#[derive(Debug)]
struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        // Guard first: if a setup step below fails, dropping it undoes the
        // steps that did happen (raw mode included) instead of leaving the
        // shell in raw mode.
        let guard = Self;
        // Mouse capture lets the wheel scroll the lists. Trade-off: the terminal's
        // native click-drag text selection is intercepted, so copy/paste needs the
        // usual Shift-modifier. Disabled during any `tsh` handoff (see ssh.rs) so
        // the child session keeps native mouse behaviour.
        // Bracketed paste: a multi-line paste arrives as one `Event::Paste`
        // instead of individual keystrokes, so a newline in the pasted text can't
        // submit a form or switch fields mid-paste.
        execute!(
            io::stdout(),
            EnterAlternateScreen,
            EnableMouseCapture,
            EnableBracketedPaste
        )?;
        Ok(guard)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            DisableBracketedPaste,
            DisableMouseCapture,
            LeaveAlternateScreen
        );
        let _ = disable_raw_mode();
    }
}

/// A panic on a background thread, recorded in the error log.
struct BackgroundPanic(String);

impl domain::error::ReportableError for BackgroundPanic {
    fn code(&self) -> &'static str {
        "INTERNAL_PANIC"
    }
    fn category(&self) -> domain::error::Category {
        domain::error::Category::Internal
    }
    fn message(&self) -> String {
        self.0.clone()
    }
}

/// Restore the terminal before a panic of the UI thread is printed. A panic on
/// a background thread (worker pool, proxy launch) must not touch the terminal,
/// which the UI keeps running on, nor print over the TUI: it is written to the
/// error log instead, and the worker pool turns it into a failed job result.
fn install_panic_hook() {
    // Installed from the main (UI) thread.
    let ui_thread = thread::current().id();
    let original = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if thread::current().id() != ui_thread {
            let location = info
                .location()
                .map_or_default(|l| format!(" at {}:{}", l.file(), l.line()));
            let payload = info
                .payload()
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| info.payload().downcast_ref::<String>().cloned())
                .unwrap_or_default();
            NdjsonLogger::at_default_path().record(
                "tui",
                domain::port::LogLevel::Error,
                &BackgroundPanic(redact_message(&format!(
                    "background thread panicked{location}: {payload}"
                ))),
                "panic",
            );
            return;
        }
        let _ = execute!(
            io::stdout(),
            DisableBracketedPaste,
            DisableMouseCapture,
            LeaveAlternateScreen
        );
        let _ = disable_raw_mode();
        original(info);
    }));
}
