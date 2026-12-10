//! Optional pre-launch environment hook (`launch_env_command` in the config).
//!
//! Right before an interactive tool is handed the terminal (today: a
//! Kubernetes launcher such as `k9s`), the configured command is run with the
//! launch context in `TELEPORT_TUI_*` variables. It prints `KEY=VALUE` lines on
//! stdout; those variables are added to the tool's environment only. Nothing is
//! exported to the user's shell nor written to disk, so a value (e.g. a
//! per-user LLM API key fetched from an internal service) lives exactly as long
//! as the tool's process tree.
//!
//! SECURITY: argv only, no shell; the command must be an absolute path. Values
//! are never echoed in errors (only line numbers), and the raw helper output is
//! zeroized once parsed.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use zeroize::{Zeroize, Zeroizing};

use crate::process::{CommandRequest, run_with_env};
use crate::redact::redact_message;

/// How long the helper may run before it is killed and the tool starts
/// without its variables.
const HOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bounds on what the helper may hand back.
const MAX_VARS: usize = 64;
const MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Variables the TUI sets itself for the launched tool; the helper can't
/// override them.
const RESERVED: &[&str] = &["KUBECONFIG"];

/// The configured hook: which command to run, and for which tools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchEnvHook {
    /// Absolute path of the helper (no arguments, no shell).
    pub command: PathBuf,
    /// Kubernetes launchers (`kube_tools` entries) the hook applies to. Empty
    /// means every launcher except the plain `shell`, so a key is not handed
    /// to an interactive shell where `env` would print it.
    pub tools: Vec<String>,
}

impl LaunchEnvHook {
    #[must_use]
    pub fn applies_to(&self, tool: &str) -> bool {
        if self.tools.is_empty() {
            tool != "shell"
        } else {
            self.tools.iter().any(|t| t == tool)
        }
    }
}

/// What is being launched, passed to the helper as `TELEPORT_TUI_*` variables.
#[derive(Debug, Clone, Copy)]
pub struct LaunchContext<'a> {
    /// Launch kind (`kube` today); lets one helper serve future kinds.
    pub kind: &'a str,
    /// The launcher (`k9s`, `shell`, …).
    pub tool: &'a str,
    /// Teleport cluster the resource belongs to.
    pub cluster: &'a str,
    /// Kubernetes cluster name.
    pub kube_cluster: &'a str,
    /// Kubernetes user/group impersonated (`--as`), if any.
    pub kube_user: Option<&'a str>,
    /// The `tsh` binary in use, so the helper can query the Teleport identity.
    pub tsh: &'a Path,
}

/// Variables returned by the helper. `Debug` never prints the values.
#[derive(Default, Clone)]
pub struct LaunchEnv(Vec<(String, Zeroizing<String>)>);

impl LaunchEnv {
    #[must_use]
    pub fn pairs(&self) -> Vec<(&str, &str)> {
        self.0
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for LaunchEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(k, _)| format!("{k}=<redacted>")))
            .finish()
    }
}

/// Run the hook for `ctx`.
///
/// # Errors
/// Returns a display-safe message (no values) when the helper can't run, times
/// out, exits non-zero, or prints something that isn't valid `KEY=VALUE` lines.
pub fn run(hook: &LaunchEnvHook, ctx: &LaunchContext<'_>) -> Result<LaunchEnv, String> {
    run_with_timeout(hook, ctx, HOOK_TIMEOUT)
}

fn run_with_timeout(
    hook: &LaunchEnvHook,
    ctx: &LaunchContext<'_>,
    timeout: Duration,
) -> Result<LaunchEnv, String> {
    let tsh = ctx.tsh.display().to_string();
    let mut envs = vec![
        ("TELEPORT_TUI_KIND", ctx.kind),
        ("TELEPORT_TUI_TOOL", ctx.tool),
        ("TELEPORT_TUI_CLUSTER", ctx.cluster),
        ("TELEPORT_TUI_KUBE_CLUSTER", ctx.kube_cluster),
        ("TELEPORT_TUI_TSH", tsh.as_str()),
    ];
    if let Some(u) = ctx.kube_user {
        envs.push(("TELEPORT_TUI_KUBE_USER", u));
    }
    let req = CommandRequest::new(hook.command.clone(), Vec::new());
    let outcome = run_with_env(&req, &envs, timeout)
        .map_err(|e| format!("launch_env_command could not run: {e}"))?;
    let succeeded = outcome.succeeded();
    let mut stdout = outcome.stdout;
    let result = if succeeded {
        parse(&stdout)
    } else {
        let code = outcome
            .status
            .map_or_else(|| "killed".to_owned(), |c| format!("exit code {c}"));
        // The first stderr line helps whoever maintains the helper; redacted,
        // since a helper may well echo a token on failure.
        let detail = outcome
            .stderr
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(|l| format!(": {}", l.chars().take(160).collect::<String>()))
            .unwrap_or_default();
        Err(redact_message(&format!(
            "launch_env_command failed ({code}){detail}"
        )))
    };
    stdout.zeroize();
    result
}

/// Parse the helper's stdout: one `KEY=VALUE` per line.
///
/// Blank lines and `#` comments are ignored. The value is taken verbatim (after the first `=`, a
/// trailing `\r` dropped). Any invalid line rejects the whole output, so a tool
/// never starts with half a configuration.
///
/// # Errors
/// Returns a message naming the offending line number, never its content.
pub fn parse(output: &str) -> Result<LaunchEnv, String> {
    if output.len() > MAX_OUTPUT_BYTES {
        return Err(format!(
            "launch_env_command output exceeds {MAX_OUTPUT_BYTES} bytes"
        ));
    }
    let mut vars: Vec<(String, Zeroizing<String>)> = Vec::new();
    for (idx, raw) in output.lines().enumerate() {
        let lineno = idx + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!(
                "launch_env_command output line {lineno}: expected KEY=VALUE"
            ));
        };
        let key = key.trim();
        if !is_valid_key(key) {
            return Err(format!(
                "launch_env_command output line {lineno}: invalid variable name"
            ));
        }
        if RESERVED.contains(&key) {
            return Err(format!(
                "launch_env_command output line {lineno}: {key} is set by teleport-tui"
            ));
        }
        if value.contains('\0') {
            return Err(format!(
                "launch_env_command output line {lineno}: value contains a NUL byte"
            ));
        }
        let value = Zeroizing::new(value.to_owned());
        // Last one wins, like a shell `export`.
        if let Some(slot) = vars.iter_mut().find(|(k, _)| k == key) {
            slot.1 = value;
        } else {
            if vars.len() == MAX_VARS {
                return Err(format!(
                    "launch_env_command output sets more than {MAX_VARS} variables"
                ));
            }
            vars.push((key.to_owned(), value));
        }
    }
    Ok(LaunchEnv(vars))
}

/// A portable environment variable name: `[A-Za-z_][A-Za-z0-9_]*`.
fn is_valid_key(key: &str) -> bool {
    let mut chars = key.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hook(tools: &[&str]) -> LaunchEnvHook {
        LaunchEnvHook {
            command: PathBuf::from("/bin/true"),
            tools: tools.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn default_scope_is_every_tool_but_the_shell() {
        let h = hook(&[]);
        assert!(h.applies_to("k9s"));
        assert!(h.applies_to("lens"));
        assert!(!h.applies_to("shell"));
    }

    #[test]
    fn explicit_scope_is_exact() {
        let h = hook(&["k9s", "shell"]);
        assert!(h.applies_to("k9s"));
        assert!(h.applies_to("shell"));
        assert!(!h.applies_to("lens"));
    }

    #[test]
    fn parses_pairs_skipping_blanks_and_comments() {
        let env =
            parse("# from vault\nANTHROPIC_API_KEY=sk-a=b\r\n\n  \nHOLMES_MODEL=x\n").unwrap();
        assert_eq!(
            env.pairs(),
            vec![("ANTHROPIC_API_KEY", "sk-a=b"), ("HOLMES_MODEL", "x")]
        );
    }

    #[test]
    fn empty_output_is_no_variables() {
        assert!(parse("").unwrap().is_empty());
    }

    #[test]
    fn last_duplicate_wins() {
        let env = parse("A=1\nA=2\n").unwrap();
        assert_eq!(env.pairs(), vec![("A", "2")]);
    }

    #[test]
    fn rejects_bad_lines_without_echoing_values() {
        for (out, needle) in [
            ("A=1\nnot a pair secret\n", "line 2"),
            ("1A=secret\n", "invalid variable name"),
            ("A-B=secret\n", "invalid variable name"),
            ("KUBECONFIG=/tmp/x\n", "set by teleport-tui"),
            ("A=sec\0ret\n", "NUL"),
        ] {
            let err = parse(out).unwrap_err();
            assert!(err.contains(needle), "{err}");
            assert!(!err.contains("secret") && !err.contains("/tmp/x"), "{err}");
        }
    }

    #[test]
    fn caps_variable_count_and_size() {
        let many = (0..=MAX_VARS).fold(String::new(), |mut s, i| {
            use std::fmt::Write;
            let _ = writeln!(s, "V{i}=x");
            s
        });
        assert!(parse(&many).unwrap_err().contains("more than"));
        let big = format!("A={}", "x".repeat(MAX_OUTPUT_BYTES));
        assert!(parse(&big).unwrap_err().contains("exceeds"));
    }

    #[test]
    fn debug_never_prints_values() {
        let env = parse("TOKEN=hunter2\n").unwrap();
        let dbg = format!("{env:?}");
        assert!(dbg.contains("TOKEN") && !dbg.contains("hunter2"));
    }

    #[cfg(unix)]
    mod run {
        use super::super::*;
        use std::os::unix::fs::PermissionsExt;

        fn script(dir: &Path, body: &str) -> LaunchEnvHook {
            let path = dir.join("hook.sh");
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            LaunchEnvHook {
                command: path,
                tools: Vec::new(),
            }
        }

        fn ctx() -> LaunchContext<'static> {
            LaunchContext {
                kind: "kube",
                tool: "k9s",
                cluster: "root.example.com",
                kube_cluster: "prod",
                kube_user: Some("dev"),
                tsh: Path::new("/usr/bin/tsh"),
            }
        }

        fn tempdir(name: &str) -> PathBuf {
            let d = std::env::temp_dir()
                .join(format!("tp-tui-launch-env-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        }

        #[test]
        fn helper_sees_the_context_and_returns_variables() {
            let d = tempdir("ctx");
            let h = script(
                &d,
                "echo \"CTX=$TELEPORT_TUI_KIND/$TELEPORT_TUI_TOOL/$TELEPORT_TUI_CLUSTER/$TELEPORT_TUI_KUBE_CLUSTER/$TELEPORT_TUI_KUBE_USER/$TELEPORT_TUI_TSH\"",
            );
            let env = run(&h, &ctx()).unwrap();
            assert_eq!(
                env.pairs(),
                vec![("CTX", "kube/k9s/root.example.com/prod/dev//usr/bin/tsh")]
            );
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn non_zero_exit_reports_redacted_stderr() {
            let d = tempdir("fail");
            let h = script(
                &d,
                "echo 'API_KEY=x'; echo 'service unreachable' >&2; exit 3",
            );
            let err = run(&h, &ctx()).unwrap_err();
            assert!(
                err.contains("exit code 3") && err.contains("service unreachable"),
                "{err}"
            );
            assert!(!err.contains("API_KEY"), "{err}");
            let _ = std::fs::remove_dir_all(&d);
        }

        #[test]
        fn a_hung_helper_times_out() {
            let d = tempdir("hang");
            let h = script(&d, "sleep 30");
            let err = run_with_timeout(&h, &ctx(), Duration::from_millis(200)).unwrap_err();
            assert!(err.contains("could not run"), "{err}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}
