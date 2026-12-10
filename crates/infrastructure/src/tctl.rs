//! `tctl` adapter for admin listings, the admin probe and a few writes.
//!
//! Listings are `tctl get users|roles`, `tokens ls`, `bots ls` and
//! `inventory ls`; the probe is `tctl status`; the targeted writes are
//! `users add` / `users reset` (invite links), `tokens add` and `tokens rm`.
//! `tctl` always targets the *currently logged-in* proxy (it has no cluster
//! flag), so the all-clusters admin view re-selects each cluster via
//! [`select_cluster`] (`tsh login <cluster>`, on the auth gateway) before
//! listing. Commands whose stdout carries a secret (`tokens add`, the invite
//! URL of `users add|reset`) are captured into zeroizing buffers, parsed for
//! one-time display and never logged; on failure only the redacted stderr is
//! surfaced. Generic resource editing (`tctl create|edit`) is out of scope.
//!
//! [`select_cluster`]: domain::port::AuthGateway::select_cluster

// nanoserde's derived `DeJson` impls expand to `?`-style blocks clippy flags.
#![allow(clippy::question_mark)]

use std::collections::HashMap;
use std::path::PathBuf;

use domain::admin::{
    AdminRole, AdminUser, Bot, GeneratedToken, Instance, InviteLink, ProvisionToken,
};
use domain::error::DomainError;
use domain::port::AdminRepository;
use domain::secret::SecretString;
use domain::value::{ResourceName, RoleList, TokenTypes};
use nanoserde::DeJson;
use zeroize::Zeroizing;

use crate::process::{CommandOutcome, CommandRequest, CommandRunner};
use crate::tsh::{args, classify_failure, parse_json, run_cli, sorted_labels};

/// `metadata.name` + optional labels (users, bots). The same shape as the
/// `tsh` adapter's `MetaDto`, which nanoserde's derive can't share across
/// modules (it rejects `pub(crate)`).
#[derive(Debug, DeJson)]
struct MetaDto {
    name: String,
    #[nserde(default)]
    labels: Option<HashMap<String, String>>,
}

#[derive(Debug, DeJson)]
struct UserDto {
    metadata: MetaDto,
    spec: UserSpecDto,
}

#[derive(Debug, DeJson)]
struct UserSpecDto {
    #[nserde(default)]
    roles: Vec<String>,
}

#[derive(Debug, DeJson)]
struct RoleDto {
    metadata: RoleMetaDto,
}

#[derive(Debug, DeJson)]
struct RoleMetaDto {
    name: String,
    #[nserde(default)]
    description: String,
    #[nserde(default)]
    labels: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone)]
pub struct TctlAdminRepository<R: CommandRunner> {
    runner: R,
    tctl: PathBuf,
}

impl<R: CommandRunner> TctlAdminRepository<R> {
    pub const fn new(runner: R, tctl: PathBuf) -> Self {
        Self { runner, tctl }
    }

    /// Run a `tctl` subcommand and return stdout (non-secret listings).
    fn run(&self, args: Vec<String>) -> Result<String, DomainError> {
        run_cli(&self.runner, &self.tctl, args, "TCTL_SPAWN_FAILED")
    }

    /// Spawn `tctl <args>` and hand back the raw outcome; only a spawn failure
    /// (not a non-zero exit) is an error here.
    fn spawn(&self, args: Vec<String>) -> Result<CommandOutcome, DomainError> {
        let req = CommandRequest::new(self.tctl.clone(), args);
        self.runner.run(&req).map_err(|e| DomainError::Backend {
            code: "TCTL_SPAWN_FAILED",
            detail: e.to_string(),
        })
    }

    /// Run a command whose stdout carries a secret (token, invite URL) and
    /// return it in a zeroizing buffer, so it is scrubbed from memory as soon
    /// as the caller has parsed it. On failure only the (redacted) stderr is
    /// surfaced - never stdout.
    fn run_secret(&self, args: Vec<String>) -> Result<Zeroizing<String>, DomainError> {
        let outcome = self.spawn(args)?;
        if !outcome.succeeded() {
            return Err(classify_failure(&outcome.stderr));
        }
        Ok(Zeroizing::new(outcome.stdout))
    }
}

impl<R: CommandRunner> AdminRepository for TctlAdminRepository<R> {
    fn list_users(&self) -> Result<Vec<AdminUser>, DomainError> {
        parse_users(&self.run(args(&["get", "users", "--format=json"]))?)
    }
    fn list_roles(&self) -> Result<Vec<AdminRole>, DomainError> {
        parse_roles(&self.run(args(&["get", "roles", "--format=json"]))?)
    }

    fn list_tokens(&self) -> Result<Vec<ProvisionToken>, DomainError> {
        // SECRET: for the `token` join method a token's *name* is the join
        // secret, so the JSON (every name included) is held in a zeroizing
        // buffer and scrubbed once parsed; names move into `SecretString`s.
        let stdout = Zeroizing::new(self.run(args(&["tokens", "ls", "--format=json"]))?);
        parse_tokens(&stdout)
    }

    fn remove_token(&self, token: &str) -> Result<(), DomainError> {
        // `token` is the token's name, which for the `token` join method is the
        // join secret. It is passed as a positional argv element (no shell).
        // LIMITATION: argv is world-readable via /proc/<pid>/cmdline while
        // `tctl` runs, and `tctl tokens rm` (like `tctl rm token/<name>`) only
        // takes the name positionally - there is no stdin/file form - so this
        // brief exposure can't be avoided from here. The argv `String` is not
        // wiped either (std's `Command` keeps its own copies).
        self.run(args(&["tokens", "rm", token]))
            .map(|_| ())
            .map_err(|e| scrub_value(e, token))
    }

    fn add_user(&self, user: &ResourceName, roles: &RoleList) -> Result<InviteLink, DomainError> {
        // `user` is a positional argv element (a `ResourceName`, so never
        // flag-like); roles use the `--roles=` form so a value can't be reparsed
        // as a flag. No shell. stdout embeds the secret setup URL.
        let roles = format!("--roles={roles}");
        let stdout = self.run_secret(args(&["users", "add", user.as_str(), &roles]))?;
        parse_invite(user.as_str(), &stdout)
    }

    fn reset_user(&self, user: &ResourceName) -> Result<InviteLink, DomainError> {
        let stdout = self.run_secret(args(&["users", "reset", user.as_str()]))?;
        parse_invite(user.as_str(), &stdout)
    }

    fn list_bots(&self) -> Result<Vec<Bot>, DomainError> {
        parse_bots(&self.run(args(&["bots", "ls", "--format=json"]))?)
    }

    fn list_instances(&self) -> Result<Vec<Instance>, DomainError> {
        parse_instances(&self.run(args(&["inventory", "ls", "--format=json"]))?)
    }

    fn can_admin(&self) -> Result<bool, DomainError> {
        // Lightweight probe: `tctl status` succeeds only for an identity with
        // auth-server admin access, so it gates the Admin tabs without listing
        // every role. A non-zero exit means "no admin"; a spawn failure or
        // timeout is an error (the probe couldn't run), so it can be reported.
        Ok(self.spawn(args(&["status"]))?.succeeded())
    }

    fn generate_token(&self, token_type: &TokenTypes) -> Result<GeneratedToken, DomainError> {
        // SECURITY: stdout contains the secret token; it is parsed and returned
        // for one-time display, but never written to logs.
        let token_type = format!("--type={token_type}");
        let stdout = self.run_secret(args(&["tokens", "add", &token_type, "--format=json"]))?;
        parse_token(&stdout)
    }
}

#[derive(DeJson)]
struct TokenDto {
    /// SECRET. A plain `String` only until `parse_token` moves it into a
    /// `SecretString` (nanoserde can't target a domain type). Its parse
    /// scratch buffer is nanoserde-internal and can't be wiped from here.
    token: String,
    #[nserde(default)]
    roles: Vec<String>,
    #[nserde(default)]
    expires: String,
    #[nserde(default)]
    ca_pins: Vec<String>,
}

impl core::fmt::Debug for TokenDto {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TokenDto")
            .field("token", &"<redacted>")
            .field("roles", &self.roles)
            .field("expires", &self.expires)
            .field("ca_pins", &self.ca_pins)
            .finish()
    }
}

fn parse_token(stdout: &str) -> Result<GeneratedToken, DomainError> {
    // On parse failure, surface only a generic message - the input may contain
    // the secret token, so it must not appear in the error detail.
    let dto: TokenDto = DeJson::deserialize_json(stdout).map_err(|_| DomainError::Parse {
        detail: "could not parse token JSON".to_owned(),
    })?;
    Ok(GeneratedToken {
        token: SecretString::new(dto.token),
        roles: dto.roles,
        expires: dto.expires,
        ca_pins: dto.ca_pins,
    })
}

#[derive(Debug, DeJson)]
struct ProvisionTokenDto {
    metadata: ProvisionTokenMetaDto,
    spec: ProvisionTokenSpecDto,
}

#[derive(DeJson)]
struct ProvisionTokenMetaDto {
    /// The token's name - the "Token" column of `tctl tokens ls`. For the
    /// `token` join method it is the join secret (hence the masked `Debug`).
    name: String,
    #[nserde(default)]
    expires: String,
    #[nserde(default)]
    labels: Option<HashMap<String, String>>,
}

impl core::fmt::Debug for ProvisionTokenMetaDto {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProvisionTokenMetaDto")
            .field("name", &"<redacted>")
            .field("expires", &self.expires)
            .field("labels", &self.labels)
            .finish()
    }
}

#[derive(Debug, DeJson)]
struct ProvisionTokenSpecDto {
    /// The token's type(s) (`Bot`, `Node`, …) - the "Type" column.
    #[nserde(default)]
    roles: Vec<String>,
    /// `token` (the default when empty), `iam`, `github`, … - decides whether
    /// the name is a secret.
    #[nserde(default)]
    join_method: String,
}

#[derive(Debug, DeJson)]
struct BotDto {
    metadata: MetaDto,
    spec: BotSpecDto,
    #[nserde(default)]
    status: BotStatusDto,
}

#[derive(Debug, Default, DeJson)]
struct BotSpecDto {
    #[nserde(default)]
    roles: Vec<String>,
    #[nserde(default)]
    max_session_ttl: TtlDto,
}

#[derive(Debug, Default, DeJson)]
struct TtlDto {
    #[nserde(default)]
    seconds: u64,
}

#[derive(Debug, Default, DeJson)]
struct BotStatusDto {
    #[nserde(default)]
    user_name: String,
}

fn parse_bots(stdout: &str) -> Result<Vec<Bot>, DomainError> {
    let dtos: Vec<BotDto> = parse_json(stdout)?;
    let mut out = Vec::with_capacity(dtos.len());
    for d in dtos {
        // Skip (don't fail on) a row whose name we refuse: one odd entry must
        // not blank the whole list.
        let Ok(name) = ResourceName::try_from(d.metadata.name) else {
            continue;
        };
        out.push(Bot {
            name,
            roles: d.spec.roles,
            user: d.status.user_name,
            max_ttl_secs: d.spec.max_session_ttl.seconds,
            labels: sorted_labels(d.metadata.labels),
        });
    }
    Ok(out)
}

#[derive(Debug, DeJson)]
struct InstanceDto {
    metadata: MetaDto,
    spec: InstanceSpecDto,
}

#[derive(Debug, Default, DeJson)]
struct InstanceSpecDto {
    #[nserde(default)]
    version: String,
    #[nserde(default)]
    services: Vec<String>,
    #[nserde(default)]
    hostname: String,
    #[nserde(default)]
    last_seen: String,
}

fn parse_instances(stdout: &str) -> Result<Vec<Instance>, DomainError> {
    let dtos: Vec<InstanceDto> = parse_json(stdout)?;
    Ok(dtos
        .into_iter()
        .map(|d| Instance {
            server_id: d.metadata.name,
            hostname: d.spec.hostname,
            version: d.spec.version,
            services: d.spec.services,
            last_seen: d.spec.last_seen,
        })
        .collect())
}

fn parse_invite(user: &str, stdout: &str) -> Result<InviteLink, DomainError> {
    // The setup URL is the first http(s) token in the output; it embeds the
    // one-time secret. On failure, surface only a generic message - the output
    // may contain the URL/secret and must not appear in the error detail.
    stdout
        .split_whitespace()
        .find(|w| w.starts_with("https://") || w.starts_with("http://"))
        .map(|u| InviteLink {
            user: user.to_owned(),
            // The one copy out of the zeroizing stdout, straight into a
            // wiped-on-drop holder.
            url: SecretString::new(u.to_owned()),
        })
        .ok_or_else(|| DomainError::Parse {
            detail: "could not find setup URL in output".to_owned(),
        })
}

fn parse_tokens(stdout: &str) -> Result<Vec<ProvisionToken>, DomainError> {
    // Generic error only: a parser message may quote input, i.e. a secret name.
    let dtos: Vec<ProvisionTokenDto> =
        DeJson::deserialize_json(stdout).map_err(|_| DomainError::Parse {
            detail: "could not parse token list JSON".to_owned(),
        })?;
    Ok(dtos
        .into_iter()
        .map(|d| ProvisionToken {
            name: SecretString::new(d.metadata.name),
            join_method: d.spec.join_method,
            types: d.spec.roles,
            labels: sorted_labels(d.metadata.labels),
            expires: d.metadata.expires,
        })
        .collect())
}

fn parse_users(stdout: &str) -> Result<Vec<AdminUser>, DomainError> {
    let dtos: Vec<UserDto> = parse_json(stdout)?;
    let mut out = Vec::with_capacity(dtos.len());
    for dto in dtos {
        // Skip (don't fail on) a row whose name we refuse: one odd entry must
        // not blank the whole list.
        let Ok(name) = ResourceName::try_from(dto.metadata.name) else {
            continue;
        };
        out.push(AdminUser {
            name,
            roles: dto.spec.roles,
            labels: sorted_labels(dto.metadata.labels),
        });
    }
    Ok(out)
}

fn parse_roles(stdout: &str) -> Result<Vec<AdminRole>, DomainError> {
    let dtos: Vec<RoleDto> = parse_json(stdout)?;
    let mut out = Vec::with_capacity(dtos.len());
    for dto in dtos {
        // Skip (don't fail on) a row whose name we refuse: one odd entry must
        // not blank the whole list.
        let Ok(name) = ResourceName::try_from(dto.metadata.name) else {
            continue;
        };
        out.push(AdminRole {
            name,
            description: dto.metadata.description,
            labels: sorted_labels(dto.metadata.labels),
        });
    }
    Ok(out)
}

/// Fallback when `tctl` is absent: admin features are simply unavailable.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableAdmin;

impl AdminRepository for UnavailableAdmin {
    fn list_users(&self) -> Result<Vec<AdminUser>, DomainError> {
        Err(DomainError::BinaryNotFound)
    }
    fn list_roles(&self) -> Result<Vec<AdminRole>, DomainError> {
        Err(DomainError::BinaryNotFound)
    }
    fn generate_token(&self, _token_type: &TokenTypes) -> Result<GeneratedToken, DomainError> {
        Err(DomainError::BinaryNotFound)
    }
}

/// Mask `secret` wherever a failure's free text echoes it. `tctl` errors quote
/// the token name (e.g. `token "x" not found`), and [`redact_message`] only
/// catches long token-shaped words, so a short custom join token would reach
/// the status bar and the error log in clear.
///
/// [`redact_message`]: crate::redact::redact_message
fn scrub_value(err: DomainError, secret: &str) -> DomainError {
    match err {
        DomainError::Backend { code, detail } if !secret.is_empty() => DomainError::Backend {
            code,
            detail: detail.replace(secret, "****"),
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_rm_failure_never_echoes_the_token() {
        let repo = TctlAdminRepository::new(
            FailingRunner {
                stderr: "ERROR: token \"abc123\" is not found",
            },
            "tctl".into(),
        );
        match repo.remove_token("abc123") {
            Err(DomainError::Backend { detail, .. }) => {
                assert!(!detail.contains("abc123"), "{detail}");
                assert!(detail.contains("****"), "{detail}");
            }
            other => panic!("expected a backend error, got {other:?}"),
        }
    }

    /// Runner that fails every command with `stderr`.
    #[derive(Debug)]
    struct FailingRunner {
        stderr: &'static str,
    }
    impl CommandRunner for FailingRunner {
        fn run(&self, _req: &CommandRequest) -> std::io::Result<CommandOutcome> {
            Ok(CommandOutcome {
                status: Some(1),
                stdout: String::new(),
                stderr: self.stderr.to_owned(),
            })
        }
    }

    /// Runner whose spawn itself fails (binary not executable, timeout, ...).
    #[derive(Debug)]
    struct SpawnFailRunner;
    impl CommandRunner for SpawnFailRunner {
        fn run(&self, _req: &CommandRequest) -> std::io::Result<CommandOutcome> {
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "permission denied",
            ))
        }
    }

    #[test]
    fn can_admin_distinguishes_no_rights_from_probe_failure() {
        let denied = TctlAdminRepository::new(
            FailingRunner {
                stderr: "access denied",
            },
            "tctl".into(),
        );
        assert!(!denied.can_admin().unwrap());
        let broken = TctlAdminRepository::new(SpawnFailRunner, "tctl".into());
        assert!(matches!(
            broken.can_admin(),
            Err(DomainError::Backend {
                code: "TCTL_SPAWN_FAILED",
                ..
            })
        ));
    }

    #[test]
    fn parses_users_fixture() {
        let users = parse_users(include_str!("../tests/fixtures/users.json")).unwrap();
        assert_eq!(users.len(), 2);
        assert_ne!(users[0].roles, [] as [std::string::String; 0]);
    }

    #[test]
    fn skips_invalid_rows_instead_of_failing_the_list() {
        let users = parse_users(
            r#"[{"metadata":{"name":"-x"},"spec":{"roles":["access"]}},
                {"metadata":{"name":"alice"},"spec":{"roles":["access"]}}]"#,
        )
        .unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].name.as_str(), "alice");
        let sso = parse_users(r#"[{"metadata":{"name":"bob@example.com"},"spec":{}}]"#).unwrap();
        assert_eq!(sso[0].name.as_str(), "bob@example.com");
        let roles =
            parse_roles(r#"[{"metadata":{"name":"bad name"}},{"metadata":{"name":"editor"}}]"#)
                .unwrap();
        assert_eq!(roles.len(), 1);
        let bots = parse_bots(
            r#"[{"metadata":{"name":"-bot"},"spec":{},"status":{}},
                {"metadata":{"name":"ci"},"spec":{},"status":{}}]"#,
        )
        .unwrap();
        assert_eq!(bots.len(), 1);
    }

    #[test]
    fn parses_roles_fixture() {
        let roles = parse_roles(include_str!("../tests/fixtures/roles.json")).unwrap();
        assert_eq!(roles.len(), 2);
        assert_eq!(roles[0].name.as_str(), "access");
    }

    #[test]
    fn parses_provision_tokens() {
        // Synthetic `tctl tokens ls --format=json` shape: name/type/labels/expiry.
        let json = r#"[
            {"metadata":{"name":"tbot-ci","expires":"2026-07-01T00:00:00Z",
              "labels":{"team":"ci","teleport.dev/origin":"kubernetes"}},
             "spec":{"roles":["Bot"]}},
            {"metadata":{"name":"node-join"},
             "spec":{"roles":["Kube","App"],"join_method":"iam"}}
        ]"#;
        let toks = parse_tokens(json).unwrap();
        assert_eq!(toks.len(), 2);
        assert_eq!(toks[0].name.expose(), "tbot-ci");
        assert!(toks[0].name_is_secret()); // no join_method → `token` method
        assert_eq!(toks[1].join_method, "iam");
        assert_eq!(toks[0].types, vec!["Bot"]);
        assert_eq!(
            toks[0].labels,
            vec![
                ("team".to_owned(), "ci".to_owned()),
                ("teleport.dev/origin".to_owned(), "kubernetes".to_owned()),
            ]
        );
        assert_eq!(toks[1].types, vec!["Kube", "App"]);
        assert_eq!(toks[1].expires, ""); // absent → empty (rendered "never")
    }

    #[test]
    fn parses_bots() {
        // Shape from a real `tctl bots ls --format=json`.
        let json = r#"[
            {"kind":"bot","version":"v1","metadata":{"name":"operator"},
             "spec":{"roles":["operator"],"max_session_ttl":{"seconds":108000}},
             "status":{"user_name":"bot-operator","role_name":"bot-operator"}},
            {"kind":"bot","version":"v1",
             "metadata":{"name":"ci","labels":{"teleport.dev/origin":"kubernetes"}},
             "spec":{"roles":["lab"],"max_session_ttl":{"seconds":43200}},
             "status":{"user_name":"bot-ci"}}
        ]"#;
        let bots = parse_bots(json).unwrap();
        assert_eq!(bots.len(), 2);
        assert_eq!(bots[0].name.as_str(), "operator");
        assert_eq!(bots[0].user, "bot-operator");
        assert_eq!(bots[0].max_ttl_secs, 108_000);
        assert_eq!(bots[1].roles, vec!["lab"]);
        assert_eq!(bots[1].labels.len(), 1);
    }

    #[test]
    fn parses_instances() {
        // Shape from a real `tctl inventory ls --format=json`.
        let json = r#"[
            {"kind":"instance","version":"v1",
             "metadata":{"name":"02833375-112a-46cb-a3f6-0f188a9b785b","expires":"2026-06-29T16:48:30Z"},
             "spec":{"version":"v18.7.3","services":["Node","App"],
                     "hostname":"agent-01","last_seen":"2026-06-29T16:28:30Z"}}
        ]"#;
        let inst = parse_instances(json).unwrap();
        assert_eq!(inst.len(), 1);
        assert_eq!(inst[0].hostname, "agent-01");
        assert_eq!(inst[0].version, "v18.7.3");
        assert_eq!(inst[0].services, vec!["Node", "App"]);
    }

    #[test]
    fn extracts_invite_url() {
        let out = "User \"bob\" has been created but requires a password.\n\
                   Share this URL with the user to complete setup, valid for 1h:\n\
                   https://proxy.example.com:443/web/invite/abcdef123456\n\n\
                   NOTE: make sure the proxy is reachable.\n";
        let inv = parse_invite("bob", out).unwrap();
        assert_eq!(inv.user, "bob");
        assert_eq!(
            inv.url.expose(),
            "https://proxy.example.com:443/web/invite/abcdef123456"
        );
        // No URL → generic error, never echoing the output.
        assert!(parse_invite("bob", "nope, failed").is_err());
    }

    #[test]
    fn parses_generated_token() {
        // Synthetic shape of `tctl tokens add --format=json` (fake token value).
        let json = r#"{"token":"deadbeef","roles":["Node"],
            "expires":"2026-06-29T00:02:06Z","ca_pins":["sha256:abc"]}"#;
        let t = parse_token(json).unwrap();
        assert_eq!(t.token.expose(), "deadbeef");
        let dto: TokenDto = DeJson::deserialize_json(json).unwrap();
        assert!(!format!("{dto:?}").contains("deadbeef"), "DTO Debug leaks");
        assert_eq!(t.roles, vec!["Node"]);
        assert_eq!(t.ca_pins.len(), 1);
    }
}
