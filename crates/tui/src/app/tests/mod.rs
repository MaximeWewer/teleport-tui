use super::*;

use domain::admin::{
    AdminRole, AdminUser, Bot, GeneratedToken, Instance, InviteLink, ProvisionToken,
};

use domain::cluster::{ClusterContext, ClusterKind, ClusterStatus, ClusterTopology};

use domain::error::DomainError;

use domain::node::SshNode;

use domain::port::{
    AdminRepository, AppRepository, AuthGateway, ClusterRepository, DatabaseRepository,
    KubeRepository, NodeRepository, RecordingRepository, RequestRepository, SessionRepository,
};

use domain::recording::SessionRecording;

use domain::request::AccessRequest;

use domain::resource::{App as AppResource, Database, KubeCluster};

use domain::secret::SecretString;

use domain::value::{ClusterName, Hostname, Identifier, Login, ResourceName, RoleList, TokenTypes};

use ratatui::crossterm::event::{KeyCode, KeyEvent};

use super::dispatch::{JobResult, Lane};

/// A valid `ClusterName` for fixtures.
fn cn(s: &str) -> ClusterName {
    ClusterName::try_from(s).unwrap()
}

use infrastructure::config::ConfigFileStore;

use infrastructure::logging::NdjsonLogger;

#[derive(Debug)]
struct FakeClusters;

impl ClusterRepository for FakeClusters {
    fn list_clusters(&self) -> Result<ClusterTopology, DomainError> {
        let ctx = |n: &str, k| ClusterContext {
            name: ClusterName::try_from(n).unwrap(),
            kind: k,
            status: ClusterStatus::Online,
        };
        ClusterTopology::new(
            vec![
                ctx("root.example", ClusterKind::Root),
                ctx("leaf.example", ClusterKind::Leaf),
            ],
            None,
        )
    }
}

#[derive(Debug)]
struct FakeNodes;

impl NodeRepository for FakeNodes {
    fn list_nodes(&self, _ctx: &ClusterContext) -> Result<Vec<SshNode>, DomainError> {
        let node = |h: &str, label: &str| SshNode {
            id: h.to_owned(),
            hostname: Hostname::try_from(h).unwrap(),
            address: String::new(),
            labels: vec![("env".to_owned(), label.to_owned())],
        };
        Ok(vec![
            node("web-01", "prod"),
            node("web-02", "staging"),
            node("db-01", "prod"),
        ])
    }
}

#[derive(Debug)]
struct FakeKube;

impl KubeRepository for FakeKube {
    fn list_kube(&self, _ctx: &ClusterContext) -> Result<Vec<KubeCluster>, DomainError> {
        Ok(vec![KubeCluster {
            name: domain::value::ResourceName::try_from("k8s-prod").unwrap(),
            labels: vec![],
        }])
    }
}

#[derive(Debug)]
struct FakeDb;

impl DatabaseRepository for FakeDb {
    fn list_databases(&self, _ctx: &ClusterContext) -> Result<Vec<Database>, DomainError> {
        Ok(vec![Database {
            name: domain::value::ResourceName::try_from("pg-main").unwrap(),
            protocol: "postgres".to_owned(),
            uri: "pg.internal:5432".to_owned(),
            labels: vec![],
        }])
    }
}

#[derive(Debug)]
struct FakeApps;

impl AppRepository for FakeApps {
    fn list_apps(&self, _ctx: &ClusterContext) -> Result<Vec<AppResource>, DomainError> {
        Ok(vec![AppResource {
            name: domain::value::ResourceName::try_from("argocd").unwrap(),
            uri: "https://argo.example".to_owned(),
            public_addr: "argocd.example".to_owned(),
            labels: vec![],
        }])
    }
}

#[derive(Debug)]
struct FakeRequests;

impl RequestRepository for FakeRequests {
    fn list_requests(&self, _ctx: &ClusterContext) -> Result<Vec<AccessRequest>, DomainError> {
        use domain::request::RequestState;
        use domain::value::RequestId;
        Ok(vec![AccessRequest {
            id: RequestId::try_from("req-0001").unwrap(),
            user: "maxime".to_owned(),
            roles: vec!["admin".to_owned()],
            state: RequestState::Pending,
            reason: "test".to_owned(),
            created: String::new(),
        }])
    }
}

#[derive(Debug)]
struct FakeRecordings;

impl RecordingRepository for FakeRecordings {
    fn list_recordings(&self, _ctx: &ClusterContext) -> Result<Vec<SessionRecording>, DomainError> {
        Ok(vec![SessionRecording {
            sid: "sess-0001".to_owned(),
            started: "2026-06-29T16:24:57Z".to_owned(),
            duration: "5m29s".to_owned(),
            user: "alice".to_owned(),
            server: "node-01".to_owned(),
            proto: "ssh".to_owned(),
        }])
    }
}

#[derive(Debug)]
struct FakeSessions;

impl SessionRepository for FakeSessions {
    fn list_sessions(&self, _ctx: &ClusterContext) -> Result<Vec<ActiveSession>, DomainError> {
        Ok(vec![ActiveSession {
            id: "live-0001".to_owned(),
            kind: "ssh".to_owned(),
            host: "node-01".to_owned(),
            login: "admin".to_owned(),
            started_by: "alice".to_owned(),
            created: "2026-06-30T05:50:30Z".to_owned(),
        }])
    }
}

#[derive(Debug)]
struct FakeAdmin;

impl AdminRepository for FakeAdmin {
    fn list_users(&self) -> Result<Vec<AdminUser>, DomainError> {
        use domain::value::ResourceName;
        Ok(vec![AdminUser {
            name: ResourceName::try_from("alice").unwrap(),
            roles: vec!["access".to_owned()],
            labels: vec![],
        }])
    }
    fn list_roles(&self) -> Result<Vec<AdminRole>, DomainError> {
        Ok(vec![])
    }
    fn generate_token(&self, token_type: &TokenTypes) -> Result<GeneratedToken, DomainError> {
        Ok(GeneratedToken {
            token: SecretString::new("secret-token-value".to_owned()),
            roles: vec![token_type.to_string()],
            expires: "2026-06-29T00:00:00Z".to_owned(),
            ca_pins: vec!["sha256:abc".to_owned()],
        })
    }
    fn list_tokens(&self) -> Result<Vec<ProvisionToken>, DomainError> {
        Ok(vec![
            ProvisionToken {
                name: SecretString::new("tbot-ci".to_owned()),
                join_method: "github".to_owned(),
                types: vec!["Bot".to_owned()],
                labels: vec![("team".to_owned(), "ci".to_owned())],
                expires: String::new(),
            },
            ProvisionToken {
                name: SecretString::new("a1b2c3d4e5f6a7b8c9d0".to_owned()),
                join_method: "token".to_owned(),
                types: vec!["Node".to_owned()],
                labels: vec![],
                expires: "2026-07-02".to_owned(),
            },
        ])
    }
    fn remove_token(&self, _token: &str) -> Result<(), DomainError> {
        Ok(())
    }
    fn add_user(&self, user: &ResourceName, _roles: &RoleList) -> Result<InviteLink, DomainError> {
        Ok(InviteLink {
            user: user.to_string(),
            url: SecretString::new("https://proxy.example/web/invite/secret123".to_owned()),
        })
    }
    fn reset_user(&self, user: &ResourceName) -> Result<InviteLink, DomainError> {
        Ok(InviteLink {
            user: user.to_string(),
            url: SecretString::new("https://proxy.example/web/reset/secret456".to_owned()),
        })
    }
    fn list_bots(&self) -> Result<Vec<Bot>, DomainError> {
        Ok(vec![Bot {
            name: domain::value::ResourceName::try_from("ci").unwrap(),
            roles: vec!["lab".to_owned()],
            user: "bot-ci".to_owned(),
            max_ttl_secs: 43200,
            labels: vec![],
        }])
    }
    fn list_instances(&self) -> Result<Vec<Instance>, DomainError> {
        Ok(vec![Instance {
            server_id: "uuid-1".to_owned(),
            hostname: "agent-01".to_owned(),
            version: "v18.7.3".to_owned(),
            services: vec!["Node".to_owned()],
            last_seen: "2026-06-29T16:28:30Z".to_owned(),
        }])
    }
}

#[derive(Debug)]
struct FakeAuth;

impl AuthGateway for FakeAuth {
    fn list_mfa_devices(&self) -> Result<Vec<MfaDevice>, DomainError> {
        Ok(vec![MfaDevice {
            name: "yubikey".to_owned(),
            kind: "webauthn".to_owned(),
            added: "2025-10-01".to_owned(),
            last_used: "2026-06-29".to_owned(),
        }])
    }
    fn status(&self) -> Result<Option<Profile>, DomainError> {
        Ok(Some(Profile {
            username: "maxime".to_owned(),
            cluster: "root.example".to_owned(),
            roles: vec!["admin".to_owned()],
            logins: vec!["root".to_owned(), "admin".to_owned()],
            kubernetes_enabled: true,
            kubernetes_users: vec!["kube-admin".to_owned()],
            valid_until: "2026-06-29T10:00:00Z".to_owned(),
        }))
    }
    fn select_cluster(&self, _cluster: &ClusterName) -> Result<(), DomainError> {
        Ok(())
    }
}

type SelectFn = dyn Fn(&ClusterName) -> Result<(), DomainError> + Send + Sync;

/// [`FakeAuth`] whose profile switch (`select_cluster`) is `select`, to record
/// the re-keys or fail them for chosen clusters.
struct SelectAuth(Box<SelectFn>);

impl SelectAuth {
    fn new(
        select: impl Fn(&ClusterName) -> Result<(), DomainError> + Send + Sync + 'static,
    ) -> Self {
        Self(Box::new(select))
    }
}

impl std::fmt::Debug for SelectAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SelectAuth")
    }
}

impl AuthGateway for SelectAuth {
    fn status(&self) -> Result<Option<Profile>, DomainError> {
        FakeAuth.status()
    }
    fn list_mfa_devices(&self) -> Result<Vec<MfaDevice>, DomainError> {
        FakeAuth.list_mfa_devices()
    }
    fn select_cluster(&self, cluster: &ClusterName) -> Result<(), DomainError> {
        (self.0)(cluster)
    }
}

/// Auth whose profile switch only works for the root cluster; every leaf needs
/// an interactive login (exercises the login-required placeholder).
fn root_only_auth() -> SelectAuth {
    SelectAuth::new(|c| {
        if c.as_str() == "root.example" {
            Ok(())
        } else {
            Err(DomainError::NotAuthenticated)
        }
    })
}

/// Auth that records every profile re-key, in order.
fn recording_auth(calls: &std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> SelectAuth {
    let calls = std::sync::Arc::clone(calls);
    SelectAuth::new(move |c| {
        calls.lock().unwrap().push(c.to_string());
        Ok(())
    })
}

/// Auth whose profile switch to `fails` errors (network), others succeed.
fn failing_select_auth(fails: &'static str) -> SelectAuth {
    SelectAuth::new(move |c| {
        if c.as_str() == fails {
            Err(DomainError::Backend {
                code: "TSH_EXEC_FAILED",
                detail: "connection refused".to_owned(),
            })
        } else {
            Ok(())
        }
    })
}

/// Admin repo that denies every call - models a user without admin rights
/// (default `can_admin` probes `list_roles`, which errors here).
#[derive(Debug)]
struct NonAdmin;

impl AdminRepository for NonAdmin {
    fn list_users(&self) -> Result<Vec<AdminUser>, DomainError> {
        Err(DomainError::InvalidValue { field: "denied" })
    }
    fn list_roles(&self) -> Result<Vec<AdminRole>, DomainError> {
        Err(DomainError::InvalidValue { field: "denied" })
    }
    fn generate_token(&self, _token_type: &TokenTypes) -> Result<GeneratedToken, DomainError> {
        Err(DomainError::InvalidValue { field: "denied" })
    }
}

fn test_app() -> App {
    test_app_with_admin(Box::new(FakeAdmin))
}

fn test_repos_with(admin: Box<dyn AdminRepository>, auth: Box<dyn AuthGateway>) -> Repositories {
    Repositories {
        clusters: Box::new(FakeClusters),
        nodes: Box::new(FakeNodes),
        kube: Box::new(FakeKube),
        databases: Box::new(FakeDb),
        apps: Box::new(FakeApps),
        requests: Box::new(FakeRequests),
        recordings: Box::new(FakeRecordings),
        sessions: Box::new(FakeSessions),
        auth,
        admin,
    }
}

fn test_app_with_admin(admin: Box<dyn AdminRepository>) -> App {
    test_app_with(admin, Box::new(FakeAuth))
}

fn test_app_with(admin: Box<dyn AdminRepository>, auth: Box<dyn AuthGateway>) -> App {
    let logger = Box::new(NdjsonLogger::new(PathBuf::from("/dev/null")));
    let repos = test_repos_with(admin, auth);
    // `synchronous = true`: jobs run inline so tests are deterministic.
    let settings = Settings {
        prefs: Preferences {
            kube_tools: vec!["shell".to_owned(), "k9s".to_owned()],
            ..Preferences::default()
        },
        ..Settings::default()
    };
    let mut app = App::new(
        repos,
        logger,
        Box::new(NullStore),
        "test".to_owned(),
        PathBuf::from("tsh"),
        settings,
        true,
    );
    app.bootstrap();
    app
}

/// Preferences store that accepts and forgets every save.
#[derive(Debug)]
struct NullStore;

impl PreferencesStore for NullStore {
    fn save(&self, _prefs: &Preferences) -> std::io::Result<()> {
        Ok(())
    }
    fn location(&self) -> String {
        "nowhere".to_owned()
    }
}

fn press(c: char) -> KeyEvent {
    KeyEvent::from(KeyCode::Char(c))
}

fn async_app() -> App {
    let logger = Box::new(NdjsonLogger::new(PathBuf::from("/dev/null")));
    let repos = Repositories {
        clusters: Box::new(FakeClusters),
        nodes: Box::new(FakeNodes),
        kube: Box::new(FakeKube),
        databases: Box::new(FakeDb),
        apps: Box::new(FakeApps),
        requests: Box::new(FakeRequests),
        recordings: Box::new(FakeRecordings),
        sessions: Box::new(FakeSessions),
        auth: Box::new(FakeAuth),
        admin: Box::new(FakeAdmin),
    };
    App::new(
        repos,
        logger,
        Box::new(NullStore),
        "t".to_owned(),
        PathBuf::from("tsh"),
        Settings {
            prefs: Preferences {
                kube_tools: vec!["shell".to_owned()],
                ..Preferences::default()
            },
            ..Settings::default()
        },
        false,
    )
}

use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug)]
struct CountingNodes(std::sync::Arc<AtomicUsize>);

impl NodeRepository for CountingNodes {
    fn list_nodes(&self, _ctx: &ClusterContext) -> Result<Vec<SshNode>, DomainError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(vec![SshNode {
            id: "n".to_owned(),
            hostname: Hostname::try_from("web-01").unwrap(),
            address: String::new(),
            labels: vec![],
        }])
    }
}

#[derive(Debug)]
struct CountingAdmin(std::sync::Arc<AtomicUsize>);

impl AdminRepository for CountingAdmin {
    fn list_users(&self) -> Result<Vec<AdminUser>, DomainError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(vec![AdminUser {
            name: domain::value::ResourceName::try_from("alice").unwrap(),
            roles: vec![],
            labels: vec![],
        }])
    }
    fn list_roles(&self) -> Result<Vec<AdminRole>, DomainError> {
        Ok(vec![]) // also the default `can_admin` probe → admin allowed
    }
    fn generate_token(&self, _t: &TokenTypes) -> Result<GeneratedToken, DomainError> {
        Err(DomainError::BinaryNotFound)
    }
}

/// An aggregate view holding only `cluster`'s listing-error row on `tab`, with
/// that row highlighted.
fn app_with_error_row(tab: Tab) -> App {
    let mut app = test_app();
    app.tab = tab;
    app.agg.enabled = true;
    app.agg.pending = 1;
    app.apply(
        app.agg.seq,
        JobResult::Aggregate {
            tab,
            cluster: cn("leaf.example"),
            rows: Err(DomainError::ClusterOffline {
                cluster: "leaf.example".to_owned(),
            }),
        },
    );
    assert!(app.agg.rows[0].error);
    app.table.select(Some(0));
    app
}

/// Admin whose rights probe cannot run (e.g. `tctl` fails to spawn).
#[derive(Debug)]
struct BrokenProbeAdmin;

impl AdminRepository for BrokenProbeAdmin {
    fn list_users(&self) -> Result<Vec<AdminUser>, DomainError> {
        Ok(vec![])
    }
    fn list_roles(&self) -> Result<Vec<AdminRole>, DomainError> {
        Ok(vec![])
    }
    fn generate_token(&self, _t: &TokenTypes) -> Result<GeneratedToken, DomainError> {
        Err(DomainError::BinaryNotFound)
    }
    fn can_admin(&self) -> Result<bool, DomainError> {
        Err(DomainError::Backend {
            code: "TCTL_SPAWN_FAILED",
            detail: "permission denied".to_owned(),
        })
    }
}

// ---- Switching between tsh profiles (other proxies) ----

/// Auth with several `tsh` profiles: the active one follows `switch_profile`.
/// `stale.example:443` is expired; `late.example:443` looks valid but its
/// silent switch wants a prompt; `down.example:443` fails on the network.
#[derive(Debug)]
struct ProfilesAuth {
    current: std::sync::Mutex<String>,
    switches: std::sync::Mutex<Vec<String>>,
}

impl ProfilesAuth {
    fn new() -> Self {
        Self {
            current: std::sync::Mutex::new("root.example:443".to_owned()),
            switches: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// `(proxy, user, valid_until, expires_at)` of every known profile.
    const PROFILES: [(&str, &str, &str, i64); 5] = [
        (
            "root.example:443",
            "maxime",
            "2099-01-01T10:00:00Z",
            4_070_944_800,
        ),
        (
            "other.example:443",
            "bob",
            "2099-01-01T10:00:00Z",
            4_070_944_800,
        ),
        (
            "stale.example:443",
            "carol",
            "2000-01-01T10:00:00Z",
            946_720_800,
        ),
        (
            "late.example:443",
            "dave",
            "2099-01-01T10:00:00Z",
            4_070_944_800,
        ),
        (
            "down.example:443",
            "erin",
            "2099-01-01T10:00:00Z",
            4_070_944_800,
        ),
    ];
}

impl AuthGateway for ProfilesAuth {
    fn status(&self) -> Result<Option<Profile>, DomainError> {
        self.list_profiles().map(|s| s.active)
    }
    fn list_profiles(&self) -> Result<domain::profile::SessionStatus, DomainError> {
        let current = self.current.lock().unwrap().clone();
        let profiles = Self::PROFILES
            .iter()
            .map(|(proxy, user, until, at)| domain::profile::ProfileSummary {
                proxy: domain::value::ProxyAddr::try_from(*proxy).unwrap(),
                cluster: proxy.trim_end_matches(":443").to_owned(),
                username: (*user).to_owned(),
                valid_until: (*until).to_owned(),
                expires_at: Some(*at),
                active: *proxy == current,
            })
            .collect::<Vec<_>>();
        let active = profiles.iter().find(|p| p.active).map(|p| Profile {
            username: p.username.clone(),
            cluster: "root.example".to_owned(),
            roles: vec!["admin".to_owned()],
            logins: vec!["root".to_owned()],
            kubernetes_enabled: false,
            kubernetes_users: Vec::new(),
            valid_until: p.valid_until.clone(),
        });
        Ok(domain::profile::SessionStatus { active, profiles })
    }
    fn select_cluster(&self, _cluster: &ClusterName) -> Result<(), DomainError> {
        Ok(())
    }
    fn switch_profile(&self, proxy: &domain::value::ProxyAddr) -> Result<(), DomainError> {
        self.switches.lock().unwrap().push(proxy.to_string());
        match proxy.as_str() {
            "stale.example:443" | "late.example:443" => Err(DomainError::NotAuthenticated),
            "down.example:443" => Err(DomainError::Backend {
                code: "TSH_EXEC_FAILED",
                detail: "connection refused".to_owned(),
            }),
            other => {
                other.clone_into(&mut self.current.lock().unwrap());
                Ok(())
            }
        }
    }
}

/// A test app on [`ProfilesAuth`], plus a handle to the fake to inspect it.
fn profiles_app() -> (App, std::sync::Arc<ProfilesAuth>) {
    #[derive(Debug)]
    struct Shared(std::sync::Arc<ProfilesAuth>);
    impl AuthGateway for Shared {
        fn status(&self) -> Result<Option<Profile>, DomainError> {
            self.0.status()
        }
        fn list_profiles(&self) -> Result<domain::profile::SessionStatus, DomainError> {
            self.0.list_profiles()
        }
        fn select_cluster(&self, c: &ClusterName) -> Result<(), DomainError> {
            self.0.select_cluster(c)
        }
        fn switch_profile(&self, p: &domain::value::ProxyAddr) -> Result<(), DomainError> {
            self.0.switch_profile(p)
        }
    }
    let auth = std::sync::Arc::new(ProfilesAuth::new());
    let app = test_app_with(
        Box::new(FakeAdmin),
        Box::new(Shared(std::sync::Arc::clone(&auth))),
    );
    (app, auth)
}

/// Open the picker and highlight the other profile whose proxy is `proxy`.
fn pick_profile(app: &mut App, proxy: &str) -> Outcome {
    app.on_key(press('c'));
    assert_eq!(app.mode, Mode::Picker);
    let idx = app
        .picker_entries()
        .iter()
        .position(|e| matches!(e, PickerEntry::Profile(p) if p.proxy.as_str() == proxy))
        .expect("profile listed in the picker");
    app.picker.select(Some(idx));
    app.on_key(KeyEvent::from(KeyCode::Enter))
}

fn picker_profiles(app: &App) -> Vec<String> {
    app.picker_entries()
        .iter()
        .filter_map(|e| match e {
            PickerEntry::Profile(p) => Some(p.proxy.to_string()),
            _ => None,
        })
        .collect()
}

/// Select `name` in the topology the way the picker does for a scoped view.
fn view_cluster(app: &mut App, name: &str) {
    app.agg.enabled = false;
    app.topology
        .as_mut()
        .unwrap()
        .select(&ClusterName::try_from(name).unwrap())
        .unwrap();
}

/// Admin repo whose listings panic (a bug in an adapter).
#[derive(Debug)]
struct PanickingAdmin;

impl AdminRepository for PanickingAdmin {
    fn list_users(&self) -> Result<Vec<AdminUser>, DomainError> {
        panic!("adapter bug")
    }
    fn list_roles(&self) -> Result<Vec<AdminRole>, DomainError> {
        panic!("adapter bug")
    }
    fn generate_token(&self, _t: &TokenTypes) -> Result<GeneratedToken, DomainError> {
        panic!("adapter bug")
    }
}

mod admin;
mod aggregate;
mod background;
mod connect;
mod navigation;
mod profile;
