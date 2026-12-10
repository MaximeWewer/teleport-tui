//! Connecting to resources: SSH, SCP, forwards, apps, databases, Kubernetes, sessions, recordings, MFA, requests.

use super::*;

#[test]
fn ssh_with_multiple_logins_opens_user_picker() {
    let mut app = test_app();
    // Two logins available -> dropdown, not direct connect.
    app.on_key(KeyEvent::from(KeyCode::Enter));
    assert!(matches!(app.mode, Mode::UserPicker(_)));
    assert_eq!(app.user_choices.items(), ["root", "admin"]);
    // pick the second login then connect
    app.on_key(press('j'));
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::Run { args, .. } => {
            assert_eq!(args, vec!["ssh", "--cluster=root.example", "admin@web-01"]);
        }
        other => panic!("expected Run, got {other:?}"),
    }
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn apps_enter_requests_open_app() {
    let mut app = test_app();
    app.on_key(press('4')); // -> Apps
    assert_eq!(app.tab, Tab::Apps);
    assert_eq!(app.lists.apps.len(), 1);
    // Enter opens the port prompt; a typed port is carried through.
    app.on_key(KeyEvent::from(KeyCode::Enter));
    assert!(matches!(app.mode, Mode::AppPort { .. }));
    for c in "8080".chars() {
        app.on_key(press(c));
    }
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::OpenApp {
            name,
            cluster,
            port,
        } => {
            assert_eq!(name.as_str(), "argocd");
            assert_eq!(cluster.as_str(), "root.example");
            assert_eq!(port, Some(8080));
        }
        other => panic!("expected OpenApp, got {other:?}"),
    }
}

#[test]
fn app_port_blank_means_random() {
    let mut app = test_app();
    app.on_key(press('4')); // -> Apps
    app.on_key(KeyEvent::from(KeyCode::Enter)); // -> port prompt
    assert!(matches!(app.mode, Mode::AppPort { .. }));
    // Blank entry => random free port (None), proxy still opens.
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::OpenApp { port, .. } => assert_eq!(port, None),
        other => panic!("expected OpenApp, got {other:?}"),
    }
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn db_prompts_user_then_connects() {
    let mut app = test_app();
    app.on_key(press('3')); // -> Databases
    assert_eq!(app.tab, Tab::Db);
    assert_eq!(app.lists.dbs.len(), 1);
    app.on_key(KeyEvent::from(KeyCode::Enter)); // -> db user prompt
    assert!(matches!(app.mode, Mode::DbUser { .. }));
    for c in "readonly".chars() {
        app.on_key(press(c));
    }
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::Run { args, .. } => assert_eq!(
            args,
            vec![
                "db",
                "connect",
                "--cluster=root.example",
                "pg-main",
                "--db-user=readonly"
            ]
        ),
        other => panic!("expected Run, got {other:?}"),
    }
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn db_blank_user_connects_with_default() {
    let mut app = test_app();
    app.on_key(press('3'));
    app.on_key(KeyEvent::from(KeyCode::Enter)); // db user prompt
    // blank user -> no --db-user flag
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::Run { args, .. } => {
            assert_eq!(
                args,
                vec!["db", "connect", "--cluster=root.example", "pg-main"]
            );
        }
        other => panic!("expected Run, got {other:?}"),
    }
}

#[test]
fn kube_picks_user_then_tool_then_opens_auto_proxy() {
    let mut app = test_app(); // 1 kube user, tools = [shell, k9s]
    app.on_key(KeyEvent::from(KeyCode::Tab)); // Ssh -> Kube
    assert_eq!(app.tab, Tab::Kube);
    // One kube user -> skip user picker; two tools -> tool picker opens.
    app.on_key(KeyEvent::from(KeyCode::Enter));
    assert!(matches!(app.mode, Mode::ToolPicker { .. }));
    assert_eq!(app.tool_choices.items(), ["shell", "k9s"]);
    // pick k9s (second) -> background proxy + clean handoff (OpenKube)
    app.on_key(press('j'));
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::OpenKube {
            kube,
            cluster,
            user,
            tool,
        } => {
            assert_eq!(kube.as_str(), "k8s-prod");
            assert_eq!(cluster.as_str(), "root.example");
            assert_eq!(user.as_ref().map(Identifier::as_str), Some("kube-admin"));
            assert_eq!(tool, "k9s");
        }
        other => panic!("expected OpenKube, got {other:?}"),
    }
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn scp_download_builds_remote_to_local() {
    let mut app = test_app(); // SSH tab, row 0 = web-01 selected
    assert_eq!(app.tab, Tab::Ssh);
    app.on_key(press('s'));
    assert_eq!(app.mode, Mode::Scp);
    let target = app.scp_form.target.clone().unwrap();
    assert_eq!(target.host.as_str(), "web-01");
    assert_eq!(target.cluster.as_str(), "root.example");
    assert_eq!(app.scp_form.login, "root"); // first profile login
    assert!(app.scp_form.download);
    // Tab to Remote (field 2), type the node path.
    app.on_key(KeyEvent::from(KeyCode::Tab)); // login
    app.on_key(KeyEvent::from(KeyCode::Tab)); // remote
    for c in "/etc/hosts".chars() {
        app.on_key(press(c));
    }
    app.on_key(KeyEvent::from(KeyCode::Tab)); // local
    for c in "./hosts".chars() {
        app.on_key(press(c));
    }
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::Run { args, .. } => assert_eq!(
            args,
            vec![
                "scp",
                "--cluster=root.example",
                "root@web-01:/etc/hosts",
                "./hosts"
            ]
        ),
        other => panic!("expected Run, got {other:?}"),
    }
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn ssh_options_tunnel_goes_to_background_forward() {
    let mut app = test_app(); // SSH tab, row 0 = web-01, login "root"
    app.on_key(press('o'));
    assert_eq!(app.mode, Mode::SshOptions);
    let target = app.ssh_options_form.target.clone().unwrap();
    assert_eq!(target.host.as_str(), "web-01");
    assert_eq!(target.cluster.as_str(), "root.example");
    assert_eq!(app.ssh_options_form.login, "root");
    app.on_key(KeyEvent::from(KeyCode::Tab)); // login → forward
    for c in "8080:localhost:80".chars() {
        app.on_key(press(c));
    }
    app.on_key(KeyEvent::from(KeyCode::Tab)); // forward → tunnel toggle
    app.on_key(KeyEvent::from(KeyCode::Right)); // tunnel_only = yes
    assert!(app.ssh_options_form.tunnel_only);
    // A pure tunnel runs in the background (not a terminal handoff) so the TUI stays.
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::OpenForward {
            cluster,
            user,
            host,
            spec,
            ..
        } => {
            assert_eq!(cluster.as_str(), "root.example");
            assert_eq!(user.as_ref().map(Login::as_str), Some("root"));
            assert_eq!(host.as_str(), "web-01");
            assert_eq!(spec, "8080:localhost:80");
        }
        other => panic!("expected OpenForward, got {other:?}"),
    }
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn forwards_popup_lists_and_stops() {
    use std::process::Command;
    let mut app = test_app();
    // Attach two fake forwards (a trivial child we can kill), then list + stop.
    let spawn = || Command::new("sleep").arg("30").spawn().unwrap();
    app.attach_forward(Forward::new(
        spawn(),
        "8080:localhost:80".to_owned(),
        "root@web-01".to_owned(),
        "root.example".to_owned(),
    ));
    app.attach_forward(Forward::new(
        spawn(),
        "9090:localhost:90".to_owned(),
        "root@web-02".to_owned(),
        "root.example".to_owned(),
    ));
    assert_eq!(app.forwards.len(), 2);
    app.on_key(press('F'));
    assert_eq!(app.mode, Mode::Forwards);
    app.on_key(KeyEvent::from(KeyCode::Down)); // select second
    assert_eq!(app.forwards.selected_index(), 1);
    app.on_key(press('d')); // stop it (kills the child)
    assert_eq!(app.forwards.len(), 1);
    assert_eq!(app.forwards.selected_index(), 0); // clamped
    app.on_key(KeyEvent::from(KeyCode::Esc));
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn ssh_options_one_off_command_suppresses_tunnel_flag() {
    let mut app = test_app();
    app.on_key(press('o'));
    // Skip to the command field (login → forward → tunnel → command).
    for _ in 0..3 {
        app.on_key(KeyEvent::from(KeyCode::Tab));
    }
    for c in "uptime".chars() {
        app.on_key(press(c));
    }
    // A one-off command is a RunCommand (the event loop pauses on its output).
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::RunCommand { args, .. } => {
            assert_eq!(
                args,
                vec!["ssh", "--cluster=root.example", "root@web-01", "uptime"]
            );
        }
        other => panic!("expected RunCommand, got {other:?}"),
    }
}

#[test]
fn scp_upload_recursive_swaps_direction() {
    let mut app = test_app();
    app.on_key(press('s'));
    // Direction toggle (field 0) → upload.
    app.on_key(KeyEvent::from(KeyCode::Right));
    assert!(!app.scp_form.download);
    app.on_key(KeyEvent::from(KeyCode::Tab)); // login
    app.on_key(KeyEvent::from(KeyCode::Tab)); // remote
    for c in "/opt/app".chars() {
        app.on_key(press(c));
    }
    app.on_key(KeyEvent::from(KeyCode::Tab)); // local
    for c in "./dist".chars() {
        app.on_key(press(c));
    }
    app.on_key(KeyEvent::from(KeyCode::Tab)); // recursive
    app.on_key(KeyEvent::from(KeyCode::Right)); // recursive = yes
    assert!(app.scp_form.recursive);
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        // Upload: local first, remote second; -r before the endpoints.
        Outcome::Run { args, .. } => assert_eq!(
            args,
            vec![
                "scp",
                "--cluster=root.example",
                "-r",
                "./dist",
                "root@web-01:/opt/app"
            ]
        ),
        other => panic!("expected Run, got {other:?}"),
    }
}

#[test]
fn scp_shortcut_ignored_off_ssh_tab() {
    let mut app = test_app();
    app.on_key(press('2')); // -> Kubernetes
    assert_eq!(app.tab, Tab::Kube);
    app.on_key(press('s'));
    assert_eq!(app.mode, Mode::Normal); // no scp form on non-SSH tabs
}

#[test]
fn mfa_key_shows_devices_popup() {
    let mut app = test_app();
    app.on_key(press('M'));
    assert_eq!(app.mode, Mode::ShowMfa);
    assert_eq!(app.mfa_devices.len(), 1);
    assert_eq!(app.mfa_devices.items()[0].kind, "webauthn");
    // Any key dismisses and clears the list.
    app.on_key(press('q'));
    assert_eq!(app.mode, Mode::Normal);
    assert!(app.mfa_devices.is_empty());
}

#[test]
fn sessions_key_lists_and_joins() {
    let mut app = test_app();
    app.on_key(press('S'));
    assert_eq!(app.mode, Mode::ShowSessions);
    assert_eq!(app.sessions.len(), 1);
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::Run { args, .. } => assert_eq!(args, vec!["join", "live-0001"]),
        other => panic!("expected Run(join), got {other:?}"),
    }
    assert_eq!(app.mode, Mode::Normal);
    assert!(app.sessions.is_empty());
}

#[test]
fn recordings_enter_replays_session() {
    use domain::resource::Resource;
    let mut app = test_app();
    app.switch_tab(Tab::Recordings);
    assert_eq!(app.lists.recordings.len(), 1);
    assert_eq!(app.lists.recordings[0].row()[1], "5m29s"); // DURATION column
    assert_eq!(app.lists.recordings[0].row()[3], "node-01"); // SERVER column
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::PlayRecording { args, .. } => assert_eq!(args, vec!["play", "sess-0001"]),
        other => panic!("expected PlayRecording, got {other:?}"),
    }
}

#[test]
fn mfa_add_and_remove_actions() {
    let mut app = test_app();
    app.on_key(press('M')); // popup, 1 device ("yubikey")
    match app.on_key(press('a')) {
        Outcome::Run { args, .. } => assert_eq!(args, vec!["mfa", "add"]),
        other => panic!("expected Run, got {other:?}"),
    }
    app.on_key(press('M')); // reopen
    app.on_key(press('d')); // confirm dialog for selected device
    assert!(matches!(app.mode, Mode::ConfirmMfaRm(_)));
    match app.on_key(press('y')) {
        Outcome::Run { args, .. } => assert_eq!(args, vec!["mfa", "rm", "yubikey"]),
        other => panic!("expected Run, got {other:?}"),
    }
}

#[test]
fn db_proxy_key_returns_open_db_proxy() {
    let mut app = test_app();
    app.on_key(press('3')); // Db tab (pg-main selected)
    match app.on_key(press('P')) {
        Outcome::OpenDbProxy { name, cluster } => {
            assert_eq!(name.as_str(), "pg-main");
            assert_eq!(cluster.as_str(), "root.example");
        }
        other => panic!("expected OpenDbProxy, got {other:?}"),
    }
}

#[test]
fn db_and_app_cert_lifecycle_keys() {
    let mut app = test_app();
    // Db tab (pg-main selected): `l` logs in, `u` logs out.
    app.on_key(press('3'));
    assert_eq!(app.tab, Tab::Db);
    match app.on_key(press('l')) {
        Outcome::Run { args, .. } => {
            assert_eq!(
                args,
                vec!["db", "login", "--cluster=root.example", "pg-main"]
            );
        }
        other => panic!("expected db login Run, got {other:?}"),
    }
    match app.on_key(press('u')) {
        Outcome::Run { args, .. } => {
            assert_eq!(
                args,
                vec!["db", "logout", "--cluster=root.example", "pg-main"]
            );
        }
        other => panic!("expected db logout Run, got {other:?}"),
    }
    // Apps tab: `l`/`u` map to `tsh apps login`/`logout`.
    app.on_key(press('4'));
    assert_eq!(app.tab, Tab::Apps);
    match app.on_key(press('l')) {
        Outcome::Run { args, .. } => {
            assert_eq!(args[0..2], ["apps", "login"]);
            assert_eq!(args[2], "--cluster=root.example");
        }
        other => panic!("expected apps login Run, got {other:?}"),
    }
}

#[test]
fn kube_exec_form_emits_two_step_exec() {
    let mut app = test_app();
    app.on_key(press('2')); // Kube tab (k8s-prod selected)
    assert_eq!(app.tab, Tab::Kube);
    app.on_key(press('e'));
    assert!(matches!(app.mode, Mode::KubeExec { .. }));
    // Field 0 = pod, field 1 = command.
    for c in "api-0".chars() {
        app.on_key(press(c));
    }
    app.on_key(KeyEvent::from(KeyCode::Tab));
    for c in "sh".chars() {
        app.on_key(press(c));
    }
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::KubeExec {
            cluster,
            kube,
            exec,
            ..
        } => {
            assert_eq!(cluster.as_str(), "root.example");
            assert_eq!(kube.as_str(), "k8s-prod");
            assert_eq!(exec, vec!["kube", "exec", "--", "api-0", "sh"]);
        }
        other => panic!("expected KubeExec, got {other:?}"),
    }
    assert_eq!(app.mode, Mode::Normal);
    // An empty command is rejected (form stays open).
    app.on_key(press('e'));
    for c in "api-0".chars() {
        app.on_key(press(c));
    }
    assert!(matches!(
        app.on_key(KeyEvent::from(KeyCode::Enter)),
        Outcome::Continue
    ));
    assert!(matches!(app.mode, Mode::KubeExec { .. }));
}

#[test]
fn default_login_skips_picker() {
    let mut app = test_app();
    app.prefs.default_login = Some("ubuntu".to_owned());
    // Enter on a node connects directly as the default login (no picker).
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::Run { args, .. } => {
            assert_eq!(args, vec!["ssh", "--cluster=root.example", "ubuntu@web-01"]);
        }
        other => panic!("expected direct Run, got {other:?}"),
    }
    assert_eq!(app.mode, Mode::Normal); // never opened the UserPicker
}

#[test]
fn requests_tab_approve_and_create() {
    let mut app = test_app();
    app.on_key(press('7')); // -> Requests
    assert_eq!(app.tab, Tab::Requests);
    assert_eq!(app.lists.requests.len(), 1);
    match app.on_key(press('a')) {
        Outcome::Run { args, .. } => assert_eq!(
            args,
            vec![
                "request",
                "review",
                "--approve",
                "--cluster=root.example",
                "req-0001"
            ]
        ),
        other => panic!("expected Run, got {other:?}"),
    }
    app.on_key(press('n'));
    assert_eq!(app.mode, Mode::CreateRequest);
    for c in "admin,dba".chars() {
        app.on_key(press(c));
    }
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::Run { args, .. } => assert_eq!(
            args,
            vec![
                "request",
                "create",
                "--cluster=root.example",
                "--roles=admin,dba"
            ]
        ),
        other => panic!("expected Run, got {other:?}"),
    }
}

#[test]
fn forward_bound_on_all_interfaces_warns_in_status() {
    use crate::forms::forward_binds_all_interfaces;
    use std::process::Command;
    assert!(forward_binds_all_interfaces("0.0.0.0:8080:db:5432"));
    assert!(forward_binds_all_interfaces("*:8080:db:5432"));
    assert!(forward_binds_all_interfaces(":8080:db:5432"));
    assert!(forward_binds_all_interfaces("[::]:8080:db:5432"));
    assert!(!forward_binds_all_interfaces("8080:db:5432"));
    assert!(!forward_binds_all_interfaces("127.0.0.1:8080:db:5432"));
    assert!(!forward_binds_all_interfaces("[::1]:8080:db:5432"));

    let mut app = test_app();
    let spawn = || Command::new("sleep").arg("30").spawn().unwrap();
    app.attach_forward(Forward::new(
        spawn(),
        "8080:localhost:80".to_owned(),
        "root@web-01".to_owned(),
        "root.example".to_owned(),
    ));
    assert!(
        !app.status
            .as_deref()
            .unwrap_or_default()
            .contains("WARNING")
    );
    app.attach_forward(Forward::new(
        spawn(),
        "0.0.0.0:9090:localhost:90".to_owned(),
        "root@web-01".to_owned(),
        "root.example".to_owned(),
    ));
    assert!(
        app.status
            .as_deref()
            .unwrap_or_default()
            .contains("WARNING")
    );
}

#[cfg(unix)]
#[test]
fn dead_forwards_and_proxies_are_dropped_on_tick() {
    use std::process::Command;
    let mut app = test_app();
    app.attach_forward(Forward::new(
        Command::new("sleep").arg("30").spawn().unwrap(),
        "8080:localhost:80".to_owned(),
        "root@web-01".to_owned(),
        "root.example".to_owned(),
    ));
    app.attach_forward(Forward::new(
        Command::new("true").spawn().unwrap(),
        "9090:localhost:90".to_owned(),
        "root@web-02".to_owned(),
        "root.example".to_owned(),
    ));
    app.attach_proxy(AppProxy::new(
        Command::new("true").spawn().unwrap(),
        "grafana".to_owned(),
        "http://127.0.0.1:1".to_owned(),
        ProxyKind::App,
    ));
    // Let the short-lived children exit.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while app.forwards.len() == 2 && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
        app.tick();
    }
    assert_eq!(app.forwards.len(), 1);
    assert_eq!(app.forwards.items()[0].spec, "8080:localhost:80");
    assert!(app.proxy.is_none());
    assert_eq!(app.mode, Mode::Normal);
    let status = app.status.clone().unwrap_or_default();
    assert!(
        status.contains("grafana") && status.contains("9090"),
        "{status}"
    );
    // The live one is untouched by further ticks.
    app.tick();
    assert_eq!(app.forwards.len(), 1);
}
