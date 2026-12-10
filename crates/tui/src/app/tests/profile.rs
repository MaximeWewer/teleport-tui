//! Profiles and sessions: login/logout, the cluster/profile picker, profile switches, settings.

use super::*;

#[test]
fn c_without_topology_shows_hint_not_empty_picker() {
    let mut app = test_app();
    app.topology = None; // simulate `tsh clusters` having failed
    app.on_key(press('c'));
    assert_eq!(
        app.mode,
        Mode::Normal,
        "must not enter an empty, invisible Picker mode"
    );
    assert!(
        app.status
            .as_deref()
            .unwrap_or("")
            .contains("clusters not loaded"),
        "gives feedback instead"
    );
    // `r` retries loading clusters when there's no topology.
    app.on_key(press('r'));
    assert!(
        app.topology.is_some(),
        "r re-ran tsh clusters (FakeClusters)"
    );
}

#[test]
fn bootstrap_reads_profile() {
    let app = test_app();
    assert_eq!(app.profile.as_ref().unwrap().username, "maxime");
}

#[test]
fn login_form_builds_command_and_logout_emits() {
    let mut app = test_app();
    // L opens the login form, pre-filled from the active profile.
    app.on_key(press('L'));
    assert_eq!(app.mode, Mode::LoginForm);
    assert_eq!(app.login_form.proxy, "root.example"); // from FakeAuth profile
    // Auth dropdown: Tab x2 to Auth, → once selects "local" (index 1).
    app.on_key(KeyEvent::from(KeyCode::Tab)); // user
    app.on_key(KeyEvent::from(KeyCode::Tab)); // auth
    app.on_key(KeyEvent::from(KeyCode::Right)); // "" -> local
    assert_eq!(app.login_form.auth_str(), "local");
    // MFA dropdown: Tab to MFA, → once selects "otp" (index 1).
    app.on_key(KeyEvent::from(KeyCode::Tab)); // mfa
    app.on_key(KeyEvent::from(KeyCode::Right)); // "" -> otp
    assert_eq!(app.login_form.mfa_str(), "otp");
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::Run { args, .. } => assert_eq!(
            args,
            vec![
                "login",
                "--proxy=root.example",
                "--user=maxime",
                "--auth=local",
                "--mfa-mode=otp"
            ]
        ),
        other => panic!("expected Run, got {other:?}"),
    }
    assert!(app.last_was_auth);

    // logout still needs confirmation.
    app.on_key(press('O'));
    assert_eq!(app.mode, Mode::ConfirmLogout);
    match app.on_key(press('y')) {
        Outcome::Run { args, .. } => assert_eq!(args, vec!["logout"]),
        other => panic!("expected Run, got {other:?}"),
    }
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn logout_clears_all_resources() {
    let mut app = test_app(); // logged in; nodes + topology loaded at bootstrap
    assert_ne!(app.lists.nodes, [] as [domain::node::SshNode; 0]);
    assert!(app.topology.is_some());
    // Post-logout status refresh reports no active session → wipe everything.
    app.apply(
        0,
        JobResult::Status(Ok(domain::profile::SessionStatus::default())),
    );
    assert_eq!(app.lists.nodes, [] as [domain::node::SshNode; 0]);
    assert!(app.topology.is_none());
    assert!(!app.admin_allowed);
    assert_eq!(app.visible, [] as [usize; 0]);
    assert!(app.profile.is_none());
}

#[test]
fn settings_edit_persists_to_file() {
    let dir = std::env::temp_dir().join(format!("ttui-cfg-{}", std::process::id()));
    let path = dir.join("config.toml");
    let _ = std::fs::remove_file(&path);
    let mut app = test_app();
    app.prefs_store = Box::new(ConfigFileStore::new(path.clone()));
    app.on_key(press('p'));
    assert_eq!(app.mode, Mode::Settings);
    // Type an SSH default login on the first (focused) row.
    for c in "ubuntu".chars() {
        app.on_key(press(c));
    }
    app.on_key(KeyEvent::from(KeyCode::Enter)); // save
    assert_eq!(app.mode, Mode::Normal);
    assert_eq!(app.prefs.default_login.as_deref(), Some("ubuntu"));
    // The file was written and reloads with the same value.
    let reloaded = infrastructure::config::Config::load(&path);
    assert_eq!(reloaded.default_login.as_deref(), Some("ubuntu"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn login_sso_omits_auth_connector() {
    let mut app = test_app();
    app.on_key(press('L'));
    // Tab to Auth, cycle ←/→ to "sso" (index 3): three Rights from "".
    app.on_key(KeyEvent::from(KeyCode::Tab)); // user
    app.on_key(KeyEvent::from(KeyCode::Tab)); // auth
    for _ in 0..3 {
        app.on_key(KeyEvent::from(KeyCode::Right));
    }
    assert_eq!(app.login_form.auth_str(), "sso");
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        // sso = browser flow: no `--auth` connector value is passed.
        Outcome::Run { args, .. } => {
            assert!(!args.iter().any(|a| a.starts_with("--auth")));
            assert!(args.contains(&"--proxy=root.example".to_owned()));
        }
        other => panic!("expected Run, got {other:?}"),
    }
}

#[test]
fn startup_warning_is_shown_until_the_next_key() {
    let mut app = test_app();
    app.warn_startup(&["unknown key `x`".to_owned(), "bad value".to_owned()]);
    let notice = app.notice.clone().unwrap();
    assert!(notice.contains("unknown key `x`"));
    assert!(notice.contains("bad value"));
    // Background results don't clear it; the user's first key press does.
    app.apply(0, JobResult::AdminAllowed(true));
    assert!(app.notice.is_some());
    app.on_key(KeyEvent::from(KeyCode::Down));
    assert!(app.notice.is_none());
    // No warnings, no notice.
    app.warn_startup(&[]);
    assert!(app.notice.is_none());
}

#[test]
fn picker_lists_the_other_profiles_after_the_clusters() {
    let (mut app, _) = profiles_app();
    app.on_key(press('c'));
    let entries = app.picker_entries();
    // Unchanged head: All clusters, root, leaf of the active profile.
    assert_eq!(entries[0], PickerEntry::AllClusters);
    assert!(matches!(entries[1], PickerEntry::Cluster(c) if c.name.as_str() == "root.example"));
    assert!(matches!(entries[2], PickerEntry::Cluster(c) if c.name.as_str() == "leaf.example"));
    // Then every *other* profile (the active root.example:443 is not offered).
    assert_eq!(
        picker_profiles(&app),
        [
            "other.example:443",
            "stale.example:443",
            "late.example:443",
            "down.example:443"
        ]
    );
    let count = entries.len();
    // The selection walks into the profiles section and stops at its end.
    for _ in 0..20 {
        app.on_key(press('j'));
    }
    assert_eq!(app.picker.selected(), Some(count - 1));
}

#[test]
fn picker_offers_other_profiles_even_without_a_topology() {
    let (mut app, _) = profiles_app();
    app.topology = None; // e.g. the active profile's `tsh clusters` failed
    app.on_key(press('c'));
    assert_eq!(app.mode, Mode::Picker);
    assert!(matches!(app.picker_entries()[0], PickerEntry::Profile(_)));
    assert_eq!(app.picker.selected(), Some(0));
}

#[test]
fn selecting_a_valid_profile_switches_in_the_background_and_reloads() {
    let (mut app, auth) = profiles_app();
    assert_eq!(app.profile.as_ref().unwrap().username, "maxime");
    let outcome = pick_profile(&mut app, "other.example:443");
    // No terminal handoff: the switch ran as a background job.
    assert_eq!(outcome, Outcome::Continue);
    assert_eq!(*auth.switches.lock().unwrap(), ["other.example:443"]);
    assert_eq!(app.profile_switching, None);
    assert_eq!(app.profile_gen, 1);
    // Everything profile-dependent was re-read from the new profile.
    assert_eq!(app.profile.as_ref().unwrap().username, "bob");
    assert!(app.topology.is_some());
    assert_eq!(app.lists.nodes.len(), 3);
    assert!(app.admin_probed);
    assert!(picker_profiles(&app).contains(&"root.example:443".to_owned()));
    assert!(!picker_profiles(&app).contains(&"other.example:443".to_owned()));
    assert!(
        app.status
            .as_deref()
            .unwrap_or("")
            .contains("other.example:443")
    );
}

#[test]
fn selecting_an_expired_profile_hands_off_an_interactive_login() {
    let (mut app, auth) = profiles_app();
    match pick_profile(&mut app, "stale.example:443") {
        Outcome::Run { args, .. } => assert_eq!(args, ["login", "--proxy=stale.example:443"]),
        other => panic!("expected an interactive login, got {other:?}"),
    }
    // No silent attempt first: the expiry is already known.
    assert!(auth.switches.lock().unwrap().is_empty());
    assert!(app.last_was_auth);
    assert_eq!(app.profile_gen, 1);
    assert!(app.topology.is_none(), "old profile's topology dropped");
    // After the handoff the event loop refreshes like after any login.
    app.after_action();
    assert!(app.topology.is_some());
    assert_eq!(app.lists.nodes.len(), 3);
}

#[test]
fn a_silent_switch_that_needs_a_login_falls_back_to_the_interactive_one() {
    let (mut app, auth) = profiles_app();
    // Looks valid, but tsh wanted to prompt (e.g. the session was revoked).
    assert_eq!(
        pick_profile(&mut app, "late.example:443"),
        Outcome::Continue
    );
    assert_eq!(*auth.switches.lock().unwrap(), ["late.example:443"]);
    match app.take_deferred() {
        Some(Outcome::Run { args, .. }) => assert_eq!(args, ["login", "--proxy=late.example:443"]),
        other => panic!("expected a deferred interactive login, got {other:?}"),
    }
    assert!(app.take_deferred().is_none(), "handed out once");
    assert!(app.last_was_auth);
}

#[test]
fn a_failed_switch_keeps_the_current_profile() {
    let (mut app, _) = profiles_app();
    let nodes = app.lists.nodes.len();
    assert_eq!(
        pick_profile(&mut app, "down.example:443"),
        Outcome::Continue
    );
    assert_eq!(app.profile_gen, 0);
    assert_eq!(app.profile_switching, None);
    assert!(!app.loading, "spinner stopped, so r works again");
    assert_eq!(app.profile.as_ref().unwrap().username, "maxime");
    assert!(app.topology.is_some());
    assert_eq!(app.lists.nodes.len(), nodes);
    assert!(app.take_deferred().is_none());
    let status = app.status.as_deref().unwrap_or("");
    assert!(
        status.contains("could not switch to profile down.example:443"),
        "{status}"
    );
}

#[test]
fn a_profile_switch_drops_caches_and_stale_results() {
    let (mut app, _) = profiles_app();
    // State of the old profile: caches, an aggregate slice, in-flight seqs.
    app.agg
        .cache
        .insert((Tab::Ssh, cn("leaf.example")), Vec::new());
    assert!(!app.cache_key.is_empty());
    let old_gen = app.profile_gen;
    let old_tab_req = app.tab_req;
    let old_agg_seq = app.agg.seq;
    let old_prefetch = app.prefetch_seq;

    pick_profile(&mut app, "other.example:443");
    assert!(app.tab_req > old_tab_req);
    assert!(app.prefetch_seq > old_prefetch);
    assert!(app.agg.seq > old_agg_seq);
    assert!(
        !app.agg.cache.contains_key(&(Tab::Ssh, cn("leaf.example"))),
        "aggregate cache of the old profile dropped"
    );

    // Late results of the old profile are discarded.
    let old_status = domain::profile::SessionStatus {
        active: FakeAuth.status().unwrap(),
        profiles: Vec::new(),
    };
    app.apply(old_gen, JobResult::Status(Ok(old_status)));
    assert_eq!(app.profile.as_ref().unwrap().username, "bob");
    app.apply(
        old_tab_req,
        JobResult::List {
            tab: Tab::Ssh,
            result: Ok(crate::app::dispatch::Listing::Nodes(Vec::new())),
        },
    );
    assert_eq!(app.lists.nodes.len(), 3);
    app.apply(
        old_agg_seq,
        JobResult::Aggregate {
            tab: Tab::Kube,
            cluster: cn("leaf.example"),
            rows: Ok(Vec::new()),
        },
    );
    assert!(!app.agg.cache.contains_key(&(Tab::Kube, cn("leaf.example"))));
    app.apply(old_gen, JobResult::AdminAllowed(false));
    assert!(app.admin_allowed, "old admin verdict ignored");
}

#[test]
fn a_switch_stops_profile_keyed_work_of_the_old_profile() {
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut app = test_app_with(Box::new(FakeAdmin), Box::new(recording_auth(&calls)));
    calls.lock().unwrap().clear();
    // A newer profile generation is published (the switch went through)...
    app.dispatcher.note_profile_generation(app.profile_gen + 1);
    // ...so an admin fan-out queued for the old one must not re-key anything.
    app.agg.enabled = true;
    app.switch_tab(Tab::Users);
    assert!(
        calls.lock().unwrap().is_empty(),
        "{:?}",
        calls.lock().unwrap()
    );
}

#[test]
fn profile_validity_reads_as_expired_time_or_date() {
    let p = |until: &str, at: i64| domain::profile::ProfileSummary {
        proxy: domain::value::ProxyAddr::try_from("p.example:443").unwrap(),
        cluster: "p.example".to_owned(),
        username: "alice".to_owned(),
        valid_until: until.to_owned(),
        expires_at: Some(at),
        active: false,
    };
    let now = 1_000_000;
    assert_eq!(
        profile_validity(&p("2026-10-08T22:05:58+02:00", now + 3600), now),
        "valid until 22:05"
    );
    assert_eq!(
        profile_validity(&p("2026-10-12T22:05:58+02:00", now + 400_000), now),
        "valid until 2026-10-12 22:05"
    );
    assert_eq!(profile_validity(&p("x", now), now), "expired");
}
