//! Admin tabs (`tctl`): listings, scoped re-keys, tokens, users and their actions.

use super::*;

#[test]
fn scoped_admin_rekeys_selected_cluster_then_restores_root() {
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let mut app = test_app_with(Box::new(FakeAdmin), Box::new(recording_auth(&calls)));
    // View a leaf cluster - the UI selection the tsh profile does NOT follow, so
    // a naive `tctl` listing would hit whatever ~/.tsh last pointed at.
    app.topology
        .as_mut()
        .unwrap()
        .select(&ClusterName::try_from("leaf.example").unwrap())
        .unwrap();
    calls.lock().unwrap().clear();

    app.tab = Tab::Users;
    app.reload_active();

    // Re-keyed the viewed leaf before the listing, then restored root after.
    assert_eq!(
        *calls.lock().unwrap(),
        vec!["leaf.example".to_owned(), "root.example".to_owned()]
    );
    // The listing still lands (one user).
    assert_eq!(app.visible.len(), 1);
}

// A scoped admin job superseded by a newer tab request while it queued on the
// profile lock does no work at all (no re-key, no listing, no restore) and
// yields nothing; the current one runs normally.
#[test]
fn superseded_scoped_admin_job_skips_its_work() {
    use std::sync::atomic::AtomicU64;
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let repos = test_repos_with(Box::new(FakeAdmin), Box::new(recording_auth(&calls)));
    let latest = AtomicU64::new(7);
    let users_job = || Job::List {
        tab: Tab::Users,
        ctx: None,
    };

    let stale =
        dispatch::run_scoped_if_latest(&repos, &latest, 5, users_job(), &cn("leaf"), &cn("root"));
    assert!(stale.is_empty());
    assert!(calls.lock().unwrap().is_empty());

    let current =
        dispatch::run_scoped_if_latest(&repos, &latest, 7, users_job(), &cn("leaf"), &cn("root"));
    assert!(matches!(
        current.as_slice(),
        [JobResult::List { tab: Tab::Users, result: Ok(dispatch::Listing::Users(u)) }] if u.len() == 1
    ));
    assert_eq!(
        *calls.lock().unwrap(),
        vec!["leaf".to_owned(), "root".to_owned()]
    );
}

#[test]
fn scoped_admin_does_not_list_when_the_cluster_switch_fails() {
    let listed = std::sync::Arc::new(AtomicUsize::new(0));
    let mut app = test_app_with(
        Box::new(CountingAdmin(listed.clone())),
        Box::new(failing_select_auth("leaf.example")),
    );
    app.topology
        .as_mut()
        .unwrap()
        .select(&ClusterName::try_from("leaf.example").unwrap())
        .unwrap();
    listed.store(0, Ordering::SeqCst);

    app.tab = Tab::Users;
    app.reload_active();

    // No `tctl` read on whatever cluster the profile was left on.
    assert_eq!(listed.load(Ordering::SeqCst), 0);
    assert_eq!(app.visible, [] as [usize; 0]);
    assert!(
        app.status
            .as_deref()
            .unwrap_or("")
            .contains("connection refused")
    );
}

#[test]
fn scoped_admin_surfaces_a_failed_root_restore() {
    let listed = std::sync::Arc::new(AtomicUsize::new(0));
    let mut app = test_app_with(
        Box::new(CountingAdmin(listed)),
        Box::new(failing_select_auth("root.example")),
    );
    app.topology
        .as_mut()
        .unwrap()
        .select(&ClusterName::try_from("leaf.example").unwrap())
        .unwrap();

    app.tab = Tab::Users;
    app.reload_active();

    // The leaf listing itself landed, but the stranded profile is reported.
    assert_eq!(app.visible.len(), 1);
    let status = app.status.as_deref().unwrap_or("");
    assert!(status.contains("root.example"), "{status}");
}

#[test]
fn admin_users_tab_and_token_generation() {
    let mut app = test_app();
    app.on_key(press('5')); // -> Users
    assert_eq!(app.tab, Tab::Users);
    assert_eq!(app.lists.users.len(), 1);
    // Token generation lives on the Tokens tab only.
    app.on_key(press('8')); // -> Tokens
    assert_eq!(app.tab, Tab::Tokens);
    // generate a token: g -> type -> Enter (runs inline in sync mode)
    app.on_key(press('g'));
    assert_eq!(app.mode, Mode::CreateToken);
    for c in "node".chars() {
        app.on_key(press(c));
    }
    app.on_key(KeyEvent::from(KeyCode::Enter));
    // The captured token is shown in a popup, not handed to the shell.
    assert_eq!(app.mode, Mode::ShowToken);
    let tv = app.token_view.as_ref().expect("token captured");
    assert_eq!(tv.token.as_str(), "secret-token-value");
    assert_eq!(tv.roles, vec!["node"]);
    // dismissing scrubs it.
    app.on_key(KeyEvent::from(KeyCode::Esc));
    assert_eq!(app.mode, Mode::Normal);
    assert!(app.token_view.is_none());
}

#[test]
fn non_admin_hides_admin_group() {
    let mut app = test_app_with_admin(Box::new(NonAdmin));
    // bootstrap()'s synchronous AdminProbe resolved to "no admin".
    assert!(!app.admin_allowed);
    // Number keys for admin tabs are ignored.
    app.on_key(press('5'));
    assert_eq!(app.tab, Tab::Ssh);
    app.on_key(press('7'));
    assert_eq!(app.tab, Tab::Ssh);
    // Tab cycling stays within the Access group (never lands on admin).
    for _ in 0..6 {
        app.on_key(KeyEvent::from(KeyCode::Tab));
        assert!(!app.tab.admin_only(), "landed on hidden tab {:?}", app.tab);
    }
}

#[test]
fn admin_rights_show_admin_group() {
    let app = test_app(); // FakeAdmin: list_roles Ok => can_admin true
    assert!(app.admin_allowed);
}

#[test]
fn leaf_profile_keeps_admin_group_visible_despite_denied_probe() {
    // NonAdmin → the bootstrap probe denies rights. But `tctl` has no cluster
    // flag: on a *leaf* profile it always errors, so that denial is a false
    // negative and must NOT hide the whole admin group (the root-cluster bug).
    let mut app = test_app_with_admin(Box::new(NonAdmin));
    assert!(!app.admin_allowed);
    if let Some(p) = app.profile.as_mut() {
        p.cluster = "leaf.example".to_owned(); // not the topology root
    }
    assert!(
        app.tab_visible(Tab::Users),
        "a leaf-profile denial must not hide admin"
    );
    assert!(app.tab_visible(Tab::Tokens));
    // Back on the root cluster, the same denial IS trustworthy → hidden.
    if let Some(p) = app.profile.as_mut() {
        p.cluster = "root.example".to_owned();
    }
    assert!(
        !app.tab_visible(Tab::Users),
        "a root-cluster denial hides admin"
    );
}

#[test]
fn admin_prefetch_survives_probe_before_topology() {
    // Race: the admin-rights probe (`tctl status`) can land BEFORE
    // `tsh clusters`. Replay that order and assert the admin tabs still end
    // up cached - rather than dispatched under a prefetch generation the
    // cluster load then bumps, which discarded them as stale.
    let mut app = test_app();
    // Reset to a pre-topology state, as if a fresh session just began.
    app.topology = None;
    app.admin_allowed = false;
    app.cache_key.clear();
    app.prefetch_cluster = None;

    // 1) Probe returns first, before the topology is known → prefetch deferred.
    app.apply(0, JobResult::AdminAllowed(true));
    assert!(
        !app.cache_key.contains_key(&Tab::Users),
        "admin prefetch must wait for topology, not warm under a stale generation"
    );

    // 2) Topology arrives → prefetch_all runs with admin rights known.
    let topo = FakeClusters.list_clusters().unwrap();
    app.apply(0, JobResult::Clusters(Ok(topo)));
    assert!(
        app.cache_key.contains_key(&Tab::Users),
        "admin Users tab should be prefetched once topology lands"
    );
    assert!(app.cache_key.contains_key(&Tab::Roles));
}

#[test]
fn g_generates_token_only_on_tokens_tab() {
    let mut app = test_app();
    app.switch_tab(Tab::Users);
    app.on_key(press('g'));
    assert_ne!(app.mode, Mode::CreateToken); // not on Users/Roles
    app.switch_tab(Tab::Tokens);
    app.on_key(press('g'));
    assert_eq!(app.mode, Mode::CreateToken); // only on Tokens
}

#[test]
fn bots_and_inventory_tabs_load() {
    use domain::resource::Resource;
    let mut app = test_app();
    app.on_key(press('9')); // Bots tab
    assert_eq!(app.tab, Tab::Bots);
    assert_eq!(app.lists.bots.len(), 1);
    assert_eq!(app.lists.bots[0].row()[0], "ci");
    assert_eq!(app.lists.bots[0].row()[3], "12h"); // 43200s formatted
    app.on_key(press('0')); // Inventory tab
    assert_eq!(app.tab, Tab::Inventory);
    assert_eq!(app.lists.instances.len(), 1);
    assert_eq!(app.lists.instances[0].row()[0], "agent-01");
}

#[test]
fn tokens_render_like_tctl_plain() {
    use domain::resource::Resource;
    let mut app = test_app();
    app.on_key(press('8'));
    assert_eq!(app.tab, Tab::Tokens);
    assert_eq!(app.lists.tokens.len(), 2);
    // TOKEN(name)/TYPE/LABELS/EXPIRES, like `tctl tokens ls`. A non-`token`
    // join method's name is a plain identifier and shown as is...
    let row = app.lists.tokens[0].row();
    assert_eq!(row[0], "tbot-ci"); // TOKEN = name
    assert_eq!(row[1], "Bot"); // TYPE
    assert_eq!(row[2], "team=ci"); // LABELS
    assert_eq!(row[3], "never"); // empty expiry → never
    // ...but a `token`-method name is the join secret: masked in the table,
    // the detail popup and Debug.
    let secret = "a1b2c3d4e5f6a7b8c9d0";
    let t = &app.lists.tokens[1];
    assert_eq!(t.row()[0], "a1b2…");
    let shown = format!("{:?} {:?}", t.details(), t);
    assert!(!shown.contains(secret), "join secret leaked: {shown}");
}

#[test]
fn tokens_prefetched_at_startup_and_kept_on_leave() {
    let mut app = test_app();
    // Tokens are a plain admin listing now: warmed by the startup prefetch
    // like the other admin tabs, and not scrubbed when leaving the tab.
    assert!(app.cache_key.contains_key(&Tab::Tokens));
    app.on_key(press('8'));
    assert_ne!(app.lists.tokens, [] as [domain::admin::ProvisionToken; 0]);
    app.on_key(press('1')); // leave to SSH
    assert!(
        !app.lists.tokens.is_empty(),
        "listing is not secret; stays cached"
    );
    assert!(app.cache_key.contains_key(&Tab::Tokens));
}

#[test]
fn add_user_shows_one_time_invite_url() {
    let mut app = test_app();
    app.on_key(press('5')); // Users tab
    app.on_key(press('n'));
    assert_eq!(app.mode, Mode::AddUser);
    for c in "bob".chars() {
        app.on_key(press(c));
    }
    app.on_key(KeyEvent::from(KeyCode::Tab));
    for c in "access".chars() {
        app.on_key(press(c));
    }
    app.on_key(KeyEvent::from(KeyCode::Enter));
    // Synchronous: AddUser → Invite applied inline → one-time URL popup.
    assert_eq!(app.mode, Mode::ShowInvite);
    let iv = app.invite_view.as_ref().unwrap();
    assert_eq!(iv.user, "bob");
    assert!(iv.url.as_str().contains("/web/invite/"));
    // Any key dismisses and scrubs the URL.
    app.on_key(press('q'));
    assert!(app.invite_view.is_none());
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn add_user_rejects_empty_username() {
    let mut app = test_app();
    app.on_key(press('5'));
    app.on_key(press('n'));
    app.on_key(KeyEvent::from(KeyCode::Enter)); // empty → invalid
    assert_eq!(app.mode, Mode::AddUser); // form stays open
    assert!(app.invite_view.is_none());
}

#[test]
fn reset_user_confirm_shows_reset_url() {
    let mut app = test_app();
    app.on_key(press('5')); // Users tab (alice selected)
    app.on_key(press('R'));
    assert!(matches!(app.mode, Mode::ConfirmUserReset(ref u) if u.as_str() == "alice"));
    app.on_key(press('y'));
    assert_eq!(app.mode, Mode::ShowInvite);
    assert!(
        app.invite_view
            .as_ref()
            .unwrap()
            .url
            .as_str()
            .contains("/web/reset/")
    );
}

#[test]
fn token_rm_opens_confirm_then_cancels() {
    let mut app = test_app();
    app.on_key(press('8'));
    app.on_key(press('d')); // selected row 0 → confirm dialog
    assert!(matches!(app.mode, Mode::ConfirmTokenRm(_)));
    app.on_key(KeyEvent::from(KeyCode::Esc));
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn failed_admin_probe_is_reported_not_mistaken_for_no_rights() {
    let app = test_app_with_admin(Box::new(BrokenProbeAdmin));
    assert!(app.admin_probed);
    assert!(!app.admin_allowed);
    let status = app.status.as_deref().unwrap_or("");
    assert!(status.contains("TCTL_SPAWN_FAILED"), "{status}");
}

#[test]
fn token_rm_keeps_the_token_chosen_when_the_dialog_opened() {
    let mut app = test_app();
    app.on_key(press('8'));
    app.on_key(KeyEvent::from(KeyCode::Down)); // second token
    let second = app.lists.tokens[1].name.clone();
    app.on_key(press('d'));
    assert!(matches!(&app.mode, Mode::ConfirmTokenRm(n) if *n == second));
    // An auto-refresh lands meanwhile and resets the selection to row 0.
    app.table.select(Some(0));
    assert!(matches!(&app.mode, Mode::ConfirmTokenRm(n) if *n == second));
    app.on_key(press('y'));
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn admin_action_on_a_leaf_view_rekeys_that_leaf_then_restores_root() {
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let mut app = test_app_with(Box::new(FakeAdmin), Box::new(recording_auth(&calls)));
    view_cluster(&mut app, "leaf.example");
    app.tab = Tab::Tokens;
    app.reload_active();
    calls.lock().unwrap().clear();

    app.on_key(press('d'));
    app.on_key(press('y'));

    // `tctl tokens rm` ran on the leaf whose tokens were listed, not on root;
    // the refetch that follows re-keys the leaf the same way.
    let leaf_then_root = ["leaf.example", "root.example"];
    assert_eq!(*calls.lock().unwrap(), leaf_then_root.repeat(2));
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn admin_action_on_the_root_view_runs_without_rekeying() {
    let calls = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let mut app = test_app_with(Box::new(FakeAdmin), Box::new(recording_auth(&calls)));
    app.on_key(press('8'));
    calls.lock().unwrap().clear();
    app.on_key(press('g'));
    for c in "node".chars() {
        app.on_key(press(c));
    }
    app.on_key(KeyEvent::from(KeyCode::Enter));
    assert_eq!(app.mode, Mode::ShowToken);
    assert!(calls.lock().unwrap().is_empty());
}

#[test]
fn admin_tab_cache_is_per_cluster() {
    let mut app = test_app();
    view_cluster(&mut app, "leaf.example");
    app.tab = Tab::Users;
    app.reload_active();
    assert_eq!(
        app.cache_key.get(&Tab::Users).map(String::as_str),
        Some("leaf.example")
    );

    // Back on root, the leaf's users must not be served from the cache.
    view_cluster(&mut app, "root.example");
    app.on_key(press('1'));
    app.on_key(press('5'));
    assert!(
        !app.status
            .as_deref()
            .unwrap_or_default()
            .contains("(cached)"),
        "{:?}",
        app.status
    );
    assert_eq!(
        app.cache_key.get(&Tab::Users).map(String::as_str),
        Some("root.example")
    );
}

#[test]
fn admin_tabs_are_not_prefetched_while_a_leaf_is_selected() {
    let mut app = test_app();
    view_cluster(&mut app, "leaf.example");
    app.cache_key.clear();
    app.prefetch_all();
    assert!(
        app.cache_key.keys().all(|t| !t.is_admin()),
        "{:?}",
        app.cache_key
    );
}
