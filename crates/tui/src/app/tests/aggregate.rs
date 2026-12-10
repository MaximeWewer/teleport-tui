//! The all-clusters aggregate view.

use super::*;

#[test]
fn admin_tab_aggregates_across_clusters() {
    let counter = std::sync::Arc::new(AtomicUsize::new(0));
    let mut app = test_app_with_admin(Box::new(CountingAdmin(counter.clone())));
    assert!(app.admin_allowed);
    // Ignore the bootstrap prefetch warm-up; count only what follows.
    counter.store(0, Ordering::SeqCst);
    // Enter all-clusters mode (c, ↑ to "All clusters", Enter).
    app.on_key(press('c'));
    app.on_key(KeyEvent::from(KeyCode::Up));
    app.on_key(KeyEvent::from(KeyCode::Enter));
    assert!(app.agg.enabled);
    // Users fans out across both online clusters (root + leaf), each row tagged
    // with its cluster, none login-required (the fake profile switch succeeds).
    // Root's rows were already loaded scoped (`tctl` targets the root proxy), so
    // they're reused from memory - only the *leaf* triggers a `list_users`.
    app.on_key(press('5'));
    assert_eq!(app.tab, Tab::Users);
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(app.agg.rows.len(), 2);
    assert!(app.agg.rows.iter().all(|r| !r.login_required));
    assert!(
        app.agg
            .rows
            .iter()
            .any(|r| r.cluster.as_str() == "root.example")
    );
    assert!(
        app.agg
            .rows
            .iter()
            .any(|r| r.cluster.as_str() == "leaf.example")
    );
    // Leave and return - the fan-out is cached per tab (no refetch).
    app.on_key(press('1')); // SSH (aggregated)
    app.on_key(press('5')); // Users again
    assert!(app.agg.enabled, "still in all-clusters view");
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    // `r` drops both the scoped and aggregate caches, so it re-fans every
    // cluster (root can no longer be reused): one call per cluster.
    app.on_key(press('r'));
    assert_eq!(counter.load(Ordering::SeqCst), 3);
}

#[test]
fn admin_aggregate_marks_unauthenticated_clusters_login_required() {
    let mut app = test_app_with(Box::new(FakeAdmin), Box::new(root_only_auth()));
    app.on_key(press('c'));
    app.on_key(KeyEvent::from(KeyCode::Up));
    app.on_key(KeyEvent::from(KeyCode::Enter));
    assert!(app.agg.enabled);
    app.on_key(press('5')); // Users
    assert_eq!(app.tab, Tab::Users);
    // root.example → one real row; leaf.example → a login-required placeholder.
    assert_eq!(app.agg.rows.len(), 2);
    let root = app
        .agg
        .rows
        .iter()
        .find(|r| r.cluster.as_str() == "root.example")
        .unwrap();
    assert!(!root.login_required);
    let leaf = app
        .agg
        .rows
        .iter()
        .find(|r| r.cluster.as_str() == "leaf.example")
        .unwrap();
    assert!(leaf.login_required);
    // Selecting the placeholder and pressing `L` opens the login FORM
    // pre-filled with that leaf's proxy (not a raw terminal handoff).
    let idx = app.agg.rows.iter().position(|r| r.login_required).unwrap();
    app.table.select(Some(idx));
    assert!(matches!(app.on_key(press('L')), Outcome::Continue));
    assert_eq!(app.mode, Mode::LoginForm);
    assert_eq!(app.login_form.proxy, "leaf.example");
    // Submitting runs `tsh login --proxy=leaf.example` and schedules a root
    // restore before the post-login refetch (so the topology isn't re-read
    // from the leaf's narrower view).
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::Run { args, .. } => {
            assert_eq!(args[0..2], ["login", "--proxy=leaf.example"]);
        }
        _ => panic!("expected a login Run on submit"),
    }
    assert_eq!(app.pending_root_restore, Some(cn("root.example")));
}

#[test]
fn aggregate_reuses_cached_clusters_and_fetches_only_missing() {
    let counter = std::sync::Arc::new(AtomicUsize::new(0));
    let mut app = test_app_with_admin(Box::new(CountingAdmin(counter.clone())));
    // Pretend one cluster's Users slice was cached by an earlier partial fan-out.
    app.agg.cache.insert(
        (Tab::Users, cn("root.example")),
        vec![AggRow {
            cluster: cn("root.example"),
            cells: vec!["alice".to_owned()],
            login_required: false,
            error: false,
            sid: None,
        }],
    );
    counter.store(0, Ordering::SeqCst); // ignore the bootstrap prefetch
    app.on_key(press('c'));
    app.on_key(KeyEvent::from(KeyCode::Up));
    app.on_key(KeyEvent::from(KeyCode::Enter));
    app.on_key(press('5')); // Users, all-clusters
    // root.example was cached → not re-fetched; only leaf.example is fetched.
    assert_eq!(
        counter.load(Ordering::SeqCst),
        1,
        "only the missing cluster fetched"
    );
    assert!(
        app.agg
            .rows
            .iter()
            .any(|r| r.cluster.as_str() == "root.example")
    ); // from cache
    assert!(
        app.agg
            .rows
            .iter()
            .any(|r| r.cluster.as_str() == "leaf.example")
    ); // freshly fetched
}

#[test]
fn agg_slice_caches_per_cluster_even_when_off_tab() {
    // A cluster's slice arriving while the user is on another tab must still be
    // cached per (tab, cluster), so partial progress survives navigation.
    let mut app = test_app();
    assert_eq!(app.tab, Tab::Ssh); // not on Roles
    let rows = vec![AggRow {
        cluster: cn("leaf.example"),
        cells: vec!["admin".to_owned()],
        login_required: false,
        error: false,
        sid: None,
    }];
    app.apply(
        app.agg.seq,
        JobResult::AggregateAdmin {
            tab: Tab::Roles,
            cluster: cn("leaf.example"),
            rows,
        },
    );
    assert!(
        app.agg
            .cache
            .contains_key(&(Tab::Roles, cn("leaf.example"))),
        "the slice is cached per (tab, cluster) regardless of the current view"
    );
}

#[test]
fn aggregate_error_renders_an_error_row_without_caching_it() {
    let mut app = test_app();
    app.agg.enabled = true;
    app.agg.pending = 1;
    app.apply(
        app.agg.seq,
        JobResult::Aggregate {
            tab: Tab::Ssh,
            cluster: cn("leaf.example"),
            rows: Err(DomainError::ClusterOffline {
                cluster: "leaf.example".to_owned(),
            }),
        },
    );
    // Shown like the admin path's error row, not silently dropped...
    assert_eq!(app.agg.rows.len(), 1);
    assert_eq!(app.agg.rows[0].cluster.as_str(), "leaf.example");
    assert!(app.agg.rows[0].cells[0].contains("offline"));
    // ...but not cached, so the next visit retries the cluster.
    assert!(!app.agg.cache.contains_key(&(Tab::Ssh, cn("leaf.example"))));
}

#[test]
fn actions_on_an_aggregate_error_row_are_no_ops_with_a_status() {
    // SSH: connect (Enter) and the options form (`o`) must not treat the error
    // text as a hostname.
    let mut app = app_with_error_row(Tab::Ssh);
    assert!(matches!(
        app.on_key(KeyEvent::from(KeyCode::Enter)),
        Outcome::Continue
    ));
    assert!(matches!(app.mode, Mode::Normal));
    assert!(
        app.status
            .as_deref()
            .is_some_and(|s| s.contains("leaf.example") && s.contains("listing error"))
    );
    app.on_key(press('o'));
    assert!(matches!(app.mode, Mode::Normal));

    // Db: the background proxy / cert login must not start either.
    let mut app = app_with_error_row(Tab::Db);
    assert!(matches!(app.on_key(press('P')), Outcome::Continue));
    assert!(matches!(app.on_key(press('l')), Outcome::Continue));

    // Requests: approve/drop must not fall through to the scoped list at the
    // same index (a different, real request).
    let mut app = app_with_error_row(Tab::Requests);
    assert!(matches!(app.on_key(press('a')), Outcome::Continue));
    assert!(matches!(app.on_key(press('D')), Outcome::Continue));
    assert!(
        app.status
            .as_deref()
            .is_some_and(|s| s.contains("listing error"))
    );
}

#[test]
fn recordings_aggregate_across_clusters_and_play() {
    // FakeAuth.select_cluster returns Ok, so the serial recordings
    // fan-out reaches every cluster (Recordings has no cluster flag, so it
    // uses the same profile-switch path as the admin tabs).
    let counter = std::sync::Arc::new(AtomicUsize::new(0));
    let mut app = test_app_with_admin(Box::new(CountingAdmin(counter)));
    app.on_key(press('c'));
    app.on_key(KeyEvent::from(KeyCode::Up));
    app.on_key(KeyEvent::from(KeyCode::Enter));
    assert!(app.agg.enabled);
    app.switch_tab(Tab::Recordings);
    assert_eq!(app.tab, Tab::Recordings);
    // FakeRecordings yields 1 recording per cluster × 2 online clusters, each
    // carrying its sid (not a visible column) and tagged with its cluster.
    assert_eq!(app.agg.rows.len(), 2);
    assert!(app.agg.rows.iter().all(|r| !r.login_required));
    assert!(
        app.agg
            .rows
            .iter()
            .all(|r| r.sid.as_deref() == Some("sess-0001"))
    );
    assert!(
        app.agg
            .rows
            .iter()
            .any(|r| r.cluster.as_str() == "leaf.example")
    );
    // Enter plays the highlighted recording via its aggregate-row sid.
    app.table.select(Some(0));
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::PlayRecording { args, .. } => assert_eq!(args, vec!["play", "sess-0001"]),
        other => panic!("expected PlayRecording, got {other:?}"),
    }
}

#[test]
fn all_clusters_aggregate_merges_and_connects_directly() {
    let mut app = test_app(); // SSH tab; FakeNodes returns 3 nodes per cluster
    // open cluster picker, move up to "All clusters" (index 0), confirm.
    app.on_key(press('c'));
    app.on_key(KeyEvent::from(KeyCode::Up));
    app.on_key(KeyEvent::from(KeyCode::Enter));
    assert!(app.agg.enabled);
    // 3 nodes × 2 online clusters (root + leaf) = 6 aggregate rows.
    assert_eq!(app.agg.rows.len(), 6);
    assert!(
        app.agg
            .rows
            .iter()
            .any(|r| r.cluster.as_str() == "root.example")
    );
    assert!(
        app.agg
            .rows
            .iter()
            .any(|r| r.cluster.as_str() == "leaf.example")
    );
    // Enter connects DIRECTLY (no drill-down): row 0 is root.example/web-01.
    app.table.select(Some(0));
    app.on_key(KeyEvent::from(KeyCode::Enter));
    assert!(app.agg.enabled, "stays in all-clusters view");
    assert!(matches!(app.mode, Mode::UserPicker(_))); // 2 logins -> pick user
    match app.on_key(KeyEvent::from(KeyCode::Enter)) {
        Outcome::Run { args, .. } => {
            // connects on the row's own cluster, not the selected one.
            assert_eq!(args, vec!["ssh", "--cluster=root.example", "root@web-01"]);
        }
        other => panic!("expected Run, got {other:?}"),
    }
}

#[test]
fn entering_all_clusters_reuses_active_cluster_data() {
    // Regression: switching from a scoped cluster to all-clusters used to
    // refetch the cluster we were just viewing (its scoped rows were ignored).
    // Now the active cluster's rows seed the aggregate, so only the *other*
    // clusters are fetched.
    let counter = std::sync::Arc::new(AtomicUsize::new(0));
    let repos = Repositories {
        clusters: Box::new(FakeClusters),
        nodes: Box::new(CountingNodes(counter.clone())),
        kube: Box::new(FakeKube),
        databases: Box::new(FakeDb),
        apps: Box::new(FakeApps),
        requests: Box::new(FakeRequests),
        recordings: Box::new(FakeRecordings),
        sessions: Box::new(FakeSessions),
        auth: Box::new(FakeAuth),
        admin: Box::new(FakeAdmin),
    };
    let logger = Box::new(NdjsonLogger::new(PathBuf::from("/dev/null")));
    let mut app = App::new(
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
        true,
    );
    app.bootstrap(); // SSH loaded for root.example (1 fetch)
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    counter.store(0, Ordering::SeqCst);

    // Enter all-clusters (c, ↑ "All clusters", Enter) on the SSH tab.
    app.on_key(press('c'));
    app.on_key(KeyEvent::from(KeyCode::Up));
    app.on_key(KeyEvent::from(KeyCode::Enter));
    assert!(app.agg.enabled);
    // Both clusters render (root reused from scoped cache + leaf fetched)...
    assert_eq!(app.agg.rows.len(), 2);
    assert!(
        app.agg
            .rows
            .iter()
            .any(|r| r.cluster.as_str() == "root.example")
    );
    assert!(
        app.agg
            .rows
            .iter()
            .any(|r| r.cluster.as_str() == "leaf.example")
    );
    // ...but only leaf triggered a fetch - root's rows came from memory.
    assert_eq!(counter.load(Ordering::SeqCst), 1);
}

#[test]
fn row_targeted_admin_actions_are_refused_in_the_all_clusters_view() {
    let mut app = test_app();
    app.on_key(press('8'));
    app.agg.enabled = true;
    app.on_key(press('d'));
    assert_eq!(app.mode, Mode::Normal);
    assert!(
        app.status
            .as_deref()
            .unwrap_or_default()
            .contains("single cluster")
    );
    app.on_key(press('5'));
    app.agg.enabled = true;
    app.on_key(press('R'));
    assert_eq!(app.mode, Mode::Normal);
}
