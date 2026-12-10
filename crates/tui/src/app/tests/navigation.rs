//! Navigation: search, selection, tabs, caching, prefetch, help, capabilities.

use super::*;

#[test]
fn bootstrap_loads_topology_and_nodes() {
    let app = test_app();
    assert_eq!(app.topology.as_ref().unwrap().leaves().count(), 1);
    assert_eq!(app.lists.nodes.len(), 3);
    assert_eq!(app.visible.len(), 3);
}

#[test]
fn search_filters_visible_nodes() {
    let mut app = test_app(); // hosts: web-01, web-02, db-01
    app.on_key(press('/'));
    // Search is hostname-only: "web" matches web-01/web-02, not labels.
    for c in "web".chars() {
        app.on_key(press(c));
    }
    assert_eq!(app.visible.len(), 2);
    // "prod" is a label value -> no hostname match.
    app.on_key(KeyEvent::from(KeyCode::Esc));
    app.on_key(press('/'));
    for c in "prod".chars() {
        app.on_key(press(c));
    }
    assert_eq!(app.visible.len(), 0);
    app.on_key(KeyEvent::from(KeyCode::Esc));
    assert_eq!(app.visible.len(), 3);
}

#[test]
fn paste_inserts_text_and_drops_control_chars() {
    let mut app = test_app(); // hosts: web-01, web-02, db-01
    // A paste outside a text field is ignored (forwarding chars could run 'q'/'r').
    app.on_paste("web");
    assert!(matches!(app.mode, Mode::Normal));
    assert_eq!(app.visible.len(), 3);
    // In search, a multi-line paste lands in the query with the newline dropped -
    // staying in Search (not submitted) proves the '\n' didn't act as Enter.
    app.on_key(press('/'));
    app.on_paste("we\nb");
    assert!(matches!(app.mode, Mode::Search));
    assert_eq!(app.visible.len(), 2); // "web" matches web-01/web-02, not db-01
}

#[test]
fn switching_cluster_invalidates_cache_and_refetches() {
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
    app.bootstrap(); // SSH loaded for root.example
    assert_eq!(counter.load(Ordering::SeqCst), 1);

    // Switch cluster (root -> leaf): c, ↓, Enter.
    app.on_key(press('c'));
    app.on_key(KeyEvent::from(KeyCode::Down));
    app.on_key(KeyEvent::from(KeyCode::Enter));
    assert_eq!(
        app.topology.as_ref().unwrap().selected().name.as_str(),
        "leaf.example"
    );
    // The cluster change forced a refetch for the new cluster.
    assert_eq!(counter.load(Ordering::SeqCst), 2);

    // Within the new cluster, switching tabs still uses the cache.
    app.on_key(press('2')); // Kube
    app.on_key(press('1')); // back to SSH -> cached for leaf.example
    assert_eq!(counter.load(Ordering::SeqCst), 2);
}

#[test]
fn switching_tabs_uses_cache_and_r_forces_refetch() {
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
    app.bootstrap(); // loads SSH once
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    app.on_key(press('2')); // -> Kube (loads kube, not nodes)
    app.on_key(press('1')); // -> back to SSH: cache hit, no refetch
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    app.on_key(press('r')); // explicit refresh -> refetch
    assert_eq!(counter.load(Ordering::SeqCst), 2);
}

#[test]
fn selection_is_clamped_not_wrapped() {
    let mut app = test_app(); // 3 nodes, selection at 0
    assert_eq!(app.table.selected(), Some(0));
    // up at the top stays at 0 (no wrap to bottom)
    app.on_key(press('k'));
    assert_eq!(app.table.selected(), Some(0));
    // down to the last row, then down again stays at the last (no wrap to 0)
    app.on_key(press('j'));
    app.on_key(press('j'));
    app.on_key(press('j'));
    assert_eq!(app.table.selected(), Some(2));
}

#[test]
fn mouse_wheel_moves_selection_like_arrows() {
    let mut app = test_app(); // 3 nodes, selection at 0
    assert_eq!(app.table.selected(), Some(0));
    app.on_scroll(true); // wheel down
    assert_eq!(app.table.selected(), Some(1));
    app.on_scroll(true);
    assert_eq!(app.table.selected(), Some(2));
    app.on_scroll(false); // wheel up
    assert_eq!(app.table.selected(), Some(1));
}

#[test]
fn help_toggles_open_and_closed() {
    let mut app = test_app();
    app.on_key(press('?'));
    assert_eq!(app.mode, Mode::Help);
    app.on_key(KeyEvent::from(KeyCode::Char(' ')));
    assert_eq!(app.mode, Mode::Normal);
}

#[test]
fn missing_cli_capability_hides_tab() {
    // A tsh that only supports `ls`/`ssh`: Kube/Db/Apps/Requests are hidden.
    let mut app = test_app();
    app.caps = domain::capability::Capabilities::probed(["ssh", "ls"]);
    assert!(app.tab_visible(Tab::Ssh));
    assert!(!app.tab_visible(Tab::Kube));
    assert!(!app.tab_visible(Tab::Db));
    assert!(!app.tab_visible(Tab::Apps));
    assert!(!app.tab_visible(Tab::Requests));
    // The number key for a hidden tab is a no-op.
    app.on_key(press('2'));
    assert_eq!(app.tab, Tab::Ssh);
    // Tab cycling skips hidden tabs (Kube/Db/Apps hidden, Users/Roles via tctl).
    app.on_key(KeyEvent::from(KeyCode::Tab));
    assert!(
        app.tab_visible(app.tab),
        "cycled onto a hidden tab: {:?}",
        app.tab
    );
}

#[test]
fn unknown_capabilities_are_permissive() {
    // Default (unprobed) capabilities keep every tab available.
    let app = test_app();
    assert!(app.tab_visible(Tab::Kube));
    assert!(app.tab_visible(Tab::Db));
    assert!(app.tab_visible(Tab::Apps));
}

#[test]
fn prefetch_warms_all_tabs_on_start() {
    // Synchronous bootstrap runs the prefetch inline: every visible tab is
    // loaded and cached, so later switches are instant (no per-tab wait).
    let app = test_app();
    assert_ne!(app.lists.nodes, [] as [domain::node::SshNode; 0]); // active tab
    assert_ne!(app.lists.kube, [] as [domain::resource::KubeCluster; 0]); // prefetched
    for tab in [
        Tab::Kube,
        Tab::Db,
        Tab::Apps,
        Tab::Requests,
        Tab::Recordings,
        Tab::Users,
        Tab::Roles,
    ] {
        assert!(
            app.cache_key.contains_key(&tab),
            "tab not prefetched/cached: {tab:?}"
        );
    }
}

#[test]
fn search_arrows_navigate_filtered_results() {
    // Regression: in search mode the arrows used to be ignored, so a filtered
    // list couldn't be navigated. They now move the highlight while the filter
    // stays live.
    let mut app = test_app(); // SSH tab: web-01, web-02, db-01
    app.on_key(press('/'));
    assert_eq!(app.mode, Mode::Search);
    for c in "web".chars() {
        app.on_key(press(c));
    }
    assert_eq!(app.visible.len(), 2); // only the two web-* nodes
    assert_eq!(app.table.selected(), Some(0));

    app.on_key(KeyEvent::from(KeyCode::Down));
    assert_eq!(app.table.selected(), Some(1));
    assert_eq!(
        app.visible.len(),
        2,
        "filter still applied while navigating"
    );

    app.on_key(KeyEvent::from(KeyCode::Up));
    assert_eq!(app.table.selected(), Some(0));
    assert_eq!(app.mode, Mode::Search, "navigation stays in search mode");
}

#[test]
fn clamp_step_is_total_on_empty_list() {
    // Regression: `len - 1` used to underflow when the list was empty.
    assert_eq!(clamp_step(0, 0, true), 0);
    assert_eq!(clamp_step(0, 0, false), 0);
    // Normal clamping still stops at the ends (no wrap-around).
    assert_eq!(clamp_step(0, 3, true), 1);
    assert_eq!(clamp_step(2, 3, true), 2);
    assert_eq!(clamp_step(0, 3, false), 0);
}

#[test]
fn pick_list_keeps_its_selection_in_range() {
    let mut list = listings::PickList::default();
    list.step(true); // empty: stays put
    assert_eq!(list.selected_index(), 0);
    list.set(vec!["a", "b", "c"]);
    list.step(true);
    list.step(true);
    list.step(true); // clamps at the last row
    assert_eq!(list.selected(), Some(&"c"));
    assert_eq!(list.remove_selected(), Some("c"));
    assert_eq!(list.selected(), Some(&"b")); // pulled back in range
    list.clear();
    assert_eq!(list.remove_selected(), None);
    assert_eq!(list.selected_index(), 0);
}
