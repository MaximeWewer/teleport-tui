//! The background dispatcher: async delivery, the worker pool and its queues.

use super::*;

#[test]
fn async_path_loads_off_thread_via_tick() {
    let mut app = async_app();
    app.bootstrap(); // spawns background jobs (status + clusters -> nodes)
    // Pump ticks until the nodes land (fakes are instant; bound the loop).
    let mut spins = 0;
    while app.lists.nodes.is_empty() && spins < 1000 {
        app.tick();
        // Yield so the worker threads get scheduled (chained: clusters -> nodes).
        std::thread::sleep(std::time::Duration::from_millis(2));
        spins += 1;
    }
    assert_eq!(app.lists.nodes.len(), 3, "background load did not complete");
    assert!(!app.loading, "loading flag should clear after results land");
    assert_eq!(app.profile.as_ref().unwrap().username, "maxime");
}

// The pool dequeues the active tab's job (and other urgent work) before any
// queued prefetch, FIFO within each level.
#[test]
fn work_queue_runs_urgent_jobs_before_prefetches() {
    use dispatch::{Work, WorkQueue};
    let queue = WorkQueue::default();
    let work = |seq, lane| Work {
        seq,
        job: Job::Status,
        lane,
    };
    queue.push(work(1, Lane::Prefetch));
    queue.push(work(2, Lane::Prefetch));
    queue.push(work(3, Lane::Tab));
    queue.push(work(4, Lane::Other));
    let order: Vec<u64> = (0..4).filter_map(|_| queue.pop()).map(|w| w.seq).collect();
    assert_eq!(order, vec![3, 4, 1, 2]);
    queue.close();
    assert!(queue.pop().is_none(), "a closed queue releases its workers");
}

// A queued tab job or prefetch is stale once a newer request / batch was noted;
// other work never is.
#[test]
fn superseded_pool_jobs_are_stale() {
    use dispatch::Generations;
    use std::sync::atomic::Ordering;
    let generations = Generations::default();
    generations.tab.store(5, Ordering::Release);
    generations
        .prefetch
        .store(PREFETCH_BASE + 2, Ordering::Release);
    assert!(!generations.is_stale(Lane::Tab, 5));
    assert!(generations.is_stale(Lane::Tab, 4));
    assert!(!generations.is_stale(Lane::Prefetch, PREFETCH_BASE + 2));
    assert!(generations.is_stale(Lane::Prefetch, PREFETCH_BASE + 1));
    assert!(!generations.is_stale(Lane::Other, 0));
}

#[test]
fn a_panicking_job_becomes_its_failed_result() {
    let repos = test_repos_with(Box::new(PanickingAdmin), Box::new(FakeAuth));
    let result = crate::app::dispatch::run_job_guarded(
        &repos,
        crate::app::dispatch::Job::List {
            tab: Tab::Users,
            ctx: None,
        },
    );
    match result {
        JobResult::List {
            tab: Tab::Users,
            result: Err(DomainError::Backend { code, .. }),
        } => assert_eq!(code, "INTERNAL_PANIC"),
        _ => panic!("expected a failed Users listing"),
    }
}
