//! The poller against a fake L2 node ([`common::StubL2`]): decoding, revocation,
//! transient failures, staleness, and the boot wait that the engine's phase 8 gates on.

mod common;

use std::time::Duration;

use tokio::net::TcpListener;

use fp_grpc::AttesterRegistry;
use fp_l2::{L2AttesterRegistry, L2Options};

use common::{address, eventually, not_ready_body, snapshot_body, start, StubL2, A_HEX, B_HEX};

/// The happy path over a real socket: the snapshot decodes, its active rows admit, its
/// inactive rows do not, and the boot wait returns the finalized height.
#[tokio::test]
async fn a_polled_snapshot_admits_exactly_its_active_attesters() {
    let stub = StubL2::spawn(snapshot_body(12_345, &[(A_HEX, true), (B_HEX, false)])).await;
    let registry = start(&stub, Duration::from_millis(20), Duration::from_secs(600));

    assert_eq!(
        registry.wait_for_snapshot(Duration::from_secs(5)).await,
        Some(12_345),
        "the boot wait returns the finalized height of the first snapshot"
    );
    assert!(registry.is_active(&address(A_HEX)), "listed active");
    assert!(
        !registry.is_active(&address(B_HEX)),
        "listed, but suspended"
    );
    assert!(!registry.is_active(&[0xCC; 20]), "not listed at all");
    assert_eq!(registry.active_count(), Some(1));
}

/// A revocation on L2 is refused here on the NEXT poll — the property the config list
/// could not have.
#[tokio::test]
async fn a_revocation_takes_effect_on_the_next_poll() {
    let stub = StubL2::spawn(snapshot_body(1, &[(A_HEX, true), (B_HEX, true)])).await;
    let registry = start(&stub, Duration::from_millis(20), Duration::from_secs(600));
    registry
        .wait_for_snapshot(Duration::from_secs(5))
        .await
        .expect("first snapshot");
    assert!(registry.is_active(&address(A_HEX)) && registry.is_active(&address(B_HEX)));

    stub.answer("200 OK", snapshot_body(2, &[(A_HEX, false), (B_HEX, true)]));
    eventually("A is revoked", || !registry.is_active(&address(A_HEX))).await;
    assert!(registry.is_active(&address(B_HEX)), "B was never revoked");
    assert_eq!(registry.finalized_height(), Some(2));
}

/// A transient failure — a JSON-RPC error, and an HTTP status — keeps the snapshot that is
/// installed. Revoking every attester because one poll failed would take the network's
/// sealing offline on a blip.
#[tokio::test]
async fn an_error_response_keeps_the_previous_snapshot() {
    let stub = StubL2::spawn(snapshot_body(7, &[(A_HEX, true)])).await;
    let registry = start(&stub, Duration::from_millis(20), Duration::from_secs(600));
    registry
        .wait_for_snapshot(Duration::from_secs(5))
        .await
        .expect("first snapshot");

    for (status, body) in [
        ("200 OK", not_ready_body()),
        ("500 Internal Server Error", String::new()),
        ("200 OK", "{\"jsonrpc\":\"2.0\",\"id\":1}".to_string()),
    ] {
        stub.answer(status, body);
        let before = stub.hits();
        eventually("the poller polled again", || stub.hits() > before + 1).await;
        assert!(
            registry.is_active(&address(A_HEX)),
            "{status}: the snapshot must survive"
        );
        assert_eq!(registry.finalized_height(), Some(7));
    }

    // …and the recovery is a poll away, height and all.
    stub.answer("200 OK", snapshot_body(8, &[(A_HEX, true)]));
    eventually("the snapshot refreshes", || {
        registry.finalized_height() == Some(8)
    })
    .await;
}

/// A failure that PERSISTS is not survivable: once the installed snapshot is older than
/// `max_stale`, the registry admits nobody, including the addresses it still holds.
#[tokio::test]
async fn a_persistent_failure_ages_the_snapshot_out() {
    let stub = StubL2::spawn(snapshot_body(3, &[(A_HEX, true)])).await;
    let registry = start(&stub, Duration::from_millis(20), Duration::from_millis(150));
    registry
        .wait_for_snapshot(Duration::from_secs(5))
        .await
        .expect("first snapshot");
    assert!(registry.is_active(&address(A_HEX)));

    stub.answer("200 OK", not_ready_body());
    eventually("the snapshot goes stale", || {
        !registry.is_active(&address(A_HEX))
    })
    .await;
    assert_eq!(
        registry.finalized_height(),
        Some(3),
        "the stale snapshot is still readable — it just admits nobody"
    );

    // A recovered endpoint un-stales it on the next poll.
    stub.answer("200 OK", snapshot_body(4, &[(A_HEX, true)]));
    eventually("the registry admits again", || {
        registry.is_active(&address(A_HEX))
    })
    .await;
}

/// `not ready` for the whole boot wait ⇒ no snapshot ⇒ the caller (the engine's phase 8)
/// has its boot failure. This is the unit-level half of the node refusing to start.
#[tokio::test]
async fn not_ready_for_the_whole_boot_wait_yields_no_snapshot() {
    let stub = StubL2::spawn(not_ready_body()).await;
    let registry = start(&stub, Duration::from_millis(20), Duration::from_secs(600));

    assert_eq!(
        registry.wait_for_snapshot(Duration::from_millis(300)).await,
        None,
        "the node must refuse to start rather than serve PERMISSION_DENIED to every seal"
    );
    assert!(stub.hits() > 1, "the poller kept trying for the whole wait");
    assert!(!registry.is_active(&address(A_HEX)));
}

/// An endpoint that is not there at all behaves exactly like one that answers `not ready`:
/// no snapshot, no admission, no panic.
#[tokio::test]
async fn an_unreachable_endpoint_admits_nobody() {
    // Bind and drop, so the port is (almost certainly) closed.
    let dead = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let addr = dead.local_addr().expect("addr");
    drop(dead);
    let (registry, poller) = L2AttesterRegistry::start(&L2Options {
        rpc_url: format!("http://{addr}/"),
        poll: Duration::from_millis(20),
        max_stale: Duration::from_secs(600),
    })
    .expect("a valid URL");
    tokio::spawn(poller.run());

    assert_eq!(
        registry.wait_for_snapshot(Duration::from_millis(200)).await,
        None
    );
    assert!(!registry.is_active(&address(A_HEX)));
}

/// A URL that is not http(s) is refused where the registry is built, not at the first poll.
#[tokio::test]
async fn an_unusable_url_is_refused_at_construction() {
    let err = L2AttesterRegistry::start(&L2Options {
        rpc_url: "ws://127.0.0.1:8546".into(),
        poll: Duration::from_secs(5),
        max_stale: Duration::from_secs(600),
    })
    .expect_err("must refuse")
    .to_string();
    assert!(
        err.contains("l2.rpc_url"),
        "the error names the config key: {err}"
    );
    assert!(err.contains("not http or https"), "{err}");
}
