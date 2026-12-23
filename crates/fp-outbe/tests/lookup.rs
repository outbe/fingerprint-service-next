//! [`OutbeBdpEnclaveRegistry`] against a fake Outbe node over real loopback TCP: what one lookup reads,
//! what is cached and for how long, and what an outage turns into.

mod common;

use std::time::Duration;

use fp_grpc::{BdpEnclaveRegistry, EnclaveStatus};

use common::{registry, Deployment, StubOutbe};

const PK: [u8; 32] = [0xE1; 32];
const ATTESTER: [u8; 20] = [0xA7; 20];
const LONG: Duration = Duration::from_secs(600);

fn active() -> Deployment {
    Deployment {
        attester: ATTESTER,
        status: 1,
        active: true,
    }
}

/// An active deployment resolves to its attester, and a second lookup inside `cache_ttl` is
/// answered from the cache — no second Outbe read.
#[tokio::test]
async fn an_active_deployment_resolves_and_is_cached() {
    let stub = StubOutbe::spawn().await;
    stub.register(PK, active());
    let reg = registry(&stub, LONG, LONG);

    assert_eq!(
        reg.lookup(&PK).await,
        Ok(EnclaveStatus::Active { attester: ATTESTER })
    );
    let after_first = stub.hits();
    assert_eq!(after_first, 3, "finalized block, getDeployment, isActive");
    assert_eq!(
        reg.lookup(&PK).await,
        Ok(EnclaveStatus::Active { attester: ATTESTER })
    );
    assert_eq!(stub.hits(), after_first, "answered from the cache");
}

/// Both views are read at the SAME finalized block, named by number — one consistent read of
/// finalized state, never the attester of one block and the status of the next.
#[tokio::test]
async fn one_lookup_is_one_finalized_block() {
    let stub = StubOutbe::spawn().await;
    stub.register(PK, active());
    let reg = registry(&stub, LONG, LONG);
    reg.lookup(&PK).await.expect("resolves");

    let calls = stub.chain.lock().unwrap().calls.clone();
    assert_eq!(calls[0].0, "eth_getBlockByNumber");
    assert_eq!(
        calls[0].1, None,
        "the block is asked for by tag (params[0])"
    );
    for (method, block) in &calls[1..] {
        assert_eq!(method, "eth_call");
        assert_eq!(
            block.as_deref(),
            Some("0x64"),
            "pinned to finalized block 100"
        );
    }
}

/// A registered deployment that `isActive` disowns resolves as inactive, with its attester.
#[tokio::test]
async fn an_inactive_deployment_resolves_as_inactive() {
    let stub = StubOutbe::spawn().await;
    stub.register(
        PK,
        Deployment {
            status: 2,
            active: false,
            ..active()
        },
    );
    let reg = registry(&stub, LONG, LONG);
    assert_eq!(
        reg.lookup(&PK).await,
        Ok(EnclaveStatus::Inactive { attester: ATTESTER })
    );
}

/// No record ⇒ unknown, without an `isActive` read — and never cached, so a deployment
/// registered a moment later is admitted on the very next lookup.
#[tokio::test]
async fn an_unknown_key_is_never_cached() {
    let stub = StubOutbe::spawn().await;
    let reg = registry(&stub, LONG, LONG);

    assert_eq!(reg.lookup(&PK).await, Ok(EnclaveStatus::Unknown));
    assert_eq!(
        stub.hits(),
        2,
        "finalized block, getDeployment — no isActive"
    );

    stub.register(PK, active());
    assert_eq!(
        reg.lookup(&PK).await,
        Ok(EnclaveStatus::Active { attester: ATTESTER }),
        "the fresh registration is visible at once"
    );
}

/// A revocation is visible once the cached answer is older than `cache_ttl`.
#[tokio::test]
async fn a_revocation_lands_after_the_cache_ttl() {
    let stub = StubOutbe::spawn().await;
    stub.register(PK, active());
    let reg = registry(&stub, Duration::from_millis(50), LONG);
    assert!(matches!(
        reg.lookup(&PK).await,
        Ok(EnclaveStatus::Active { .. })
    ));

    stub.revoke(&PK);
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(reg.lookup(&PK).await, Ok(EnclaveStatus::Unknown));
}

/// Outbe down: a cached answer is served while younger than `max_stale`, and past it the answer
/// is unavailable — never a guess, never a denial.
#[tokio::test]
async fn an_outage_serves_the_cache_until_max_stale_then_is_unavailable() {
    let stub = StubOutbe::spawn().await;
    stub.register(PK, active());
    let reg = registry(&stub, Duration::from_millis(20), Duration::from_millis(300));
    assert!(matches!(
        reg.lookup(&PK).await,
        Ok(EnclaveStatus::Active { .. })
    ));

    stub.set_down(true);
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        reg.lookup(&PK).await,
        Ok(EnclaveStatus::Active { attester: ATTESTER }),
        "past cache_ttl, inside max_stale: the cached read"
    );

    tokio::time::sleep(Duration::from_millis(300)).await;
    let err = reg.lookup(&PK).await.expect_err("too old to serve");
    assert!(err.0.contains("cannot be read"), "{err}");

    // An unknown key with Outbe down has no cached answer at all.
    let err = reg.lookup(&[0xE2; 32]).await.expect_err("nothing to serve");
    assert!(err.0.contains("503"), "{err}");

    // Outbe back: answers resume.
    stub.set_down(false);
    assert!(matches!(
        reg.lookup(&PK).await,
        Ok(EnclaveStatus::Active { .. })
    ));
}

/// The boot probe proves the whole path: the node answers, has a finalized block, and the
/// configured address answers as the contract.
#[tokio::test]
async fn the_boot_probe_needs_a_node_and_a_contract() {
    let stub = StubOutbe::spawn().await;
    stub.register(PK, active());
    let reg = registry(&stub, LONG, LONG);
    let probe = reg
        .wait_until_reachable(Duration::from_secs(2))
        .await
        .expect("reachable");
    assert_eq!(probe.finalized_height, 100);
    assert_eq!(probe.enclave_count, 1);

    // An address with no contract answers `0x` — refused, not read as zero registrations.
    stub.chain.lock().unwrap().no_code = true;
    let err = reg.probe().await.expect_err("no contract");
    assert!(err.to_string().contains("enclaveCount"), "{err}");
    stub.chain.lock().unwrap().no_code = false;

    // A node that never answers: the wait gives up at its deadline with the last error.
    stub.set_down(true);
    let err = reg
        .wait_until_reachable(Duration::from_millis(200))
        .await
        .expect_err("unreachable");
    assert!(err.to_string().contains("503"), "{err}");
}
