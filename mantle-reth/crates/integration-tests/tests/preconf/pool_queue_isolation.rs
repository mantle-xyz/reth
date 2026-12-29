//! A saturated pool validation queue must not delay preconf admission.
//!
//! The pool validates every `eth_sendRawTransaction` through a
//! `TransactionValidationTaskExecutor`: a sender lock in front of a capacity-1
//! channel served by a fixed set of workers. If preconf admission validated
//! through the *same* executor, a busy pool queue would make a preconfirmation
//! wait until its deadline passed and return `Timeout`.
//!
//! How the test saturates the queue: it takes the pool executor's sender lock
//! itself and holds it. That is the state a busy queue is in — one
//! caller holds the lock while it waits for channel capacity, everyone else
//! waits for the lock — reached without depending on how fast this machine
//! validates a large transaction or how many validation workers the node runs.
//! Replaying real load would make the outcome a race between validation
//! cost and the preconf deadline; holding the lock makes "the pool queue is
//! busy for longer than the deadline" true by construction.
//!
//! Before the fix this test sees `Timeout` (admission queues behind the held
//! lock); with admission on its own queue it sees `Success`.

use super::helpers::{PreconfCfgBuilder, send_normal, send_preconf};
use crate::launch_preconf_node;
use alloy_network::eip2718::Encodable2718;
use alloy_primitives::{Address, U256};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use alloy_signer_local::PrivateKeySigner;
use mantle_reth_rpc_ext::PreconfStatus;
use reth_e2e_test_utils::{transaction::TransactionTestContext, wallet::Wallet};
use std::time::{Duration, Instant};

const RECIPIENT: &str = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8";

/// The preconf deadline. Long enough that a healthy admission + apply never
/// gets near it on a loaded CI machine; the pool queue stays blocked for the
/// whole of it.
const PRECONF_TIMEOUT_MS: u64 = 2_000;

async fn signed_transfer(
    chain_id: u64,
    signer: PrivateKeySigner,
    nonce: u64,
) -> alloy_primitives::Bytes {
    let request = TransactionRequest {
        chain_id: Some(chain_id),
        nonce: Some(nonce),
        to: Some(RECIPIENT.parse::<Address>().unwrap().into()),
        gas: Some(21_000),
        max_fee_per_gas: Some(20e9 as u128),
        max_priority_fee_per_gas: Some(20e9 as u128),
        value: Some(U256::from(1u64)),
        input: TransactionInput::default(),
        ..Default::default()
    };
    TransactionTestContext::sign_tx(signer, request).await.encoded_2718().into()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn preconf_admission_does_not_queue_behind_a_saturated_pool() {
    let recipient: Address = RECIPIENT.parse().unwrap();
    let preconf_sender = Wallet::default().with_chain_id(1).inner.address();
    let cfg = PreconfCfgBuilder::new()
        .whitelist_from(preconf_sender)
        .whitelist_to(recipient)
        .preconf_timeout_ms(PRECONF_TIMEOUT_MS)
        .build();

    let (mut node, http, wallet, chain_id) = launch_preconf_node!(cfg).await;

    // Saturate the pool's validation queue: hold its sender lock, so every
    // pool validation from here on waits.
    let pool_queue = node.inner.pool.validator().to_validation_task.clone();
    let pool_queue_guard = pool_queue.lock().await;

    // Show the saturation is real: a plain transaction from another account
    // cannot get through the pool while the guard is held.
    let public_signer = Wallet::new(2).with_chain_id(chain_id).wallet_gen().remove(1);
    let public_tx = signed_transfer(chain_id, public_signer, 0).await;
    let http_public = http.clone();
    let mut public_task = tokio::spawn(async move { send_normal(&http_public, public_tx).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(200), &mut public_task).await.is_err(),
        "the pool's queue is held, so a plain transaction must not get through yet",
    );

    // A payload job must be running for the preconf to be applied.
    let attrs = node.payload.next_attributes();
    let fcu_state = node.current_forkchoice_state().expect("forkchoice state");
    node.inner
        .add_ons_handle
        .beacon_engine_handle
        .fork_choice_updated(fcu_state, Some(attrs))
        .await
        .expect("FCU must succeed")
        .payload_id
        .expect("payload_id present");

    let raw_tx = signed_transfer(chain_id, wallet.inner.clone(), 0).await;
    let start = Instant::now();
    // Outer bound: if admission ever stops honouring its deadline while the
    // pool is blocked, fail here instead of hanging the suite.
    let event = tokio::time::timeout(
        Duration::from_millis(PRECONF_TIMEOUT_MS * 3),
        send_preconf(&http, raw_tx),
    )
    .await
    .expect("preconf RPC must return while the pool queue is saturated")
    .expect("preconf RPC must not error");
    let elapsed = start.elapsed();

    assert!(
        matches!(event.status, PreconfStatus::Success),
        "preconf must succeed while the pool's validation queue is saturated; got {:?} \
         (reason={:?}) after {elapsed:?} — is admission sharing the pool's queue again?",
        event.status,
        event.reason,
    );
    assert!(
        elapsed < Duration::from_millis(PRECONF_TIMEOUT_MS / 2),
        "preconf took {elapsed:?}, too close to its {PRECONF_TIMEOUT_MS}ms deadline",
    );

    // Release the pool: the plain transaction queued behind the guard now goes
    // through, so the guard blocked the pool and nothing else.
    drop(pool_queue_guard);
    tokio::time::timeout(Duration::from_secs(10), public_task)
        .await
        .expect("plain transaction must be accepted once the pool queue is released")
        .expect("task must not panic")
        .expect("plain transaction must be accepted");
}
