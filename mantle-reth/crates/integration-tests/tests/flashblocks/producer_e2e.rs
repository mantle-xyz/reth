//! `producer_e2e`: a real node, slicing a real block, seen by a real
//! subscriber.
//!
//! Everything below this point in the stack has unit tests; none of them
//! execute the slice path, because the payload builder only slices when the
//! node wiring hands it a publisher. This is the first test that does.

use std::time::Duration;

use alloy_network::eip2718::Encodable2718;
use alloy_primitives::{Address, B256, Bytes, TxKind, address, keccak256};
use alloy_rpc_types_eth::{TransactionInput, TransactionRequest};
use futures_util::StreamExt;
use jsonrpsee::core::client::ClientT;
use mantle_reth_flashblocks_types::MantleFlashblockPayload;
use mantle_reth_preconf::flashblocks::FlashblockProducerConfig;
use op_alloy_consensus::DEPOSIT_TX_TYPE_ID;
use reth_e2e_test_utils::{transaction::TransactionTestContext, wallet::Wallet};
use reth_provider::BlockNumReader;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async, tungstenite::Message};

use crate::helpers::{PreconfCfgBuilder, mantle_chain_spec_with_predeploys_for, send_preconf};

type Subscriber = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;

const RECIPIENT: Address = address!("70997970C51812dc3A010C7d01b50e0d17dc79C8");

/// Slice twice as fast as production so one block produces several of them
/// inside a test's patience, and let the OS pick the port so concurrent tests
/// never collide. Everything else is the shipped default — notably the leeway,
/// which these tests have no reason to move.
fn flashblocks_cfg() -> FlashblockProducerConfig {
    FlashblockProducerConfig {
        addr: std::net::Ipv4Addr::LOCALHOST.into(),
        port: 0,
        block_time: Duration::from_millis(100),
        ..Default::default()
    }
}

async fn signed_transfer(wallet: &Wallet, chain_id: u64, nonce: u64) -> Bytes {
    let request = TransactionRequest {
        chain_id: Some(chain_id),
        nonce: Some(nonce),
        to: Some(TxKind::Call(RECIPIENT)),
        gas: Some(21_000),
        max_fee_per_gas: Some(20e9 as u128),
        max_priority_fee_per_gas: Some(20e9 as u128),
        input: TransactionInput::default(),
        ..Default::default()
    };
    TransactionTestContext::sign_tx(wallet.inner.clone(), request).await.encoded_2718().into()
}

async fn subscribe(addr: std::net::SocketAddr) -> Subscriber {
    subscribe_at(format!("ws://{addr}")).await
}

/// [`subscribe`] with the full URL, so a resume position can be carried.
async fn subscribe_at(url: String) -> Subscriber {
    let (stream, _) = connect_async(url).await.expect("subscriber connects to the publisher");
    stream
}

/// Where a slice sits in the stream.
fn position_of(slice: &MantleFlashblockPayload) -> (u64, u64) {
    (slice.metadata.block_number, slice.index)
}

/// Drain whatever the publisher has sent within `window`.
///
/// Bounded by time rather than by count: how many slices a block produces is
/// what these tests measure, so demanding a fixed number up front would either
/// hang or bake in the answer.
async fn drain(subscriber: &mut Subscriber, window: Duration) -> Vec<MantleFlashblockPayload> {
    let mut slices = Vec::new();
    let deadline = tokio::time::Instant::now() + window;
    while let Ok(Some(Ok(message))) = tokio::time::timeout_at(deadline, subscriber.next()).await {
        if let Message::Text(text) = message {
            slices.push(
                serde_json::from_str::<MantleFlashblockPayload>(&text)
                    .expect("the publisher emits decodable slices"),
            );
        }
    }
    slices
}

/// Drive one block the way every preconf suite does: hand-rolled FCU, a pause
/// long enough for the build loop to tick, then resolve.
///
/// `advance_block()` is not usable here — it waits on an event pair the preconf
/// payload builder does not drive, and times out.
macro_rules! build_one_block {
    ($node:expr, $pause:expr) => {{
        let attrs = $node.payload.next_attributes();
        let fcu_state = $node.current_forkchoice_state().expect("forkchoice state");
        let payload_id = $node
            .inner
            .add_ons_handle
            .beacon_engine_handle
            .fork_choice_updated(fcu_state, Some(attrs))
            .await
            .expect("FCU must succeed")
            .payload_id
            .expect("payload_id present");

        // The build loop is slicing throughout this window.
        tokio::time::sleep($pause).await;

        $node
            .inner
            .payload_builder_handle
            // `PreconfPayloadJob::resolve_kind` ignores the kind: it signals
            // cancel and waits for the build task either way. Passing the
            // default keeps this in step with the preconf suites.
            .resolve_kind(payload_id, reth_node_api::PayloadKind::Earliest)
            .await
            .expect("resolve_kind")
            .expect("payload build")
    }};
}

/// Send one transaction, hold a block open for six tick intervals, and collect
/// what the subscriber saw.
async fn one_sliced_block(
    pause: Duration,
) -> (Vec<MantleFlashblockPayload>, u64, reth_optimism_node::OpBuiltPayload) {
    // Not `all_preconfs`: that marks every transaction preconf-eligible, and
    // the pool arm skips those on purpose. A plain pool transaction is what
    // exercises slicing.
    // The address comes from the key, not the chain id, so no id is needed
    // here — and the harness has not been launched yet to tell us one.
    let sender = Wallet::default().inner.address();
    let cfg = PreconfCfgBuilder::new().whitelist_pair(sender, RECIPIENT).build();
    let (mut node, _http, wallet, chain_id, fb_addr) =
        crate::launch_flashblocks_node!(cfg, flashblocks_cfg()).await;

    let mut subscriber = subscribe(fb_addr).await;

    let raw = signed_transfer(&wallet, chain_id, 0).await;
    node.rpc.inject_tx(raw).await.expect("inject transfer");
    // Pool validation is asynchronous; give it a moment before the build starts.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let parent = node.inner.provider.best_block_number().expect("best block number");
    let payload = build_one_block!(node, pause);
    let slices = drain(&mut subscriber, Duration::from_millis(500)).await;

    (slices, parent + 1, payload)
}

/// One block, sliced: a subscriber sees an opening slice carrying the block's
/// header fields, then more, all naming the same block and each pointing at
/// the one before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_subscriber_sees_the_block_arrive_in_slices() {
    let (slices, block_number, _payload) = one_sliced_block(Duration::from_millis(600)).await;

    assert!(!slices.is_empty(), "the block was built but no slice reached the subscriber");

    // The opening slice is index 0, and it is the only one carrying `base`.
    assert_eq!(slices[0].index, 0, "the first slice a subscriber sees opens the block");
    assert!(slices[0].base.is_some(), "the opening slice carries the block-level fields");
    assert!(
        slices[1..].iter().all(|slice| slice.base.is_none()),
        "later slices would only repeat what the subscriber already has",
    );

    // Every slice names the same block, and it is the one being built.
    assert!(
        slices.iter().all(|slice| slice.metadata.block_number == block_number),
        "every slice of one block names that block; got {:?}",
        slices.iter().map(|slice| slice.metadata.block_number).collect::<Vec<_>>(),
    );

    // Indices run consecutively from zero — a subscriber counts on that to know
    // it has missed nothing.
    let indices: Vec<u64> = slices.iter().map(|slice| slice.index).collect();
    assert_eq!(
        indices,
        (0..slices.len() as u64).collect::<Vec<_>>(),
        "slice indices run consecutively from zero",
    );

    // Each slice points at its predecessor, so a gap is detectable.
    for pair in slices.windows(2) {
        let (previous, current) = (&pair[0], &pair[1]);
        assert_eq!(
            current.metadata.prev_flashblock_id.block_number, previous.metadata.block_number,
            "a slice points at the block its predecessor belonged to",
        );
        assert_eq!(
            current.metadata.prev_flashblock_id.index, previous.index,
            "a slice points at the index of its predecessor",
        );
    }

    // Nothing was published before this producer started, so the very first
    // slice it ever sent has no predecessor to name.
    assert!(
        slices[0].metadata.prev_flashblock_id.is_no_prev(),
        "the first slice of a freshly started producer points at no predecessor",
    );
}

/// Each slice names the content hash of the one before it, across a block
/// boundary too: the next block's opening slice names the closing slice of the
/// block this node sealed. A node's very first slice names nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slices_name_the_content_hash_of_their_predecessor_across_blocks() {
    let sender = Wallet::default().inner.address();
    let cfg = PreconfCfgBuilder::new().whitelist_pair(sender, RECIPIENT).build();
    let (mut node, _http, _wallet, _chain_id, fb_addr) =
        crate::launch_flashblocks_node!(cfg, flashblocks_cfg()).await;
    let mut subscriber = subscribe(fb_addr).await;

    let first_number = node.inner.provider.best_block_number().expect("best block number") + 1;
    let first = build_one_block!(node, Duration::from_millis(600));
    crate::canonize_built!(node, first);
    let _second = build_one_block!(node, Duration::from_millis(600));

    let slices = drain(&mut subscriber, Duration::from_millis(500)).await;
    let of_block = |number: u64| -> Vec<&MantleFlashblockPayload> {
        slices.iter().filter(|slice| slice.metadata.block_number == number).collect()
    };
    let (one, two) = (of_block(first_number), of_block(first_number + 1));
    assert!(one.len() >= 2 && two.len() >= 2, "premise: both blocks are sliced");

    assert!(one[0].metadata.prev_flashblock_id.is_no_prev(), "a fresh producer names no slice");
    assert_eq!(one[0].metadata.prev_flashblock_hash, B256::ZERO, "and no hash");

    for block in [&one, &two] {
        for pair in block.windows(2) {
            assert_eq!(
                pair[1].metadata.prev_flashblock_hash, pair[0].diff.block_hash,
                "a slice names the content hash of the slice before it",
            );
        }
    }

    let closing = one.last().expect("block one has slices");
    assert_eq!(
        two[0].metadata.prev_flashblock_id,
        mantle_reth_flashblocks_types::FlashblockId {
            block_number: first_number,
            index: closing.index
        },
        "the next block's opening slice names the closing slice of the block before",
    );
    assert_eq!(
        two[0].metadata.prev_flashblock_hash, closing.diff.block_hash,
        "and its content hash",
    );
}

/// The ticker fires on its own schedule, so a block held open long enough
/// arrives as more than an opening and a closing slice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn holding_a_block_open_produces_a_slice_per_tick() {
    let (slices, _block_number, _payload) = one_sliced_block(Duration::from_millis(600)).await;

    assert!(
        slices.len() >= 4,
        "six tick intervals should yield more than an opening and a closing slice, got {}",
        slices.len(),
    );
}

/// While the work at a slice boundary runs, the build loop polls neither the
/// preconf queue nor cancellation, so it is timed as a whole and in its pool
/// steps.
///
/// Reads the process-wide recorder the node installs, which prefixes every
/// name with `reth_`. Other tests in this binary only add observations, so
/// "at least one" holds whatever runs alongside; no other code emits these
/// names.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slice_boundaries_are_timed() {
    one_sliced_block(Duration::from_millis(600)).await;

    let rendered = reth_node_metrics::recorder::install_prometheus_recorder().handle().render();
    for histogram in [
        "reth_flashblocks_slice_boundary_duration_ms",
        "reth_flashblocks_best_txs_refresh_duration_ms",
        "reth_flashblocks_pool_maintenance_duration_ms",
    ] {
        let count = rendered
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{histogram}_count ")))
            .and_then(|count| count.parse::<u64>().ok());
        assert!(
            count.is_some_and(|count| count > 0),
            "{histogram} must have observations after a sliced block:\n{rendered}",
        );
    }
}

/// The invariant the whole producer rests on: the transactions a subscriber
/// has been shown, concatenated in order, are a prefix of the block that gets
/// sealed. Anything else means a consumer displayed something that never
/// landed.
///
/// A **strict** prefix is allowed and expected. Every build ends by being
/// cancelled, so nothing is published after the last tick that completed
/// before the payload was resolved — up to one interval of the block's tail
/// reaches subscribers only when the block does. Asserting equality here would
/// be asserting a timing coincidence: it holds only while every transaction
/// happens to land before that last tick.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn published_slices_are_a_prefix_of_the_sealed_block() {
    let (slices, _block_number, payload) = one_sliced_block(Duration::from_millis(600)).await;

    let published: Vec<Bytes> =
        slices.iter().flat_map(|slice| slice.diff.transactions.iter().cloned()).collect();
    let sealed: Vec<Bytes> =
        payload.block().body().transactions().map(|tx| Bytes::from(tx.encoded_2718())).collect();

    assert!(
        !published.is_empty(),
        "the block carried transactions but the subscriber was shown none",
    );
    assert!(
        published.len() <= sealed.len(),
        "subscribers were shown {} transactions but the block sealed only {}",
        published.len(),
        sealed.len(),
    );
    assert_eq!(
        published,
        sealed[..published.len()],
        "what subscribers were shown is not a prefix of what was sealed",
    );
}

/// A tick interval wide enough to place work in the tail without racing.
///
/// Mid-build arrivals are only picked up when the pool iterator is rebuilt,
/// which happens on a tick — so the tail cannot be reached by silencing the
/// ticker: with no tick they never execute and there is nothing to miss. What
/// is needed is one tick to pick them up and a long gap before the next, which
/// a second makes hundreds of milliseconds wide rather than a coin flip.
fn wide_enough_to_have_a_tail() -> FlashblockProducerConfig {
    FlashblockProducerConfig {
        block_time: Duration::from_secs(1),
        // Tail tests are about the gap between the last tick and the seal, not
        // about snapshot timing. This window holds one boundary, so any lead
        // would spend it waiting and nothing would reach the block.
        best_tx_lead_slices: 0,
        ..flashblocks_cfg()
    }
}

/// Open a block, inject five transactions into it, and wait until they have
/// executed but no further tick has carried them. Returns the payload id.
///
/// Injecting after the block opens is what puts them past the opening slice;
/// the wait is past the tick that lets them execute and well before the next.
macro_rules! open_a_block_with_a_tail {
    ($node:expr, $wallet:expr, $chain_id:expr) => {{
        let attrs = $node.payload.next_attributes();
        let fcu_state = $node.current_forkchoice_state().expect("forkchoice state");
        let payload_id = $node
            .inner
            .add_ons_handle
            .beacon_engine_handle
            .fork_choice_updated(fcu_state, Some(attrs))
            .await
            .expect("FCU must succeed")
            .payload_id
            .expect("payload_id present");

        for nonce in 0..5u64 {
            let raw = signed_transfer(&$wallet, $chain_id, nonce).await;
            $node.rpc.inject_tx(raw).await.expect("inject");
        }
        // One tick's worth plus enough for the pool arm to drain them, and no
        // more: the rest of that second is the tail. Under a loaded machine the
        // margin on both sides is what keeps this from measuring the wrong
        // window, so it is stated rather than tuned.
        tokio::time::sleep(Duration::from_millis(1_200)).await;

        payload_id
    }};
}

/// Transactions that arrive after the last tick still reach subscribers.
///
/// The build loop has no end of its own — it runs until `getPayload` cancels it
/// — so whatever executes between the final tick and that cancel would be in
/// the sealed block and in no slice. The reference implementation has no such
/// window: its loop stops once the budgeted count is reached, so everything is
/// out by the time it finalizes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transactions_arriving_after_the_last_tick_still_reach_subscribers() {
    let cfg = PreconfCfgBuilder::new().build();
    let (mut node, _http, wallet, chain_id, fb_addr) =
        crate::launch_flashblocks_node!(cfg, wide_enough_to_have_a_tail()).await;
    let mut subscriber = subscribe(fb_addr).await;

    let payload_id = open_a_block_with_a_tail!(node, wallet, chain_id);

    let payload = node
        .inner
        .payload_builder_handle
        .resolve_kind(payload_id, reth_node_api::PayloadKind::Earliest)
        .await
        .expect("resolve_kind")
        .expect("payload build");

    let published: Vec<B256> = drain(&mut subscriber, Duration::from_millis(300))
        .await
        .iter()
        .flat_map(|slice| slice.diff.transactions.iter())
        .map(keccak256)
        .collect();
    let sealed: Vec<B256> = payload
        .block()
        .body()
        .transactions()
        .map(|tx| keccak256(Bytes::from(tx.encoded_2718())))
        .collect();

    // The premise: with nothing in the tail there would be nothing to miss, and
    // the assertion below would hold for the wrong reason.
    assert_eq!(sealed.len(), 5, "the block was supposed to carry all five");
    assert_eq!(
        published,
        sealed,
        "subscribers saw {} of the block's {} transactions; the tail never went out",
        published.len(),
        sealed.len(),
    );
}

/// A build nobody asked for publishes no closing slice.
///
/// The closing slice is published because the payload was resolved and is
/// therefore on its way to the chain. A build thrown away hands its
/// transactions back to the pool instead, so announcing them would name a block
/// that will never exist.
///
/// Counts slices, not transactions: an ordinary tick publishes the same
/// transactions quite legitimately while the build is live, so their presence
/// says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_abandoned_build_publishes_no_closing_slice() {
    let cfg = PreconfCfgBuilder::new().build();
    let (mut node, _http, wallet, chain_id, fb_addr) =
        crate::launch_flashblocks_node!(cfg, wide_enough_to_have_a_tail()).await;
    let mut subscriber = subscribe(fb_addr).await;

    let _ = open_a_block_with_a_tail!(node, wallet, chain_id);

    // What ticks published while the build was live is legitimate; only what
    // comes after it is thrown away is at issue. The payload id separates
    // them — the replacement build has its own and may publish these again.
    let abandoned_payload = drain(&mut subscriber, Duration::from_millis(200))
        .await
        .last()
        .map(|slice| slice.payload_id)
        .expect("the live build published at least the opening slice");

    // A second job on the same parent throws the first away without ever
    // asking for its payload.
    let next = node.payload.next_attributes();
    let fcu_state = node.current_forkchoice_state().expect("forkchoice state");
    node.inner
        .add_ons_handle
        .beacon_engine_handle
        .fork_choice_updated(fcu_state, Some(next))
        .await
        .expect("second FCU must succeed");

    // Generous: the abandoned build is mid-`await` when the second FCU lands,
    // so a leaked slice arrives only once it unwinds — too short a window and
    // this passes by not having looked yet.
    let leaked: Vec<u64> = drain(&mut subscriber, Duration::from_millis(1_500))
        .await
        .iter()
        .filter(|slice| slice.payload_id == abandoned_payload)
        .map(|slice| slice.index)
        .collect();

    assert!(
        leaked.is_empty(),
        "the build was thrown away, but it published slice(s) {leaked:?} afterwards",
    );
}

/// Slices have to keep coming while the pool arm has work.
///
/// That arm is level-triggered — `ready(())` guarded only by headroom — so it
/// is ready again the instant it finishes a transaction. `--preconf.all` makes
/// every pool transaction preconf-eligible, which the arm skips and then
/// immediately retries, so it is the configuration under which the arm is
/// readiest and the ticker is likeliest to be starved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ticks_keep_coming_while_the_pool_arm_has_work() {
    let cfg = PreconfCfgBuilder::new().all_preconfs().build();
    let (mut node, _http, wallet, chain_id, fb_addr) =
        crate::launch_flashblocks_node!(cfg, flashblocks_cfg()).await;

    let mut subscriber = subscribe(fb_addr).await;

    // Several senders so the pool always has a candidate to offer.
    for nonce in 0..3u64 {
        let raw = signed_transfer(&wallet, chain_id, nonce).await;
        let _ = node.rpc.inject_tx(raw).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;

    let _payload = build_one_block!(node, Duration::from_millis(600));
    let slices = drain(&mut subscriber, Duration::from_millis(500)).await;

    assert!(
        slices.len() >= 4,
        "the ticker was starved by the pool arm: six tick intervals produced {} slices",
        slices.len(),
    );
}

/// A derivation build must publish nothing.
///
/// `no_tx_pool=true` means the block has to reproduce exactly what every other
/// node derives from L1 data. A subscriber watching a block being replayed
/// rather than built has nothing to gain from seeing it in pieces, and the
/// slices would describe a block the network already has.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_derivation_build_publishes_nothing() {
    let sender = Wallet::default().inner.address();
    let cfg = PreconfCfgBuilder::new().whitelist_pair(sender, RECIPIENT).build();
    let (mut node, _http, wallet, chain_id, fb_addr) =
        crate::launch_flashblocks_node!(cfg, flashblocks_cfg()).await;

    let mut subscriber = subscribe(fb_addr).await;

    let raw = signed_transfer(&wallet, chain_id, 0).await;
    node.rpc.inject_tx(raw).await.expect("inject transfer");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let mut attrs = node.payload.next_attributes();
    attrs.0.no_tx_pool = Some(true);
    let fcu_state = node.current_forkchoice_state().expect("forkchoice state");
    let payload_id = node
        .inner
        .add_ons_handle
        .beacon_engine_handle
        .fork_choice_updated(fcu_state, Some(attrs))
        .await
        .expect("FCU must succeed")
        .payload_id
        .expect("payload_id present");

    // Long enough that several ticks would have fired on a normal build.
    tokio::time::sleep(Duration::from_millis(600)).await;
    let _payload = node
        .inner
        .payload_builder_handle
        .resolve_kind(payload_id, reth_node_api::PayloadKind::Earliest)
        .await
        .expect("resolve_kind")
        .expect("payload build");

    let slices = drain(&mut subscriber, Duration::from_millis(500)).await;

    assert!(
        slices.is_empty(),
        "a derivation build published {} slices; it must publish none",
        slices.len(),
    );

    // Same node, same subscriber, an ordinary build: this one has to publish,
    // or the silence above says nothing about derivation.
    let _payload = build_one_block!(node, Duration::from_millis(600));
    let slices = drain(&mut subscriber, Duration::from_millis(500)).await;
    assert!(
        !slices.is_empty(),
        "an ordinary build on the same node published nothing, so the derivation build's \
         silence was never evidence",
    );
}

/// The opening slice goes out before any pool or preconf transaction has been
/// applied, so it carries only what is fixed for the block regardless of what
/// else lands.
///
/// This is what publishing it *before* the carryover preamble buys: with the
/// order the other way round, replayed commitments would be folded into it.
/// Only the pool half is covered here — a journal-restored commitment would
/// need the restart fixture the preconf suite uses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_opening_slice_predates_every_pool_transaction() {
    let (slices, _block_number, payload) = one_sliced_block(Duration::from_millis(600)).await;

    let sealed: Vec<Bytes> =
        payload.block().body().transactions().map(|tx| Bytes::from(tx.encoded_2718())).collect();
    let pool_transactions: Vec<&Bytes> = sealed
        .iter()
        .filter(|raw| raw.first().is_some_and(|tag| *tag != DEPOSIT_TX_TYPE_ID))
        .collect();

    assert!(
        !pool_transactions.is_empty(),
        "the block carried no pool transaction, so this proves nothing",
    );
    for raw in pool_transactions {
        assert!(
            !slices[0].diff.transactions.contains(raw),
            "the opening slice carries a transaction the pool arm applied after it",
        );
    }
}

/// Nothing goes out once the payload has been resolved.
///
/// A subscriber told about a slice after the block was handed to the consensus
/// layer has no way to unsee it, and by then the producer has no say in what
/// that block contains.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_slice_is_published_after_the_payload_is_resolved() {
    let sender = Wallet::default().inner.address();
    let cfg = PreconfCfgBuilder::new().whitelist_pair(sender, RECIPIENT).build();
    let (mut node, _http, wallet, chain_id, fb_addr) =
        crate::launch_flashblocks_node!(cfg, flashblocks_cfg()).await;

    let mut subscriber = subscribe(fb_addr).await;

    let raw = signed_transfer(&wallet, chain_id, 0).await;
    node.rpc.inject_tx(raw).await.expect("inject transfer");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let _payload = build_one_block!(node, Duration::from_millis(600));

    // Everything published while the block was open.
    let during = drain(&mut subscriber, Duration::from_millis(500)).await;
    assert!(!during.is_empty(), "the block was built but nothing was published");

    // And nothing after. Several tick intervals' worth of waiting, so a slice
    // that leaked past the guard would have arrived.
    let after = drain(&mut subscriber, Duration::from_millis(500)).await;

    assert!(
        after.is_empty(),
        "{} slices were published after the payload was resolved: {:?}",
        after.len(),
        after.iter().map(|slice| slice.index).collect::<Vec<_>>(),
    );
}

/// Slicing changes what subscribers see, not what this node answers.
///
/// The producer's own `eth_*` surface is deliberately untouched: `pending`
/// still means what it meant before flashblocks existed. A consumer that wants
/// the slice view subscribes to the stream; wiring slices into the sequencer's
/// own RPC would give two different answers to the same question depending on
/// which node you asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_producers_own_rpc_does_not_answer_from_slices() {
    let sender = Wallet::default().inner.address();
    let cfg = PreconfCfgBuilder::new().whitelist_pair(sender, RECIPIENT).build();
    let (mut node, http, wallet, chain_id, fb_addr) =
        crate::launch_flashblocks_node!(cfg, flashblocks_cfg()).await;

    let mut subscriber = subscribe(fb_addr).await;

    let raw = signed_transfer(&wallet, chain_id, 0).await;
    let injected = node.rpc.inject_tx(raw).await.expect("inject transfer");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let attrs = node.payload.next_attributes();
    let fcu_state = node.current_forkchoice_state().expect("forkchoice state");
    let payload_id = node
        .inner
        .add_ons_handle
        .beacon_engine_handle
        .fork_choice_updated(fcu_state, Some(attrs))
        .await
        .expect("FCU must succeed")
        .payload_id
        .expect("payload_id present");

    // Mid-build: several ticks have fired, so the transaction is in a slice
    // the subscriber has already been shown.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let receipt: Option<serde_json::Value> = http
        .request("eth_getTransactionReceipt", vec![format!("{injected:#x}")])
        .await
        .expect("receipt query answers");

    let _payload = node
        .inner
        .payload_builder_handle
        .resolve_kind(payload_id, reth_node_api::PayloadKind::Earliest)
        .await
        .expect("resolve_kind")
        .expect("payload build");

    let slices = drain(&mut subscriber, Duration::from_millis(500)).await;
    let published: Vec<Bytes> =
        slices.iter().flat_map(|slice| slice.diff.transactions.iter().cloned()).collect();

    assert!(!published.is_empty(), "the transaction never reached a slice, so this proves nothing",);
    assert!(
        receipt.is_none(),
        "the node answered with a receipt for a transaction that was only in a slice: {receipt:?}",
    );
}

/// `gas_used` on a slice is the block's running total, not the slice's own.
///
/// A consumer reads it straight into the header field it is reconstructing, so
/// it has to be non-decreasing across the sequence and has to land on the
/// sealed block's figure. Sending per-slice deltas instead would make every
/// consumer sum them itself, and any missed slice would corrupt the total
/// silently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gas_used_accumulates_across_slices_and_lands_on_the_block() {
    let (slices, _block_number, payload) = one_sliced_block(Duration::from_millis(600)).await;

    let reported: Vec<u64> = slices.iter().map(|slice| slice.diff.gas_used).collect();
    assert!(
        reported.windows(2).all(|pair| pair[0] <= pair[1]),
        "gas_used went backwards across slices: {reported:?}",
    );

    let block_gas_limit = payload.block().header().gas_limit;
    assert!(
        reported.iter().all(|used| *used <= block_gas_limit),
        "a slice reported more gas than the block allows ({block_gas_limit}): {reported:?}",
    );

    // The last slice a subscriber saw is a prefix of the block, so its total is
    // at most the block's — and equal when nothing executed after that tick.
    let sealed_gas = payload.block().header().gas_used;
    assert!(
        reported.last().is_some_and(|last| *last <= sealed_gas),
        "the final slice reported more gas than the sealed block used ({sealed_gas}): {reported:?}",
    );
}

/// Opens a block, injects one transaction *after* the build has started, and
/// reports whether it reached the sealed block.
///
/// Injecting mid-build is the point: the build-start snapshot is already taken,
/// so the only way in is a boundary refresh — what the lead holds back.
async fn a_mid_build_transaction_lands(lead: u64) -> bool {
    let sender = Wallet::default().inner.address();
    let cfg = PreconfCfgBuilder::new().whitelist_pair(sender, RECIPIENT).build();
    let fb = FlashblockProducerConfig { best_tx_lead_slices: lead, ..flashblocks_cfg() };
    let (mut node, _http, wallet, chain_id, _fb_addr) =
        crate::launch_flashblocks_node!(cfg, fb).await;

    let raw = signed_transfer(&wallet, chain_id, 0).await;
    let tx_hash = keccak256(&raw);

    let attrs = node.payload.next_attributes();
    let fcu_state = node.current_forkchoice_state().expect("forkchoice state");
    let payload_id = node
        .inner
        .add_ons_handle
        .beacon_engine_handle
        .fork_choice_updated(fcu_state, Some(attrs))
        .await
        .expect("FCU must succeed")
        .payload_id
        .expect("payload_id present");

    // The build is already running. Let it tick once, then inject.
    tokio::time::sleep(Duration::from_millis(150)).await;
    node.rpc.inject_tx(raw).await.expect("inject transfer");

    // Six more tick intervals for a refreshed snapshot to pick it up.
    tokio::time::sleep(Duration::from_millis(600)).await;

    let payload = node
        .inner
        .payload_builder_handle
        .resolve_kind(payload_id, reth_node_api::PayloadKind::Earliest)
        .await
        .expect("resolve_kind")
        .expect("payload build");

    payload
        .block()
        .body()
        .transactions()
        .any(|tx| keccak256(Bytes::from(tx.encoded_2718())) == tx_hash)
}

/// Control for the test below. If this ever fails, the next one proves nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_mid_build_transaction_lands_when_there_is_no_lead() {
    assert!(
        a_mid_build_transaction_lands(0).await,
        "a refreshed snapshot should pick up a transaction injected mid-build"
    );
}

/// A lead set past the block's boundaries means no refresh ever matures — only
/// true if the build loop routes its snapshots through the lead.
#[tokio::test(flavor = "multi_thread")]
async fn a_lead_keeps_a_mid_build_transaction_out_of_the_block() {
    assert!(
        !a_mid_build_transaction_lands(10).await,
        "the snapshot that would carry it is still waiting out its lead"
    );
}

/// The closing slice reports the header the chain seals: `receipts_root` and
/// `logs_bloom` are the sealed block's, not a running estimate.
///
/// A consumer rebuilds the pending header from these fields, so the closing
/// slice is the one place it can learn the block's real roots. `state_root`
/// and `block_hash` are left out on purpose: the slice is sealed over an empty
/// bundle state, so neither can match, by design.
///
/// The pool transaction is a WETH `deposit()` so the block has a log, and
/// `logs_bloom` is a value rather than zero agreeing with zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_closing_slice_carries_the_sealed_blocks_receipts_root_and_logs_bloom() {
    const WETH9: Address = address!("4200000000000000000000000000000000000006");
    const DEPOSIT_SELECTOR: [u8; 4] = [0xd0, 0xe3, 0x0d, 0xb0];

    let sender = Wallet::default().inner.address();
    let cfg = PreconfCfgBuilder::new().whitelist_pair(sender, RECIPIENT).build();
    let (mut node, _http, wallet, chain_id, fb_addr) = crate::launch_flashblocks_node!(
        cfg,
        mantle_chain_spec_with_predeploys_for(5000),
        flashblocks_cfg()
    )
    .await;
    let mut subscriber = subscribe(fb_addr).await;

    let request = TransactionRequest {
        chain_id: Some(chain_id),
        nonce: Some(0),
        to: Some(TxKind::Call(WETH9)),
        gas: Some(100_000),
        max_fee_per_gas: Some(20e9 as u128),
        max_priority_fee_per_gas: Some(20e9 as u128),
        value: Some(alloy_primitives::U256::from(1_000u64)),
        input: TransactionInput::new(DEPOSIT_SELECTOR.into()),
        ..Default::default()
    };
    let raw: Bytes =
        TransactionTestContext::sign_tx(wallet.inner.clone(), request).await.encoded_2718().into();
    node.rpc.inject_tx(raw).await.expect("inject deposit");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let payload = build_one_block!(node, Duration::from_millis(600));
    let slices = drain(&mut subscriber, Duration::from_millis(500)).await;
    let closing = slices.last().expect("the resolved build publishes a closing slice");

    let header = payload.block().header();
    assert!(!header.logs_bloom.is_zero(), "the deposit's log must be in the block");
    assert_eq!(
        closing.diff.receipts_root, header.receipts_root,
        "the closing slice's receipts root must be the sealed block's",
    );
    assert_eq!(
        closing.diff.logs_bloom, header.logs_bloom,
        "the closing slice's logs bloom must be the sealed block's",
    );
}

/// A preconfirmation made while the block is open reaches subscribers in a
/// later slice of that block — its receipt went out, so the stream has to
/// show it too, not just the sealed block.
///
/// Whether a transaction is in a slice is decided separately from whether it
/// is in the block: the executor seals what it ran, the slice carries what was
/// recorded for publishing. This pins the second.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_preconf_sent_mid_build_appears_in_a_later_slice() {
    let sender = Wallet::default().inner.address();
    let cfg = PreconfCfgBuilder::new().whitelist_pair(sender, RECIPIENT).build();
    let (mut node, http, wallet, chain_id, fb_addr) =
        crate::launch_flashblocks_node!(cfg, flashblocks_cfg()).await;
    let mut subscriber = subscribe(fb_addr).await;

    // Open the block and let the opening slice go out before the
    // preconfirmation arrives, so it cannot be in index 0.
    let attrs = node.payload.next_attributes();
    let fcu_state = node.current_forkchoice_state().expect("forkchoice state");
    let payload_id = node
        .inner
        .add_ons_handle
        .beacon_engine_handle
        .fork_choice_updated(fcu_state, Some(attrs))
        .await
        .expect("FCU must succeed")
        .payload_id
        .expect("payload_id present");
    tokio::time::sleep(Duration::from_millis(150)).await;

    let raw = signed_transfer(&wallet, chain_id, 0).await;
    let event = send_preconf(&http, raw.clone()).await.expect("the commitment is accepted");
    assert_eq!(event.status, mantle_reth_rpc_ext::PreconfStatus::Success, "{:?}", event.reason);

    // A few more ticks, then seal.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let payload = node
        .inner
        .payload_builder_handle
        .resolve_kind(payload_id, reth_node_api::PayloadKind::Earliest)
        .await
        .expect("resolve_kind")
        .expect("payload build");
    let slices = drain(&mut subscriber, Duration::from_millis(500)).await;

    let sealed: Vec<Bytes> =
        payload.block().body().transactions().map(|tx| Bytes::from(tx.encoded_2718())).collect();
    assert!(sealed.contains(&raw), "premise: the preconfirmation landed in the sealed block");

    let carrying: Vec<u64> = slices
        .iter()
        .filter(|slice| slice.diff.transactions.contains(&raw))
        .map(|slice| slice.index)
        .collect();
    assert_eq!(
        carrying.len(),
        1,
        "the preconfirmation must be in exactly one slice; it is in {carrying:?} of {} slices",
        slices.len(),
    );
    assert!(carrying[0] > 0, "it arrived after the opening slice, so it cannot be in it");
}

/// A subscriber reconnecting with a position gets everything after it, in
/// order, and nothing at or before it.
///
/// The stub-server tests pin what the consumer asks for; this is the producer
/// honouring the ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_request_is_served_from_the_slice_after_the_named_one() {
    let sender = Wallet::default().inner.address();
    let cfg = PreconfCfgBuilder::new().whitelist_pair(sender, RECIPIENT).build();
    let (mut node, _http, wallet, chain_id, fb_addr) =
        crate::launch_flashblocks_node!(cfg, flashblocks_cfg()).await;
    let mut live = subscribe(fb_addr).await;

    let raw = signed_transfer(&wallet, chain_id, 0).await;
    node.rpc.inject_tx(raw).await.expect("inject transfer");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _payload = build_one_block!(node, Duration::from_millis(600));
    let published: Vec<(u64, u64)> =
        drain(&mut live, Duration::from_millis(500)).await.iter().map(position_of).collect();
    assert!(published.len() >= 3, "premise: enough slices to resume from the middle");

    let middle = published.len() / 2;
    let (block_number, index) = published[middle];
    let mut resumed = subscribe_at(format!(
        "ws://{fb_addr}/?block_number={block_number}&flashblock_index={index}"
    ))
    .await;
    let replayed: Vec<(u64, u64)> =
        drain(&mut resumed, Duration::from_millis(500)).await.iter().map(position_of).collect();

    assert_eq!(
        replayed,
        published[middle + 1..],
        "replay starts right after the named slice and runs to the end of what was published",
    );
}

/// A position the archive no longer holds is answered with the whole window
/// the archive does hold: the cost of falling that far behind is the slices
/// that aged out, and nothing newer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_resume_from_before_the_archive_replays_the_whole_window() {
    const WINDOW: usize = 4;

    let sender = Wallet::default().inner.address();
    let cfg = PreconfCfgBuilder::new().whitelist_pair(sender, RECIPIENT).build();
    let fb_cfg = FlashblockProducerConfig {
        ring_capacity: WINDOW,
        broadcast_capacity: WINDOW,
        ..flashblocks_cfg()
    };
    let (mut node, _http, wallet, chain_id, fb_addr) =
        crate::launch_flashblocks_node!(cfg, fb_cfg).await;
    let mut live = subscribe(fb_addr).await;

    let raw = signed_transfer(&wallet, chain_id, 0).await;
    node.rpc.inject_tx(raw).await.expect("inject transfer");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _payload = build_one_block!(node, Duration::from_millis(800));
    let published: Vec<(u64, u64)> =
        drain(&mut live, Duration::from_millis(500)).await.iter().map(position_of).collect();
    assert!(
        published.len() > WINDOW,
        "premise: the block produced more slices than the archive holds; got {}",
        published.len(),
    );

    // The opening slice has aged out of the archive by now.
    let (block_number, index) = published[0];
    let mut resumed = subscribe_at(format!(
        "ws://{fb_addr}/?block_number={block_number}&flashblock_index={index}"
    ))
    .await;
    let replayed: Vec<(u64, u64)> =
        drain(&mut resumed, Duration::from_millis(500)).await.iter().map(position_of).collect();

    assert_eq!(
        replayed,
        published[published.len() - WINDOW..],
        "everything the archive still holds is replayed, oldest first",
    );
}

/// Ordinary submissions must keep making progress across slice and block boundaries.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn ordinary_continuous_senders_remain_packable_across_blocks() {
    use alloy_primitives::U256;
    let cfg = PreconfCfgBuilder::new().build();
    let fb =
        FlashblockProducerConfig { block_time: Duration::from_millis(200), ..flashblocks_cfg() };
    let (mut node, http, _wallet, chain_id, _fb_addr) =
        crate::launch_flashblocks_node!(cfg, fb).await;
    let signers = Wallet::new(6).with_chain_id(chain_id).wallet_gen();
    let signers = &signers[1..6];
    let mut submissions = Vec::new();
    for (index, signer) in signers.iter().enumerate() {
        let mut raws = Vec::new();
        for nonce in 0..220u64 {
            let recipient = signers[(index + 1 + nonce as usize % 4) % 5].address();
            let request = TransactionRequest {
                chain_id: Some(chain_id),
                nonce: Some(nonce),
                to: Some(TxKind::Call(recipient)),
                value: Some(U256::from(1 + nonce % 1000)),
                gas: Some(21_000),
                max_fee_per_gas: Some(20_000_000_000),
                max_priority_fee_per_gas: Some(1_000_000_000),
                ..Default::default()
            };
            let raw: Bytes = TransactionTestContext::sign_tx(signer.clone(), request)
                .await
                .encoded_2718()
                .into();
            raws.push(raw);
        }
        let http = http.clone();
        submissions.push(tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(100));
            let mut hashes = Vec::new();
            for raw in raws {
                interval.tick().await;
                hashes.push(crate::helpers::send_normal(&http, raw).await.expect("ordinary RPC"));
            }
            hashes
        }));
    }
    let mut sealed = std::collections::HashSet::new();
    for block in 0..14 {
        // Vary the phase of resolution relative to the 100 ms arrival/tick grid.
        let payload = build_one_block!(node, Duration::from_millis(1713 + block % 4 * 47));
        sealed.extend(payload.block().body().transactions().map(|tx| tx.tx_hash()));
        crate::canonize_built!(node, payload);
        eprintln!("continuous ordinary submissions: block {block}, {} sealed", sealed.len());
    }
    for submission in submissions {
        for hash in submission.await.expect("sender task") {
            assert!(sealed.contains(&hash), "accepted ordinary transaction stranded: {hash}");
        }
    }
    assert_eq!(sealed.len(), 1100);
}

/// A client that resends everything from the pending nonce up keeps its
/// account moving.
///
/// The pending nonce falls back to the parent's once a slice executes a
/// transaction, so such a client resends nonces the block already holds, and
/// the pool admits them. The canonical notification later prunes the mined
/// transactions above them before discarding them; the sender must still be
/// packable from its next nonce afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_client_resending_from_the_pending_nonce_is_not_stranded() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    };

    use alloy_primitives::U256;
    use reth_provider::StateProviderFactory;

    let cfg = PreconfCfgBuilder::new().build();
    let fb =
        FlashblockProducerConfig { block_time: Duration::from_millis(200), ..flashblocks_cfg() };
    let (mut node, http, _wallet, chain_id, _fb_addr) =
        crate::launch_flashblocks_node!(cfg, fb).await;
    let signer = Wallet::new(2).with_chain_id(chain_id).wallet_gen()[1].clone();
    let sender = signer.address();

    // Resends differ in value and gas but not in fees, so the pool refuses
    // them as underpriced while the original is still there.
    let sign = move |nonce: u64, value: u64, gas: u64| {
        let signer = signer.clone();
        async move {
            let request = TransactionRequest {
                chain_id: Some(chain_id),
                nonce: Some(nonce),
                to: Some(TxKind::Call(sender)),
                value: Some(U256::from(value)),
                gas: Some(gas),
                max_fee_per_gas: Some(20_000_000_000),
                max_priority_fee_per_gas: Some(19_000_000_000),
                ..Default::default()
            };
            let raw: Bytes =
                TransactionTestContext::sign_tx(signer, request).await.encoded_2718().into();
            raw
        }
    };

    let stop = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicU64::new(0));
    let originals = {
        let (http, stop, sent, sign) = (http.clone(), stop.clone(), sent.clone(), sign.clone());
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(100));
            while !stop.load(Ordering::SeqCst) {
                interval.tick().await;
                let nonce = sent.load(Ordering::SeqCst);
                crate::helpers::send_normal(&http, sign(nonce, 1, 21_000).await)
                    .await
                    .expect("an original is accepted");
                sent.store(nonce + 1, Ordering::SeqCst);
            }
        })
    };
    let resends = {
        let (http, stop, sent) = (http.clone(), stop.clone(), sent.clone());
        tokio::spawn(async move {
            let mut round = 0u64;
            while !stop.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(200)).await;
                let pending: U256 = http
                    .request("eth_getTransactionCount", (sender, "pending"))
                    .await
                    .expect("pending nonce");
                for nonce in pending.to::<u64>()..sent.load(Ordering::SeqCst) {
                    // Refusals are expected; only the admitted ones matter.
                    let _ =
                        crate::helpers::send_normal(&http, sign(nonce, 100 + round, 100_000).await)
                            .await;
                }
                round += 1;
            }
        })
    };

    for _ in 0..10 {
        let payload = build_one_block!(node, Duration::from_millis(1000));
        crate::canonize_built!(node, payload);
    }
    stop.store(true, Ordering::SeqCst);
    originals.await.expect("sender task");
    resends.await.expect("resend task");
    // Lets the last originals land.
    for _ in 0..2 {
        let payload = build_one_block!(node, Duration::from_millis(1000));
        crate::canonize_built!(node, payload);
    }

    let sent = sent.load(Ordering::SeqCst);
    let landed = node
        .inner
        .provider
        .latest()
        .expect("latest state")
        .account_nonce(&sender)
        .expect("nonce readable")
        .unwrap_or(0);
    assert_eq!(landed, sent, "the sender is stranded at nonce {landed} with {sent} sent");
}

/// Zenith audit 2026-12-mantle #10, end to end: a transaction declaring more
/// gas than one slice's allowance still lands, ahead of cheaper transactions
/// that burn more than the block has left beside it.
///
/// The block is stamped two seconds from now. Every other suite here builds on
/// timestamps from 2024, whose deadline has long passed, so the builder falls
/// back to a single slice holding the whole block and never paces at all; that
/// cannot tell the old all-or-nothing allowance from the fix.
///
/// Block limit 30M, a 100ms slice interval, so 10–20 slices of at most 3M. The
/// large transaction declares 25M, burns 21k and tips 10 gwei. Seven cheaper
/// ones (1 gwei) each declare and burn 1M: contract creations whose init code
/// loops until it runs out of gas, so they land as failures having spent all
/// of it. That is 7M, more than the 5M the block has beside the large one.
///
/// Before the fix the large one was skipped in every slice while the cheaper
/// ones spent the allowance, and once they had burned past 5M the block limit
/// shut it out for the rest of the block. Now it borrows ahead in the first
/// slice, and every cheaper one still fits after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transaction_declaring_more_than_a_slice_lands_ahead_of_cheaper_ones() {
    const LARGE_DECLARED: u64 = 25_000_000;
    const FILLERS: u64 = 7;
    const FILLER_GAS: u64 = 1_000_000;
    // JUMPDEST PUSH1 0 JUMP: loops until the gas is gone.
    const BURN_ALL_GAS: [u8; 4] = [0x5b, 0x60, 0x00, 0x56];

    let cfg = PreconfCfgBuilder::new().build();
    let (mut node, _http, wallet, chain_id, _fb_addr) =
        crate::launch_flashblocks_node!(cfg, flashblocks_cfg()).await;
    let filler_signer = Wallet::new(2).with_chain_id(chain_id).wallet_gen()[1].clone();

    let large = TransactionTestContext::sign_tx(
        wallet.inner.clone(),
        TransactionRequest {
            chain_id: Some(chain_id),
            nonce: Some(0),
            to: Some(TxKind::Call(RECIPIENT)),
            gas: Some(LARGE_DECLARED),
            max_fee_per_gas: Some(20e9 as u128),
            max_priority_fee_per_gas: Some(10e9 as u128),
            ..Default::default()
        },
    )
    .await;
    let large: Bytes = large.encoded_2718().into();
    let large_hash = keccak256(&large);
    node.rpc.inject_tx(large).await.expect("inject the large transaction");

    let mut filler_hashes = Vec::new();
    for nonce in 0..FILLERS {
        let filler = TransactionTestContext::sign_tx(
            filler_signer.clone(),
            TransactionRequest {
                chain_id: Some(chain_id),
                nonce: Some(nonce),
                to: Some(TxKind::Create),
                gas: Some(FILLER_GAS),
                max_fee_per_gas: Some(20e9 as u128),
                max_priority_fee_per_gas: Some(1e9 as u128),
                input: TransactionInput::new(Bytes::from_static(&BURN_ALL_GAS)),
                ..Default::default()
            },
        )
        .await;
        let filler: Bytes = filler.encoded_2718().into();
        filler_hashes.push(keccak256(&filler));
        node.rpc.inject_tx(filler).await.expect("inject a filler");
    }
    // Every transaction must be pending before the build starts: a large one
    // that turned up after the cheaper ones had burned past 5M would be shut
    // out by the block limit even with the fix, and the test would measure
    // validation latency instead.
    let expected = FILLERS as usize + 1;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while reth_transaction_pool::TransactionPool::pending_transactions(&node.inner.pool).len() <
        expected
    {
        assert!(tokio::time::Instant::now() < deadline, "transactions never became pending");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // `next_attributes` adds one second: the block is due about two seconds
    // from now, so the build is paced across real slices.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_secs();
    node.payload.timestamp = now + 1;
    let payload = build_one_block!(node, Duration::from_millis(1_000));

    let block = payload.block();
    let landed: Vec<B256> =
        block.body().transactions().map(|tx| keccak256(Bytes::from(tx.encoded_2718()))).collect();
    assert!(
        landed.contains(&large_hash),
        "the transaction declaring more than a slice must land in this block"
    );
    let fillers_landed = filler_hashes.iter().filter(|hash| landed.contains(hash)).count();
    assert_eq!(fillers_landed, FILLERS as usize, "every cheaper transaction still fits beside it");
    assert!(
        block.header().gas_used >= FILLERS * FILLER_GAS,
        "the cheaper ones burned {} gas, past what the block has beside the large one",
        block.header().gas_used
    );
    assert!(
        landed.iter().position(|hash| *hash == large_hash) <
            landed.iter().position(|hash| *hash == filler_hashes[0]),
        "it ranks first, so it executes before them"
    );
}
