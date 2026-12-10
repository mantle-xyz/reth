//! Helpers for the crate's tests: signed native AA transactions and a validator over mock state.

use crate::{Eip8430PoolInfo, MantlePooledTransaction, MantlePooledTx, MantleTransactionValidator};
use alloy_consensus::{Header, transaction::Recovered};
use alloy_eips::eip2718::Encodable2718;
use alloy_op_hardforks::MantleHardfork;
use alloy_primitives::{Address, B256, Bytes, U256};
use alloy_signer::k256::ecdsa::SigningKey;
use op_alloy_consensus::transaction::eip8430::{
    BoundedList, Call, NonceMode, Payer, SignedEip8430, TxEip8430,
};
use reth_chainspec::ForkCondition;
use reth_optimism_chainspec::{OP_MAINNET, OpChainSpec};
use reth_optimism_evm::OpEvmConfig;
use reth_optimism_primitives::{OpPrimitives, OpTransactionSigned};
use reth_optimism_txpool::{OpL1BlockInfo, OpTransactionValidator};
use reth_provider::test_utils::{ExtendedAccount, MockEthProvider};
use reth_transaction_pool::{
    blobstore::InMemoryBlobStore, validate::EthTransactionValidatorBuilder,
};
use std::sync::Arc;

/// Mock state the test validators read.
pub(crate) type Client = MockEthProvider<OpPrimitives, Arc<OpChainSpec>>;

pub(crate) type Validator =
    MantleTransactionValidator<Client, MantlePooledTransaction, OpEvmConfig>;

pub(crate) const MAX_FEE: u128 = 1_000_000_000;
pub(crate) const GAS_LIMIT: u64 = 100_000;
/// Head timestamp of the validators below, in seconds.
pub(crate) const NOW: u64 = 1_000;

pub(crate) fn key(byte: u8) -> SigningKey {
    SigningKey::from_slice(B256::with_last_byte(byte).as_slice()).unwrap()
}

pub(crate) fn address(key: &SigningKey) -> Address {
    Address::from_private_key(key)
}

pub(crate) fn raw_signature(key: &SigningKey, digest: B256) -> Vec<u8> {
    let (sig, recid) = key.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut raw = sig.to_bytes().to_vec();
    raw.push(27 + recid.to_byte());
    raw
}

pub(crate) fn body() -> TxEip8430 {
    TxEip8430 {
        chain_id: OP_MAINNET.chain.id(),
        max_fee_per_gas: MAX_FEE,
        max_priority_fee_per_gas: 1,
        gas_limit: GAS_LIMIT,
        calls: BoundedList::try_from(vec![vec![Call {
            to: Address::with_last_byte(0x42),
            value: U256::ZERO,
            data: Bytes::new(),
        }]])
        .unwrap(),
        ..Default::default()
    }
}

/// Signs `tx` for `sender`, and for `payer` when the transaction names one.
pub(crate) fn sign(
    tx: TxEip8430,
    sender: &SigningKey,
    payer: Option<&SigningKey>,
) -> SignedEip8430 {
    let sender_auth = raw_signature(sender, tx.sender_signature_hash());
    let payer_auth = payer.map_or_else(Vec::new, |payer| {
        // A named payer's authentication starts with its verifier; an open payer's does not.
        let mut auth = match tx.payer {
            Payer::Named(_) => Address::with_last_byte(1).to_vec(),
            _ => Vec::new(),
        };
        auth.extend(raw_signature(payer, tx.payer_signature_hash(address(sender))));
        auth
    });
    SignedEip8430::new(tx, sender_auth.into(), payer_auth.into())
}

pub(crate) fn pooled(signed: SignedEip8430, sender: Address) -> MantlePooledTransaction {
    let recovered = Recovered::new_unchecked(OpTransactionSigned::Eip8430(signed), sender);
    let len = recovered.encode_2718_len();
    MantlePooledTransaction::new(recovered, len)
}

/// A validator over OP mainnet with native AA active from genesis if `activate`.
pub(crate) fn validator(accounts: &[(Address, U256)], activate: bool) -> Validator {
    let mut chain_spec = (**OP_MAINNET).clone();
    if activate {
        chain_spec
            .inner
            .hardforks
            .insert(MantleHardfork::MantleEIP8430Upgrade, ForkCondition::Timestamp(0));
    }
    let chain_spec = Arc::new(chain_spec);
    let client = MockEthProvider::<OpPrimitives>::new()
        .with_chain_spec(chain_spec.clone())
        .with_genesis_block();
    for (address, balance) in accounts {
        client.add_account(*address, ExtendedAccount::new(0, *balance));
    }
    let inner = EthTransactionValidatorBuilder::new(client, OpEvmConfig::optimism(chain_spec))
        // The head below predates OP mainnet's Prague; native AA activates after it, so a
        // delegated sender must be admitted.
        .set_prague(true)
        .build(InMemoryBlobStore::default());
    let op = OpTransactionValidator::with_block_info(inner, OpL1BlockInfo::default());
    op.update_l1_block_info(
        &Header { timestamp: NOW, ..Default::default() },
        None::<&OpTransactionSigned>,
    );
    MantleTransactionValidator::new(op, 0)
}

/// A validated lane transaction; the pool reads only the body, sender and recorded info.
pub(crate) fn lane_tx(
    sender: Address,
    key: u64,
    sequence: u64,
    tip: u128,
) -> MantlePooledTransaction {
    let body = TxEip8430 {
        nonce_key: U256::from(key),
        nonce_sequence: sequence,
        max_fee_per_gas: 1_000,
        max_priority_fee_per_gas: tip,
        gas_limit: 100_000,
        ..Default::default()
    };
    unsigned(body, sender, NonceMode::Lane(U256::from(key)), None)
}

pub(crate) fn nonce_free_tx(sender: Address, replay_id: u8, tip: u128) -> MantlePooledTransaction {
    // Distinct replay IDs need distinct bodies, or the transactions share a hash.
    let body = TxEip8430 {
        nonce_key: U256::MAX,
        valid_before: u64::from(replay_id),
        max_fee_per_gas: 1_000,
        max_priority_fee_per_gas: tip,
        gas_limit: 100_000,
        ..Default::default()
    };
    unsigned(body, sender, NonceMode::NonceFree, Some(B256::repeat_byte(replay_id)))
}

pub(crate) fn unsigned(
    body: TxEip8430,
    sender: Address,
    nonce: NonceMode,
    replay_id: Option<B256>,
) -> MantlePooledTransaction {
    let signed = SignedEip8430::new(body, Bytes::new(), Bytes::new());
    let recovered = Recovered::new_unchecked(OpTransactionSigned::Eip8430(signed), sender);
    let len = recovered.encode_2718_len();
    let mut tx = MantlePooledTransaction::new(recovered, len);
    tx.set_eip8430_info(Eip8430PoolInfo {
        payer: sender,
        payer_delegated: false,
        max_payer_cost: U256::ZERO,
        nonce,
        replay_id,
    });
    tx
}
