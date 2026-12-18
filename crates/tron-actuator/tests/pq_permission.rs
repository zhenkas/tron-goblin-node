//! Post-quantum transaction signatures (TIP-899) in the permission check, as
//! a chain that runs the post-quantum release (Nile) applies them.
//!
//! The chain is selected for the whole process, so every test of this file
//! selects Nile first and no test here expects mainnet behaviour; that one
//! lives in `pq_permission_mainnet.rs`, a process of its own.

use std::sync::Arc;

use prost::Message;
use prost_types::Any;
use tron_actuator::permission::{check_transaction_permission, PermissionError};
use tron_chainbase::{AccountStore, DynamicPropertiesStore, MemBackend};
use tron_crypto::address::Address;
use tron_crypto::pq::{FnDsa512Key, PqScheme};
use tron_proto::permission::PermissionType;
use tron_proto::transaction::contract::ContractType;
use tron_proto::transaction::{Contract, Raw};
use tron_proto::{Account, Key, Permission, PqAuthSig, Transaction, TransferContract};

const SECP_KEY: [u8; 32] = [0x11; 32];

fn owner() -> Address {
    let mut raw = [0x33u8; 21];
    raw[0] = 0x41;
    Address::from_raw(raw)
}

struct World {
    accounts: AccountStore,
    dyn_props: DynamicPropertiesStore,
}

/// An owner account whose owner permission lists `keys` as (address, weight).
fn world(keys: &[(Address, i64)], threshold: i64) -> World {
    tron_types::set_chain(tron_types::Chain::Nile);
    let accounts = AccountStore::new(Arc::new(MemBackend::new()));
    let dyn_props = DynamicPropertiesStore::new(Arc::new(MemBackend::new()));
    dyn_props.save_latest_block_header_timestamp(1_790_000_000_000);
    dyn_props.put_long(b"ALLOW_FN_DSA_512", 1);
    let account = Account {
        address: owner().as_bytes().to_vec(),
        owner_permission: Some(Permission {
            r#type: PermissionType::Owner as i32,
            id: 0,
            permission_name: "owner".into(),
            threshold,
            parent_id: 0,
            operations: Vec::new(),
            keys: keys
                .iter()
                .map(|(address, weight)| Key { address: address.as_bytes().to_vec(), weight: *weight })
                .collect(),
        }),
        ..Default::default()
    };
    accounts.put(&owner(), &account).unwrap();
    World { accounts, dyn_props }
}

fn transfer() -> Transaction {
    let contract = Contract {
        r#type: ContractType::TransferContract as i32,
        parameter: Some(Any {
            type_url: "type.googleapis.com/protocol.TransferContract".into(),
            value: TransferContract {
                owner_address: owner().as_bytes().to_vec(),
                to_address: vec![0x41; 21],
                amount: 1,
            }
            .encode_to_vec(),
        }),
        provider: Vec::new(),
        contract_name: Vec::new(),
        permission_id: 0,
    };
    Transaction {
        raw_data: Some(Raw { contract: vec![contract], expiration: 1, ..Default::default() }),
        signature: Vec::new(),
        ret: Vec::new(),
        unparsed_field10: None,
        pq_auth_sig: Vec::new(),
    }
}

fn pq_sign(tx: &mut Transaction, key: &FnDsa512Key) {
    let id = tron_types::tx_id(tx).unwrap();
    tx.pq_auth_sig.push(PqAuthSig {
        scheme: PqScheme::FnDsa512.wire(),
        public_key: key.public_key().to_vec(),
        signature: key.sign(&id).unwrap(),
    });
}

fn check(world: &World, tx: &Transaction) -> Result<(), PermissionError> {
    let contract = &tx.raw_data.as_ref().unwrap().contract[0];
    check_transaction_permission(
        &world.accounts,
        &world.dyn_props,
        tx,
        contract,
        ContractType::TransferContract,
    )
}

fn secp_address() -> Address {
    let mut probe = transfer();
    tron_types::sign_transaction(&mut probe, &SECP_KEY).unwrap();
    tron_types::recover_all_signers(&probe).unwrap().remove(0)
}

#[test]
fn a_transaction_signed_only_with_a_post_quantum_key_is_accepted() {
    let key = FnDsa512Key::generate();
    let w = world(&[(key.address(), 1)], 1);
    let mut tx = transfer();
    pq_sign(&mut tx, &key);
    assert_eq!(check(&w, &tx), Ok(()));
}

#[test]
fn it_is_refused_while_no_scheme_is_activated() {
    let key = FnDsa512Key::generate();
    let w = world(&[(key.address(), 1)], 1);
    w.dyn_props.put_long(b"ALLOW_FN_DSA_512", 0);
    let mut tx = transfer();
    pq_sign(&mut tx, &key);
    assert_eq!(
        check(&w, &tx),
        Err(PermissionError::PostQuantum("pq_auth_sig not allowed: no post-quantum scheme is activated"))
    );
}

#[test]
fn a_scheme_other_than_the_activated_one_is_refused() {
    let key = FnDsa512Key::generate();
    let w = world(&[(key.address(), 1)], 1);
    let mut tx = transfer();
    pq_sign(&mut tx, &key);
    tx.pq_auth_sig[0].scheme = PqScheme::MlDsa44.wire();
    assert_eq!(check(&w, &tx), Err(PermissionError::PostQuantum("post-quantum scheme is not allowed")));
    tx.pq_auth_sig[0].scheme = 0;
    assert_eq!(check(&w, &tx), Err(PermissionError::PostQuantum("post-quantum scheme is not allowed")));
}

#[test]
fn a_signature_over_other_data_or_by_an_unlisted_key_is_refused() {
    let key = FnDsa512Key::generate();
    let w = world(&[(key.address(), 1)], 1);

    let mut altered = transfer();
    pq_sign(&mut altered, &key);
    altered.raw_data.as_mut().unwrap().expiration = 2;
    assert_eq!(check(&w, &altered), Err(PermissionError::PostQuantum("pq sig invalid")));

    let stranger = FnDsa512Key::generate();
    let mut foreign = transfer();
    pq_sign(&mut foreign, &stranger);
    assert_eq!(check(&w, &foreign), Err(PermissionError::SignerNotInPermission(stranger.address())));

    let mut short = transfer();
    pq_sign(&mut short, &key);
    short.pq_auth_sig[0].signature.truncate(600);
    assert_eq!(
        check(&w, &short),
        Err(PermissionError::PostQuantum("public key or signature length mismatch"))
    );
}

#[test]
fn both_kinds_of_signature_add_up_to_one_threshold() {
    let key = FnDsa512Key::generate();
    let w = world(&[(key.address(), 1), (secp_address(), 1)], 2);

    let mut pq_only = transfer();
    pq_sign(&mut pq_only, &key);
    assert_eq!(check(&w, &pq_only), Err(PermissionError::BelowThreshold { weight: 1, threshold: 2 }));

    let mut ecdsa_only = transfer();
    tron_types::sign_transaction(&mut ecdsa_only, &SECP_KEY).unwrap();
    assert_eq!(check(&w, &ecdsa_only), Err(PermissionError::BelowThreshold { weight: 1, threshold: 2 }));

    let mut both = transfer();
    tron_types::sign_transaction(&mut both, &SECP_KEY).unwrap();
    pq_sign(&mut both, &key);
    assert_eq!(check(&w, &both), Ok(()));
}

#[test]
fn one_key_signing_twice_counts_once_and_is_refused() {
    let key = FnDsa512Key::generate();
    let other = FnDsa512Key::generate();
    let w = world(&[(key.address(), 1), (other.address(), 1)], 2);
    let mut tx = transfer();
    pq_sign(&mut tx, &key);
    pq_sign(&mut tx, &key);
    assert_eq!(check(&w, &tx), Err(PermissionError::DuplicateSigner(key.address())));
}

#[test]
fn both_kinds_count_toward_the_signature_limits() {
    let key = FnDsa512Key::generate();
    let w = world(&[(key.address(), 1)], 1);

    // Two post-quantum signatures against a permission with one key.
    let mut more_than_keys = transfer();
    pq_sign(&mut more_than_keys, &key);
    pq_sign(&mut more_than_keys, &FnDsa512Key::generate());
    assert_eq!(
        check(&w, &more_than_keys),
        Err(PermissionError::MoreSigsThanKeys { got: 2, keys: 1 })
    );

    // TOTAL_SIGN_NUM bounds the sum of both kinds.
    w.dyn_props.put_long(b"TOTAL_SIGN_NUM", 1);
    let mut two = transfer();
    tron_types::sign_transaction(&mut two, &SECP_KEY).unwrap();
    pq_sign(&mut two, &key);
    assert_eq!(check(&w, &two), Err(PermissionError::TooManySigs { got: 2, cap: 1 }));

    assert_eq!(check(&w, &transfer()), Err(PermissionError::MissingSignature));
}
