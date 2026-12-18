//! Mainnet's software does not know `Transaction.pq_auth_sig`: there it is
//! an unknown field, and adding it to our schema must change nothing about
//! which transactions mainnet accepts. This file never selects a chain, so
//! its process runs the mainnet rules.

use std::sync::Arc;

use prost::Message;
use prost_types::Any;
use tron_actuator::permission::{check_transaction_permission, PermissionError};
use tron_chainbase::{AccountStore, DynamicPropertiesStore, MemBackend};
use tron_crypto::pq::{FnDsa512Key, PqScheme};
use tron_proto::transaction::contract::ContractType;
use tron_proto::transaction::{Contract, Raw};
use tron_proto::{Account, PqAuthSig, Transaction, TransferContract};

const SECP_KEY: [u8; 32] = [0x11; 32];

fn transfer(owner: &[u8]) -> Transaction {
    let contract = Contract {
        r#type: ContractType::TransferContract as i32,
        parameter: Some(Any {
            type_url: "type.googleapis.com/protocol.TransferContract".into(),
            value: TransferContract {
                owner_address: owner.to_vec(),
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

fn check(tx: &Transaction, dyn_props: &DynamicPropertiesStore, accounts: &AccountStore) -> Result<(), PermissionError> {
    let contract = &tx.raw_data.as_ref().unwrap().contract[0];
    check_transaction_permission(accounts, dyn_props, tx, contract, ContractType::TransferContract)
}

#[test]
fn the_field_neither_authorises_nor_spoils_a_transaction() {
    assert_eq!(tron_types::chain(), tron_types::Chain::Mainnet);
    let accounts = AccountStore::new(Arc::new(MemBackend::new()));
    let dyn_props = DynamicPropertiesStore::new(Arc::new(MemBackend::new()));
    dyn_props.save_latest_block_header_timestamp(1_790_000_000_000);
    // Even a stray activation flag gives the field no meaning on mainnet.
    dyn_props.put_long(b"ALLOW_FN_DSA_512", 1);

    // The owner is the secp256k1 key's own address, with the default permission.
    let mut probe = transfer(&[0x41; 21]);
    tron_types::sign_transaction(&mut probe, &SECP_KEY).unwrap();
    let owner = tron_types::recover_all_signers(&probe).unwrap().remove(0);
    accounts
        .put(&owner, &Account { address: owner.as_bytes().to_vec(), ..Default::default() })
        .unwrap();

    let pq_key = FnDsa512Key::generate();
    let garbage = PqAuthSig {
        scheme: PqScheme::FnDsa512.wire(),
        public_key: pq_key.public_key().to_vec(),
        signature: vec![0x39; 650],
    };

    // Carrying the field does not spoil an otherwise valid transaction…
    let mut signed = transfer(owner.as_bytes());
    tron_types::sign_transaction(&mut signed, &SECP_KEY).unwrap();
    signed.pq_auth_sig.push(garbage.clone());
    assert_eq!(check(&signed, &dyn_props, &accounts), Ok(()));

    // …and does not stand in for a signature.
    let mut unsigned = transfer(owner.as_bytes());
    unsigned.pq_auth_sig.push(garbage);
    assert_eq!(check(&unsigned, &dyn_props, &accounts), Err(PermissionError::MissingSignature));

    // It is not counted as a signature either.
    assert_eq!(tron_chainbase::fork::total_signature_count(&signed), 1);
}
