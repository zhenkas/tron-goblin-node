//! A block header the Nile test network produced with a post-quantum
//! (FN_DSA_512) signature, checked the way the node checks an incoming block.

use std::collections::HashMap;

use tron_crypto::pq::{pq_address, PqScheme};
use tron_proto::block_header::Raw;
use tron_proto::{Block, BlockHeader, PqAuthSig};
use tron_types::{
    block_id_from_block, verify_block_signature, BlockValidateError, PqBlockRules,
};

fn fixture() -> HashMap<String, String> {
    include_str!("fixtures/nile-header-73656690.txt")
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn nile_block() -> Block {
    let f = fixture();
    let bytes = |name: &str| hex::decode(&f[name]).unwrap();
    Block {
        transactions: Vec::new(),
        block_header: Some(BlockHeader {
            raw_data: Some(Raw {
                timestamp: f["timestamp"].parse().unwrap(),
                tx_trie_root: bytes("tx_trie_root"),
                parent_hash: bytes("parent_hash"),
                number: f["number"].parse().unwrap(),
                witness_id: 0,
                witness_address: bytes("witness_address"),
                version: f["version"].parse().unwrap(),
                account_state_root: Vec::new(),
            }),
            witness_signature: Vec::new(),
            pq_auth_sig: Some(PqAuthSig {
                scheme: PqScheme::FnDsa512.wire(),
                public_key: bytes("public_key"),
                signature: bytes("signature"),
            }),
        }),
    }
}

fn signer(block: &Block) -> tron_crypto::address::Address {
    pq_address(&block.block_header.as_ref().unwrap().pq_auth_sig.as_ref().unwrap().public_key)
}

fn all_allowed(_: PqScheme) -> bool {
    true
}

fn pq_error(result: Result<(), BlockValidateError>) -> &'static str {
    match result {
        Err(BlockValidateError::PqSignature(reason)) => reason,
        other => panic!("expected a post-quantum signature error, got {other:?}"),
    }
}

#[test]
fn the_header_is_the_one_nile_has_and_its_signature_verifies() {
    let block = nile_block();
    assert_eq!(hex::encode(block_id_from_block(&block).unwrap().as_bytes()), fixture()["block_id"]);
    verify_block_signature(&block, &signer(&block), PqBlockRules::Known(&all_allowed)).unwrap();
}

#[test]
fn a_changed_header_no_longer_verifies() {
    let mut block = nile_block();
    let expected = signer(&block);
    block.block_header.as_mut().unwrap().raw_data.as_mut().unwrap().timestamp += 3000;
    assert_eq!(
        pq_error(verify_block_signature(&block, &expected, PqBlockRules::Known(&all_allowed))),
        "pq_auth_sig does not verify"
    );
}

#[test]
fn the_key_must_be_the_one_the_witness_permission_names() {
    let block = nile_block();
    let mut other = *signer(&block).as_bytes();
    other[20] ^= 1;
    let other = tron_crypto::address::Address::from_raw(other);
    assert_eq!(
        pq_error(verify_block_signature(&block, &other, PqBlockRules::Known(&all_allowed))),
        "pq_auth_sig public key does not match witness permission address"
    );
}

#[test]
fn a_scheme_that_is_not_activated_is_refused() {
    let block = nile_block();
    let expected = signer(&block);
    let none = |_: PqScheme| false;
    assert_eq!(
        pq_error(verify_block_signature(&block, &expected, PqBlockRules::Known(&none))),
        "pq_auth_sig scheme is not allowed"
    );
    let only_ml_dsa = |scheme: PqScheme| scheme == PqScheme::MlDsa44;
    assert_eq!(
        pq_error(verify_block_signature(&block, &expected, PqBlockRules::Known(&only_ml_dsa))),
        "pq_auth_sig scheme is not allowed"
    );
    let mut unknown = block.clone();
    unknown.block_header.as_mut().unwrap().pq_auth_sig.as_mut().unwrap().scheme = 0;
    assert_eq!(
        pq_error(verify_block_signature(&unknown, &expected, PqBlockRules::Known(&all_allowed))),
        "pq_auth_sig scheme is not allowed"
    );
}

#[test]
fn both_signatures_at_once_are_refused() {
    let mut block = nile_block();
    let expected = signer(&block);
    block.block_header.as_mut().unwrap().witness_signature = vec![1; 65];
    assert_eq!(
        pq_error(verify_block_signature(&block, &expected, PqBlockRules::Known(&all_allowed))),
        "witness_signature and pq_auth_sig are mutually exclusive"
    );
}

#[test]
fn wrong_lengths_are_refused() {
    let block = nile_block();
    let expected = signer(&block);
    let mut short_sig = block.clone();
    short_sig.block_header.as_mut().unwrap().pq_auth_sig.as_mut().unwrap().signature.truncate(616);
    assert_eq!(
        pq_error(verify_block_signature(&short_sig, &expected, PqBlockRules::Known(&all_allowed))),
        "pq_auth_sig signature length mismatch"
    );
    let mut short_key = block.clone();
    short_key.block_header.as_mut().unwrap().pq_auth_sig.as_mut().unwrap().public_key.pop();
    assert_eq!(
        pq_error(verify_block_signature(&short_key, &expected, PqBlockRules::Known(&all_allowed))),
        "pq_auth_sig public key length mismatch"
    );
}

/// Mainnet's software does not know the field: such a block has no signature
/// there, exactly as before the field was added to our schema.
#[test]
fn a_chain_without_the_post_quantum_release_does_not_look_at_the_field() {
    let block = nile_block();
    assert!(matches!(
        verify_block_signature(&block, &signer(&block), PqBlockRules::Unknown),
        Err(BlockValidateError::MissingSignature)
    ));
}

#[test]
fn a_block_with_no_signature_at_all_is_refused_on_both_kinds_of_chain() {
    let mut block = nile_block();
    let expected = signer(&block);
    block.block_header.as_mut().unwrap().pq_auth_sig = None;
    for rules in [PqBlockRules::Unknown, PqBlockRules::Known(&all_allowed)] {
        assert!(matches!(
            verify_block_signature(&block, &expected, rules),
            Err(BlockValidateError::MissingSignature)
        ));
    }
}

/// The signature survives the block being stored and read back.
#[test]
fn the_signature_round_trips_through_the_wire_form() {
    use prost::Message;
    let block = nile_block();
    let again = Block::decode(block.encode_to_vec().as_slice()).unwrap();
    assert_eq!(again, block);
    verify_block_signature(&again, &signer(&again), PqBlockRules::Known(&all_allowed)).unwrap();
}
