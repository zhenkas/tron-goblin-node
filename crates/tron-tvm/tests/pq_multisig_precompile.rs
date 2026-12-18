//! `ValidateMultiPQSig` (0x0200001a): one permission's threshold reached by
//! secp256k1 and Falcon-512 signatures together.

use k256::ecdsa::SigningKey;
use tron_crypto::address::Address;
use tron_crypto::pq::FnDsa512Key;
use tron_proto::{Account, DelegatedResource, Witness};
use tron_tvm::{EvmContext, EvmContextError, PrecompileError, PrecompileImpl};

struct Ctx {
    account: Option<Account>,
    fn_dsa: bool,
}

impl EvmContext for Ctx {
    fn allow_tvm_selfdestruct_restriction(&self) -> bool {
        true
    }
    fn allow_fn_dsa_512(&self) -> bool {
        self.fn_dsa
    }
    fn caller(&self) -> Address {
        Address::from_raw([0u8; 21])
    }
    fn callee(&self) -> Address {
        Address::from_raw([0u8; 21])
    }
    fn get_account(&self, a: &Address) -> Result<Option<Account>, EvmContextError> {
        Ok(self.account.clone().filter(|acc| acc.address == a.as_bytes()))
    }
    fn get_witness(&self, _: &Address) -> Result<Option<Witness>, EvmContextError> {
        Ok(None)
    }
    fn chain_parameter_long(&self, _: &[u8]) -> Result<Option<i64>, EvmContextError> {
        Ok(None)
    }
    fn block_number(&self) -> i64 {
        0
    }
    fn block_timestamp_ms(&self) -> i64 {
        0
    }
    fn all_witnesses(&self) -> Result<Vec<Witness>, EvmContextError> {
        Ok(Vec::new())
    }
    fn get_delegated_resource(
        &self,
        _: &Address,
        _: &Address,
    ) -> Result<Option<DelegatedResource>, EvmContextError> {
        Ok(None)
    }
    fn dynamic_energy_factor(&self, _: &Address) -> Result<i64, EvmContextError> {
        Ok(0)
    }
}

fn owner() -> Address {
    let mut raw = [0x22u8; 21];
    raw[0] = 0x41;
    Address::from_raw(raw)
}

fn word(value: usize) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&(value as u64).to_be_bytes());
    w
}

/// ABI `bytes[]` with a length word before each element.
fn bytes_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = word(items.len()).to_vec();
    let mut body = Vec::new();
    for item in items {
        out.extend_from_slice(&word(items.len() * 32 + body.len()));
        body.extend_from_slice(&word(item.len()));
        body.extend_from_slice(item);
        body.resize(body.len().div_ceil(32) * 32, 0);
    }
    out.extend_from_slice(&body);
    out
}

fn slot(signature: &[u8]) -> Vec<u8> {
    let mut slot = vec![0u8; 666];
    slot[..signature.len() - 1].copy_from_slice(&signature[1..]);
    slot
}

fn prehash(permission_id: i32, data: &[u8; 32]) -> [u8; 32] {
    let mut combine = owner().as_bytes().to_vec();
    combine.extend_from_slice(&permission_id.to_be_bytes());
    combine.extend_from_slice(data);
    tron_crypto::hash::sha256(&combine)
}

fn input(
    permission_id: usize,
    data: &[u8; 32],
    ecdsa: &[Vec<u8>],
    schemes: &[usize],
    pq_sigs: &[Vec<u8>],
    pq_keys: &[Vec<u8>],
) -> Vec<u8> {
    let ecdsa_part = bytes_array(ecdsa);
    let mut scheme_part = word(schemes.len()).to_vec();
    for s in schemes {
        scheme_part.extend_from_slice(&word(*s));
    }
    let sig_part = bytes_array(pq_sigs);
    let key_part = bytes_array(pq_keys);

    let mut owner_word = [0u8; 32];
    owner_word[12..].copy_from_slice(&owner().as_bytes()[1..]);
    let mut out = owner_word.to_vec();
    out.extend_from_slice(&word(permission_id));
    out.extend_from_slice(data);
    let mut at = 7 * 32;
    for part in [&ecdsa_part, &scheme_part, &sig_part, &key_part] {
        out.extend_from_slice(&word(at));
        at += part.len();
    }
    for part in [&ecdsa_part, &scheme_part, &sig_part, &key_part] {
        out.extend_from_slice(part);
    }
    out
}

fn secp_key() -> SigningKey {
    let mut bytes = [0u8; 32];
    bytes[0] = 1;
    bytes[31] = 7;
    SigningKey::from_bytes(&bytes.into()).unwrap()
}

fn secp_address(sk: &SigningKey) -> Vec<u8> {
    let enc = sk.verifying_key().to_encoded_point(false);
    let hash = tron_crypto::hash::keccak256(&enc.as_bytes()[1..]);
    let mut v = vec![0x41u8];
    v.extend_from_slice(&hash[12..]);
    v
}

fn secp_sign(sk: &SigningKey, hash: &[u8; 32]) -> Vec<u8> {
    let (sig, rec) = sk.sign_prehash_recoverable(hash).unwrap();
    let mut out = sig.to_bytes().to_vec();
    out.push(rec.to_byte());
    out
}

fn ctx(keys: &[(Vec<u8>, i64)], threshold: i64, fn_dsa: bool) -> Ctx {
    let permission = tron_proto::Permission {
        r#type: tron_proto::permission::PermissionType::Owner as i32,
        id: 0,
        permission_name: "owner".into(),
        threshold,
        parent_id: 0,
        operations: Vec::new(),
        keys: keys
            .iter()
            .map(|(address, weight)| tron_proto::Key { address: address.clone(), weight: *weight })
            .collect(),
    };
    Ctx {
        account: Some(Account {
            address: owner().as_bytes().to_vec(),
            owner_permission: Some(permission),
            ..Default::default()
        }),
        fn_dsa,
    }
}

fn truth(v: bool) -> Vec<u8> {
    let mut w = vec![0u8; 32];
    w[31] = u8::from(v);
    w
}

fn run(input: &[u8], ctx: &Ctx) -> Result<Vec<u8>, PrecompileError> {
    PrecompileImpl::ValidateMultiPqSig.execute(input, ctx)
}

#[test]
fn both_kinds_of_signature_reach_one_threshold() {
    let pq = FnDsa512Key::generate();
    let sk = secp_key();
    let data = [3u8; 32];
    let hash = prehash(0, &data);
    let world = ctx(&[(pq.address().as_bytes().to_vec(), 1), (secp_address(&sk), 1)], 2, true);

    let pq_sig = slot(&pq.sign(&hash).unwrap());
    let pq_key = pq.public_key().to_vec();
    let both = input(0, &data, &[secp_sign(&sk, &hash)], &[1], &[pq_sig.clone()], &[pq_key.clone()]);
    assert_eq!(run(&both, &world).ok(), Some(truth(true)));
    assert_eq!(PrecompileImpl::ValidateMultiPqSig.energy_cost(&both), 1500 + 2400);

    // Either one alone stays below the threshold.
    let pq_only = input(0, &data, &[], &[1], &[pq_sig.clone()], &[pq_key.clone()]);
    assert_eq!(run(&pq_only, &world).ok(), Some(truth(false)));
    // The same key twice counts once.
    let twice = input(
        0,
        &data,
        &[],
        &[1, 1],
        &[pq_sig.clone(), pq_sig.clone()],
        &[pq_key.clone(), pq_key.clone()],
    );
    assert_eq!(run(&twice, &world).ok(), Some(truth(false)));

    // A signature over other data.
    let other = slot(&pq.sign(&[9u8; 32]).unwrap());
    let wrong = input(0, &data, &[secp_sign(&sk, &hash)], &[1], &[other], &[pq_key.clone()]);
    assert_eq!(run(&wrong, &world).ok(), Some(truth(false)));

    // A key the permission does not list.
    let stranger = FnDsa512Key::generate();
    let foreign = input(
        0,
        &data,
        &[secp_sign(&sk, &hash)],
        &[1],
        &[slot(&stranger.sign(&hash).unwrap())],
        &[stranger.public_key().to_vec()],
    );
    assert_eq!(run(&foreign, &world).ok(), Some(truth(false)));
}

#[test]
fn scheme_state_and_malformed_calls() {
    let pq = FnDsa512Key::generate();
    let data = [3u8; 32];
    let hash = prehash(0, &data);
    let keys = [(pq.address().as_bytes().to_vec(), 1)];
    let pq_sig = slot(&pq.sign(&hash).unwrap());
    let pq_key = pq.public_key().to_vec();
    let good = input(0, &data, &[], &[1], &[pq_sig.clone()], &[pq_key.clone()]);
    assert_eq!(run(&good, &ctx(&keys, 1, true)).ok(), Some(truth(true)));

    // The scheme is known but not activated: a plain "no".
    assert_eq!(run(&good, &ctx(&keys, 1, false)).ok(), Some(truth(false)));

    let world = ctx(&keys, 1, true);
    let refused = |input: &[u8]| matches!(run(input, &world), Err(PrecompileError::SpendAllRevert));
    // An unknown scheme tag.
    assert!(refused(&input(0, &data, &[], &[3], &[pq_sig.clone()], &[pq_key.clone()])));
    // Counts that disagree, nothing to check, too many entries.
    assert!(refused(&input(0, &data, &[], &[1, 1], &[pq_sig.clone()], &[pq_key.clone()])));
    assert!(refused(&input(0, &data, &[], &[], &[], &[])));
    let six = vec![pq_sig.clone(); 6];
    let six_keys = vec![pq_key.clone(); 6];
    assert!(refused(&input(0, &data, &[], &[1; 6], &six, &six_keys)));
    // A permission id beyond the ten an account can hold.
    assert!(refused(&input(10, &data, &[], &[1], &[pq_sig.clone()], &[pq_key.clone()])));
    // A public key of the wrong length, an empty signature slot.
    assert!(refused(&input(0, &data, &[], &[1], &[pq_sig.clone()], &[pq_key[..895].to_vec()])));
    assert!(refused(&input(0, &data, &[], &[1], &[vec![0u8; 666]], &[pq_key.clone()])));
    // Not whole words.
    assert!(refused(&good[..good.len() - 1]));

    // A permission the account does not have: a plain "no".
    let absent = input(5, &data, &[], &[1], &[pq_sig], &[pq_key]);
    assert_eq!(run(&absent, &world).ok(), Some(truth(false)));
}
