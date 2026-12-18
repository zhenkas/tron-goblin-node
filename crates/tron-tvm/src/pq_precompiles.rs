//! Post-quantum signature precompiles of the Nile branch of java-tron
//! (`org.tron.core.vm.PQPrecompiledContracts`, TIP-899):
//!
//! * `0x02000016` VerifyFnDsa512 — one Falcon-512 signature;
//! * `0x02000017` BatchValidateFnDsa512 — up to 16, a byte per result;
//! * `0x0200001a` ValidateMultiPQSig — a permission's multi-signature made of
//!   ECDSA and post-quantum signatures together.
//!
//! The ML-DSA-44 pair (`0x02000018`, `0x02000019`) is not here: no chain has
//! activated that scheme, and an address whose scheme is not activated is not
//! a precompile at all.
//!
//! In every Falcon slot the signature is in the EIP-8052 form: 666 bytes
//! holding `salt ‖ compressed s2` without the `0x39` header, zero-padded.
//! A compressed signature always ends in a non-zero byte, so its length is
//! found by scanning the slot backwards.
//!
//! java's two kinds of failure are kept apart, as everywhere in
//! [`crate::precompiles`]: `Pair.of(true, zero word)` is an `Ok` result,
//! `Pair.of(false, EMPTY)` is [`PrecompileError::SpendAllRevert`].

use tron_crypto::address::ADDRESS_LENGTH;
use tron_crypto::hash::sha256;
use tron_crypto::pq::{
    fn_dsa_512_verify, pq_address, pq_verify, PqScheme, FN_DSA_512_PUBLIC_KEY_LEN,
    FN_DSA_512_SIGNATURE_HEADER, FN_DSA_512_SIGNATURE_MAX_LEN, FN_DSA_512_SIGNATURE_MIN_LEN,
};

use crate::context::EvmContext;
use crate::precompiles::{
    data_boolean, extract_sig_array, parse_words, recover_addr_by_sign, select_permission,
    word_int_value_safe, word_to_tron_address, PrecompileError, PrecompileResult,
};

const WORD_SIZE: usize = 32;
const MSG_LEN: usize = 32;
/// `FNDSA512_SIG_SLOT_LEN`: the maximum signature without its header byte.
const SIG_SLOT_LEN: usize = FN_DSA_512_SIGNATURE_MAX_LEN - 1;
const PQ_ENERGY_PER_SIGN: u64 = 2400;
const ECDSA_ENERGY_PER_SIGN: u64 = 1500;
const BATCH_MAX_SIZE: usize = 16;
const MULTI_MAX_SIZE: usize = 5;
/// `Constant.MAX_PERMISSION_CNT` = owner + witness + 8 active.
const MAX_PERMISSION_CNT: usize = 10;

pub const VERIFY_FN_DSA_512_ENERGY: u64 = 3000;

/// `falconSlotToHeaderedSig`: the wire signature (`0x39 ‖ body`) held in a
/// slot, or `None` when the body length is outside the scheme's bounds.
fn slot_to_signature(slot: &[u8]) -> Option<Vec<u8>> {
    let body_len = slot.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    if !(FN_DSA_512_SIGNATURE_MIN_LEN - 1..=FN_DSA_512_SIGNATURE_MAX_LEN - 1).contains(&body_len) {
        return None;
    }
    let mut sig = Vec::with_capacity(body_len + 1);
    sig.push(FN_DSA_512_SIGNATURE_HEADER);
    sig.extend_from_slice(&slot[..body_len]);
    Some(sig)
}

/// java `DataWord.parseArray`: whole words only.
fn words_of(input: &[u8]) -> Vec<[u8; WORD_SIZE]> {
    let mut words = parse_words(input);
    words.truncate(input.len() / WORD_SIZE);
    words
}

/// `isValidAbiHead`.
fn valid_abi_head(input: &[u8], head_words: usize) -> bool {
    input.len() % WORD_SIZE == 0 && input.len() >= head_words * WORD_SIZE
}

/// `isValidArrayOffset`: the offset in `words[index]` is word-aligned, lies
/// past the head and points at a word that exists. Returns that word's index.
fn array_word(words: &[[u8; WORD_SIZE]], index: usize, head_words: usize) -> Option<usize> {
    let word = &words[index];
    // `longValueSafe` saturates anything wider than a positive long to
    // `Long.MAX_VALUE`, which is not word-aligned.
    if word[..24].iter().any(|b| *b != 0) || word[24] & 0x80 != 0 {
        return None;
    }
    let offset = u64::from_be_bytes(word[24..].try_into().unwrap());
    if offset < (head_words * WORD_SIZE) as u64 || offset % WORD_SIZE as u64 != 0 {
        return None;
    }
    let at = offset / WORD_SIZE as u64;
    (at < words.len() as u64).then_some(at as usize)
}

/// `extractBytesArrayChecked`: a `bytes[]` whose elements have their own
/// lengths. Anything out of place gives the empty array.
fn bytes_array(words: &[[u8; WORD_SIZE]], offset: usize, data: &[u8]) -> Vec<Vec<u8>> {
    if words.is_empty() || offset > words.len() - 1 {
        return Vec::new();
    }
    let len = word_int_value_safe(&words[offset]);
    if offset + len + 1 > words.len() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let element_offset = word_int_value_safe(&words[offset + i + 1]);
        if element_offset % WORD_SIZE != 0 {
            return Vec::new();
        }
        let element_word = element_offset / WORD_SIZE;
        if offset + element_word + 1 > words.len() - 1 {
            return Vec::new();
        }
        let element_len = word_int_value_safe(&words[offset + element_word + 1]);
        let from = (element_word + offset + 2) * WORD_SIZE;
        let Some(to) = from.checked_add(element_len) else {
            return Vec::new();
        };
        if from > data.len() || to > data.len() {
            return Vec::new();
        }
        out.push(data[from..to].to_vec());
    }
    out
}

// =============================================================================
// VerifyFnDsa512 (0x02000016)
// =============================================================================
//
// Input, exactly 1594 bytes: [message 32 | signature slot 666 | public key 896].
// Returns the word 1 for a valid signature and the word 0 for anything else.

pub fn verify_fn_dsa_512(input: &[u8]) -> Vec<u8> {
    if input.len() != MSG_LEN + SIG_SLOT_LEN + FN_DSA_512_PUBLIC_KEY_LEN {
        return data_boolean(false);
    }
    let (message, rest) = input.split_at(MSG_LEN);
    let (slot, public_key) = rest.split_at(SIG_SLOT_LEN);
    let Some(signature) = slot_to_signature(slot) else {
        return data_boolean(false);
    };
    data_boolean(fn_dsa_512_verify(public_key, message, &signature))
}

// =============================================================================
// BatchValidateFnDsa512 (0x02000017)
// =============================================================================
//
// batchValidateFnDsa512(bytes32 hash, bytes[] signatures, bytes[] publicKeys,
//                       bytes32[] expectedAddresses) returns (bytes32)
//
// Byte `i` of the result is 1 iff public key `i` derives to address `i` and
// signature `i` verifies over `hash`.

/// `getEnergyForData`: 2400 per declared signature, at most 16; the maximum
/// when the count cannot be read.
pub fn batch_validate_fn_dsa_512_energy(input: &[u8]) -> u64 {
    let words = words_of(input);
    let count = words
        .get(1)
        .and_then(|w| words.get(word_int_value_safe(w) / WORD_SIZE))
        .map(word_int_value_safe);
    match count {
        Some(n) => n.min(BATCH_MAX_SIZE) as u64 * PQ_ENERGY_PER_SIGN,
        None => BATCH_MAX_SIZE as u64 * PQ_ENERGY_PER_SIGN,
    }
}

pub fn batch_validate_fn_dsa_512(input: &[u8]) -> PrecompileResult {
    const HEAD_WORDS: usize = 4;
    if !valid_abi_head(input, HEAD_WORDS) {
        return Err(PrecompileError::SpendAllRevert);
    }
    let words = words_of(input);
    let (Some(sig_word), Some(key_word), Some(addr_word)) = (
        array_word(&words, 1, HEAD_WORDS),
        array_word(&words, 2, HEAD_WORDS),
        array_word(&words, 3, HEAD_WORDS),
    ) else {
        return Err(PrecompileError::SpendAllRevert);
    };
    let hash = words[0];
    let sig_count = word_int_value_safe(&words[sig_word]);
    let key_count = word_int_value_safe(&words[key_word]);
    let addr_count = word_int_value_safe(&words[addr_word]);
    if sig_count > BATCH_MAX_SIZE || sig_count != key_count || sig_count != addr_count {
        return Err(PrecompileError::SpendAllRevert);
    }
    let signatures = bytes_array(&words, sig_word, input);
    let public_keys = bytes_array(&words, key_word, input);
    // `extractBytes32Array` reads `addr_count` words after the length word
    // and throws past the end; the throw is caught into the failure result.
    if addr_word + addr_count + 1 > words.len() {
        return Err(PrecompileError::SpendAllRevert);
    }
    let count = signatures.len();
    if count == 0 || public_keys.len() != count || addr_count != count {
        return Err(PrecompileError::SpendAllRevert);
    }

    let mut result = vec![0u8; WORD_SIZE];
    for i in 0..count {
        let (slot, public_key) = (&signatures[i], &public_keys[i]);
        if public_key.len() != FN_DSA_512_PUBLIC_KEY_LEN || slot.len() != SIG_SLOT_LEN {
            continue;
        }
        let Some(signature) = slot_to_signature(slot) else {
            continue;
        };
        // java `DataWord.equalAddressByteArray` compares the low 20 bytes.
        if pq_address(public_key).as_bytes()[1..] != words[addr_word + i + 1][12..] {
            continue;
        }
        if fn_dsa_512_verify(public_key, &hash, &signature) {
            result[i] = 1;
        }
    }
    Ok(result)
}

// =============================================================================
// ValidateMultiPQSig (0x0200001a)
// =============================================================================
//
// validateMultiPqSign(address account, uint256 permissionId, bytes32 data,
//                     bytes[] ecdsaSigs, uint8[] pqSchemes, bytes[] pqSigs,
//                     bytes[] pqPks) returns (bytes32)
//
// The signed hash is SHA256(address(21) ‖ int32_BE(permissionId) ‖ data), as
// in ValidateMultiSign (0x0a). Returns 1 iff the weights of the distinct
// signers reach the permission's threshold.

/// `getEnergyForData`: 1500 per ECDSA signature and 2400 per post-quantum
/// one (every scheme, and an unknown tag, costs the same); the five-entry
/// maximum when the counts cannot be read or exceed five entries.
pub fn validate_multi_pq_sig_energy(input: &[u8]) -> u64 {
    const WORST: u64 = MULTI_MAX_SIZE as u64 * PQ_ENERGY_PER_SIGN;
    let words = words_of(input);
    let counts = (|| {
        let ecdsa = word_int_value_safe(words.get(word_int_value_safe(words.get(3)?) / WORD_SIZE)?);
        let scheme_word = word_int_value_safe(words.get(4)?) / WORD_SIZE;
        let pq = word_int_value_safe(words.get(scheme_word)?);
        if ecdsa + pq > MULTI_MAX_SIZE {
            return None;
        }
        // The loop over the tags reads every one of them.
        (scheme_word + pq < words.len()).then_some((ecdsa, pq))
    })();
    match counts {
        Some((ecdsa, pq)) => ecdsa as u64 * ECDSA_ENERGY_PER_SIGN + pq as u64 * PQ_ENERGY_PER_SIGN,
        None => WORST,
    }
}

pub fn validate_multi_pq_sig(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    const HEAD_WORDS: usize = 7;
    let failure = || Err(PrecompileError::SpendAllRevert);
    if !valid_abi_head(input, HEAD_WORDS) {
        return failure();
    }
    let words = words_of(input);
    let (Some(ecdsa_word), Some(scheme_word), Some(sig_word), Some(key_word)) = (
        array_word(&words, 3, HEAD_WORDS),
        array_word(&words, 4, HEAD_WORDS),
        array_word(&words, 5, HEAD_WORDS),
        array_word(&words, 6, HEAD_WORDS),
    ) else {
        return failure();
    };
    let address = word_to_tron_address(&words[0]);
    let permission_id = word_int_value_safe(&words[1]);
    if permission_id > MAX_PERMISSION_CNT - 1 {
        return failure();
    }
    let permission_id = permission_id as i32;

    let mut combine = Vec::with_capacity(ADDRESS_LENGTH + 4 + WORD_SIZE);
    combine.extend_from_slice(address.as_bytes());
    combine.extend_from_slice(&permission_id.to_be_bytes());
    combine.extend_from_slice(&words[2]);
    let hash: [u8; WORD_SIZE] = sha256(&combine);

    let ecdsa_count = word_int_value_safe(&words[ecdsa_word]);
    let scheme_count = word_int_value_safe(&words[scheme_word]);
    let sig_count = word_int_value_safe(&words[sig_word]);
    let key_count = word_int_value_safe(&words[key_word]);
    let total = ecdsa_count + scheme_count;
    if ecdsa_count > MULTI_MAX_SIZE
        || scheme_count > MULTI_MAX_SIZE
        || scheme_count != sig_count
        || scheme_count != key_count
        || total == 0
        || total > MULTI_MAX_SIZE
    {
        return failure();
    }

    // A read past the call data throws in java; here the throw is caught.
    let Some(ecdsa_sigs) = extract_sig_array(&words, ecdsa_word, input) else {
        return failure();
    };
    let pq_sigs = bytes_array(&words, sig_word, input);
    let pq_keys = bytes_array(&words, key_word, input);
    if pq_sigs.len() != scheme_count || pq_keys.len() != scheme_count {
        return failure();
    }
    if scheme_word + scheme_count >= words.len() {
        return failure();
    }
    let schemes: Vec<usize> = (0..scheme_count)
        .map(|i| word_int_value_safe(&words[scheme_word + 1 + i]))
        .collect();

    let Some(account) = ctx.get_account(&address)? else {
        return Ok(data_boolean(false));
    };
    let Some(permission) = select_permission(&account, permission_id) else {
        return Ok(data_boolean(false));
    };
    let weight_of = |signer: &[u8]| -> i64 {
        permission
            .keys
            .iter()
            .find(|k| k.address.len() == ADDRESS_LENGTH && &k.address[1..] == signer)
            .map_or(0, |k| k.weight)
    };

    let mut total_weight: i64 = 0;
    let mut seen: Vec<[u8; 20]> = Vec::new();

    for sign in &ecdsa_sigs {
        let Some(recovered) = recover_addr_by_sign(sign, &hash) else {
            return Ok(data_boolean(false));
        };
        if seen.contains(&recovered) {
            continue;
        }
        let weight = weight_of(&recovered);
        if weight == 0 {
            return Ok(data_boolean(false));
        }
        // java accumulates into a plain `long`.
        total_weight = total_weight.wrapping_add(weight);
        seen.push(recovered);
    }

    for (i, tag) in schemes.iter().enumerate() {
        let Some(scheme) = i32::try_from(*tag).ok().and_then(PqScheme::from_wire) else {
            return failure();
        };
        let activated = match scheme {
            PqScheme::FnDsa512 => ctx.allow_fn_dsa_512(),
            PqScheme::MlDsa44 => ctx.allow_ml_dsa_44(),
        };
        if !activated {
            return Ok(data_boolean(false));
        }
        let public_key = &pq_keys[i];
        let slot_len = match scheme {
            PqScheme::FnDsa512 => SIG_SLOT_LEN,
            PqScheme::MlDsa44 => tron_crypto::pq::ML_DSA_44_SIGNATURE_LEN,
        };
        if public_key.len() != scheme.public_key_len() || pq_sigs[i].len() != slot_len {
            return failure();
        }
        let signature = match scheme {
            PqScheme::FnDsa512 => match slot_to_signature(&pq_sigs[i]) {
                Some(sig) => sig,
                None => return failure(),
            },
            PqScheme::MlDsa44 => pq_sigs[i].clone(),
        };
        let mut derived = [0u8; 20];
        derived.copy_from_slice(&pq_address(public_key).as_bytes()[1..]);
        // Signing is randomized, so a signer is known by its address only.
        if seen.contains(&derived) {
            continue;
        }
        let weight = weight_of(&derived);
        if weight == 0 {
            return Ok(data_boolean(false));
        }
        if !pq_verify(scheme, public_key, &hash, &signature) {
            return Ok(data_boolean(false));
        }
        total_weight = total_weight.wrapping_add(weight);
        seen.push(derived);
    }

    Ok(data_boolean(total_weight >= permission.threshold))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tron_crypto::pq::FnDsa512Key;

    fn slot(signature: &[u8]) -> Vec<u8> {
        let mut slot = vec![0u8; SIG_SLOT_LEN];
        slot[..signature.len() - 1].copy_from_slice(&signature[1..]);
        slot
    }

    fn word(value: usize) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&(value as u64).to_be_bytes());
        w
    }

    /// ABI `bytes[]`: count, per-element offsets (relative to the word after
    /// the count), then each element as length word + padded data.
    fn encode_bytes_array(items: &[Vec<u8>]) -> Vec<u8> {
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

    fn address_word(key: &FnDsa512Key) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[11..].copy_from_slice(key.address().as_bytes());
        w
    }

    fn batch_input(hash: &[u8; 32], sigs: &[Vec<u8>], keys: &[Vec<u8>], addrs: &[[u8; 32]]) -> Vec<u8> {
        let sig_part = encode_bytes_array(sigs);
        let key_part = encode_bytes_array(keys);
        let mut input = hash.to_vec();
        input.extend_from_slice(&word(4 * 32));
        input.extend_from_slice(&word(4 * 32 + sig_part.len()));
        input.extend_from_slice(&word(4 * 32 + sig_part.len() + key_part.len()));
        input.extend_from_slice(&sig_part);
        input.extend_from_slice(&key_part);
        input.extend_from_slice(&word(addrs.len()));
        for a in addrs {
            input.extend_from_slice(a);
        }
        input
    }

    #[test]
    fn single_verify_accepts_a_signature_in_its_slot_and_nothing_else() {
        let key = FnDsa512Key::generate();
        let message = [5u8; 32];
        let signature = key.sign(&message).unwrap();
        let mut input = message.to_vec();
        input.extend_from_slice(&slot(&signature));
        input.extend_from_slice(key.public_key());
        assert_eq!(input.len(), 1594);
        assert_eq!(verify_fn_dsa_512(&input), data_boolean(true));

        let mut other_message = input.clone();
        other_message[0] ^= 1;
        assert_eq!(verify_fn_dsa_512(&other_message), data_boolean(false));
        // One byte more or less is not this precompile's input.
        assert_eq!(verify_fn_dsa_512(&input[..1593]), data_boolean(false));
        let mut longer = input.clone();
        longer.push(0);
        assert_eq!(verify_fn_dsa_512(&longer), data_boolean(false));
        // An empty slot holds no signature.
        let mut empty = message.to_vec();
        empty.extend_from_slice(&[0u8; SIG_SLOT_LEN]);
        empty.extend_from_slice(key.public_key());
        assert_eq!(verify_fn_dsa_512(&empty), data_boolean(false));
        // The slot is headerless: the wire form with its 0x39 does not fit it.
        let mut headed = message.to_vec();
        let mut headed_slot = vec![0u8; SIG_SLOT_LEN];
        headed_slot[..signature.len()].copy_from_slice(&signature);
        headed.extend_from_slice(&headed_slot);
        headed.extend_from_slice(key.public_key());
        assert_eq!(verify_fn_dsa_512(&headed), data_boolean(false));
    }

    #[test]
    fn batch_marks_each_valid_entry_and_charges_per_signature() {
        let (a, b) = (FnDsa512Key::generate(), FnDsa512Key::generate());
        let hash = [9u8; 32];
        let sig_a = slot(&a.sign(&hash).unwrap());
        let sig_b = slot(&b.sign(&[1u8; 32]).unwrap()); // over other data
        let input = batch_input(
            &hash,
            &[sig_a.clone(), sig_b, sig_a.clone()],
            &[a.public_key().to_vec(), b.public_key().to_vec(), a.public_key().to_vec()],
            // The third entry is valid but names another address.
            &[address_word(&a), address_word(&b), address_word(&b)],
        );
        let mut expected = vec![0u8; 32];
        expected[0] = 1;
        assert_eq!(batch_validate_fn_dsa_512(&input).ok(), Some(expected));
        assert_eq!(batch_validate_fn_dsa_512_energy(&input), 3 * 2400);
    }

    #[test]
    fn batch_refuses_malformed_calls() {
        let key = FnDsa512Key::generate();
        let hash = [9u8; 32];
        let sig = slot(&key.sign(&hash).unwrap());
        let good = batch_input(&hash, &[sig.clone()], &[key.public_key().to_vec()], &[address_word(&key)]);
        assert!(batch_validate_fn_dsa_512(&good).is_ok());

        let refused = |input: &[u8]| {
            matches!(batch_validate_fn_dsa_512(input), Err(PrecompileError::SpendAllRevert))
        };
        assert!(refused(&good[..good.len() - 1]));
        assert!(refused(&[0u8; 64]));
        // Array sizes that disagree.
        let uneven = batch_input(&hash, &[sig.clone()], &[key.public_key().to_vec()], &[]);
        assert!(refused(&uneven));
        // No entries at all.
        let none = batch_input(&hash, &[], &[], &[]);
        assert!(refused(&none));
        // An offset into the head.
        let mut bad_offset = good.clone();
        bad_offset[32..64].copy_from_slice(&word(32));
        assert!(refused(&bad_offset));
        // Energy falls back to the maximum when the count cannot be read.
        assert_eq!(batch_validate_fn_dsa_512_energy(&[0xffu8; 64]), 16 * 2400);
    }

    #[test]
    fn multi_sig_energy_counts_both_kinds() {
        // head: account, permission id, data, four offsets; then ecdsa (1
        // entry), schemes (2 entries).
        let mut input = Vec::new();
        for w in [word(0), word(0), word(0), word(7 * 32), word(9 * 32), word(0), word(0)] {
            input.extend_from_slice(&w);
        }
        input.extend_from_slice(&word(1)); // ecdsa count, word 7
        input.extend_from_slice(&word(0)); // word 8
        input.extend_from_slice(&word(2)); // scheme count, word 9
        input.extend_from_slice(&word(1));
        input.extend_from_slice(&word(2));
        assert_eq!(validate_multi_pq_sig_energy(&input), 1500 + 2 * 2400);
        // Six entries are more than the precompile takes: worst case.
        let mut too_many = input.clone();
        too_many[7 * 32..8 * 32].copy_from_slice(&word(4));
        assert_eq!(validate_multi_pq_sig_energy(&too_many), 5 * 2400);
        assert_eq!(validate_multi_pq_sig_energy(&[]), 5 * 2400);
    }
}
