//! Precompile registry + implementations.
//!
//! Every precompile address java-tron exposes is enumerated as a
//! [`PrecompileImpl`] variant. Each variant has:
//!
//! * a constant address (from [`crate::address`])
//! * an energy cost function (`energy_cost(input)`)
//! * an execute function (`execute(input, ctx) -> Result<Vec<u8>, PrecompileError>`)
//!
//! Standard Ethereum precompiles (0x01-0x08) are listed but not
//! implemented here — they're the responsibility of the EVM
//! interpreter that calls into this registry.
//!
//! Shielded zk-SNARK precompiles (`MerkleHash`, `VerifyMintProof`,
//! `VerifyTransferProof`, `VerifyBurnProof`), `Blake2F`, and `P256Verify`
//! are all implemented locally.

use crate::address::*;
use crate::context::{EvmContext, EvmContextError};
use tron_crypto::address::{Address, ADDRESS_LENGTH};
use tron_crypto::hash::{keccak256, ripemd160, sha256};
use tron_types::resource::{
    account_usage_balance_and_restore_seconds, all_frozen_balance_for_bandwidth,
    all_frozen_balance_for_energy, ResourceKind, BLOCK_PRODUCED_INTERVAL_MS,
};

pub type PrecompileResult = Result<Vec<u8>, PrecompileError>;

/// Identifier for one TRON precompile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(non_camel_case_types)]
pub enum PrecompileImpl {
    // Standard EVM — implemented by the interpreter, listed here for the
    // address ↔ identifier mapping.
    EcRecover,
    Sha256,
    Ripemd160,
    Identity,
    ModExp,
    Bn128Add,
    Bn128Mul,
    Bn128Pairing,
    // TRON multi-sig
    BatchValidateSign,
    ValidateMultiSign,
    // Shielded (deferred)
    VerifyMintProof,
    VerifyTransferProof,
    VerifyBurnProof,
    MerkleHash,
    // Vote / SR queries
    RewardBalance,
    IsSrCandidate,
    VoteCount,
    UsedVoteCount,
    ReceivedVoteCount,
    TotalVoteCount,
    // FreezeV2 / chain queries
    GetChainParameter,
    AvailableUnfreezeV2Size,
    UnfreezableBalanceV2,
    ExpireUnfreezeBalanceV2,
    DelegatableResource,
    ResourceV2,
    CheckUnDelegateResource,
    ResourceUsage,
    TotalResource,
    TotalDelegatedResource,
    TotalAcquiredResource,
    // Ethereum-compat extras
    EthRipemd160,
    Blake2F,
    P256Verify,
    // Post-quantum signatures (TIP-899)
    VerifyFnDsa512,
    BatchValidateFnDsa512,
    ValidateMultiPqSig,
}

/// All defined precompiles, in declaration order. Useful for building a
/// dispatch table or asserting invariants in tests.
pub const ALL_PRECOMPILES: &[PrecompileImpl] = &[
    PrecompileImpl::EcRecover,
    PrecompileImpl::Sha256,
    PrecompileImpl::Ripemd160,
    PrecompileImpl::Identity,
    PrecompileImpl::ModExp,
    PrecompileImpl::Bn128Add,
    PrecompileImpl::Bn128Mul,
    PrecompileImpl::Bn128Pairing,
    PrecompileImpl::BatchValidateSign,
    PrecompileImpl::ValidateMultiSign,
    PrecompileImpl::VerifyMintProof,
    PrecompileImpl::VerifyTransferProof,
    PrecompileImpl::VerifyBurnProof,
    PrecompileImpl::MerkleHash,
    PrecompileImpl::RewardBalance,
    PrecompileImpl::IsSrCandidate,
    PrecompileImpl::VoteCount,
    PrecompileImpl::UsedVoteCount,
    PrecompileImpl::ReceivedVoteCount,
    PrecompileImpl::TotalVoteCount,
    PrecompileImpl::GetChainParameter,
    PrecompileImpl::AvailableUnfreezeV2Size,
    PrecompileImpl::UnfreezableBalanceV2,
    PrecompileImpl::ExpireUnfreezeBalanceV2,
    PrecompileImpl::DelegatableResource,
    PrecompileImpl::ResourceV2,
    PrecompileImpl::CheckUnDelegateResource,
    PrecompileImpl::ResourceUsage,
    PrecompileImpl::TotalResource,
    PrecompileImpl::TotalDelegatedResource,
    PrecompileImpl::TotalAcquiredResource,
    PrecompileImpl::EthRipemd160,
    PrecompileImpl::Blake2F,
    PrecompileImpl::P256Verify,
    PrecompileImpl::VerifyFnDsa512,
    PrecompileImpl::BatchValidateFnDsa512,
    PrecompileImpl::ValidateMultiPqSig,
];

/// Returns true iff `pre` is dispatched under the active proposal set.
///
/// Mirrors java-tron's `PrecompiledContracts.getContractForAddress`
/// (`PrecompiledContracts.java:212-302`) — every `if (VMConfig.allowXyz())`
/// short-circuit in that method is a row here. Addresses 0x01..0x08 are
/// ungated there and are always dispatched.
pub fn precompile_enabled(pre: PrecompileImpl, p: &crate::proposals::ProposalSet) -> bool {
    use PrecompileImpl::*;
    match pre {
        // Standard EVM — handled by the eth fallback, never gated in java.
        EcRecover | Sha256 | Ripemd160 | Identity | ModExp | Bn128Add | Bn128Mul
        | Bn128Pairing => true,
        // TRON multi-sig — both behind ALLOW_TVM_SOLIDITY_059.
        BatchValidateSign | ValidateMultiSign => p.allow_tvm_solidity_059,
        // Shielded — behind ALLOW_SHIELDED_TRC20_TRANSACTION.
        VerifyMintProof | VerifyTransferProof | VerifyBurnProof | MerkleHash => {
            p.allow_shielded_trc20_transaction
        }
        // Vote / SR queries — behind ALLOW_TVM_VOTE.
        RewardBalance | IsSrCandidate | VoteCount | UsedVoteCount | ReceivedVoteCount
        | TotalVoteCount => p.allow_tvm_vote,
        // FreezeV2 / chain queries — behind ALLOW_TVM_FREEZE_V2.
        // `GetChainParameter` ships with the v2 batch in
        // `PrecompiledContracts.java:300` (`if (VMConfig.allowTvmFreezeV2())`
        // covers the whole block).
        GetChainParameter | AvailableUnfreezeV2Size | UnfreezableBalanceV2
        | ExpireUnfreezeBalanceV2 | DelegatableResource | ResourceV2
        | CheckUnDelegateResource | ResourceUsage | TotalResource | TotalDelegatedResource
        | TotalAcquiredResource => p.allow_tvm_freeze_v2,
        // Ethereum-compat extras — behind ALLOW_TVM_COMPATIBLE_EVM.
        EthRipemd160 | Blake2F => p.allow_tvm_compatible_evm,
        // P256Verify ships with ALLOW_TVM_OSAKA in java-tron. We don't model
        // OSAKA on the spec resolver yet (TRON's Osaka proposal isn't activated
        // on any live chain), so it stays hidden until that proposal lands.
        // Off → no precompile dispatch, matching `getContractForAddress`
        // returning null.
        P256Verify => p.allow_tvm_osaka,
        // Post-quantum signatures: each address exists only while its scheme
        // is activated; the mixed multi-signature one with either scheme.
        VerifyFnDsa512 | BatchValidateFnDsa512 => p.allow_fn_dsa_512,
        ValidateMultiPqSig => p.allow_fn_dsa_512 || p.allow_ml_dsa_44,
    }
}

/// Returns true iff `addr` is dispatched as a precompile under the active
/// proposal set — java-tron's `PrecompiledContracts.getContractForAddress(addr)
/// != null`, which is exactly the test `OperationActions.exeCall`
/// (`OperationActions.java:1033-1041`) uses to choose
/// `Program.callToPrecompiledAddress` over `Program.callToAddress`.
///
/// This is deliberately NOT the interpreter's warm-address set: that set unions
/// every known precompile regardless of its gate, so it is strictly wider than
/// java's dispatch set and would mis-classify a gated-off address.
pub fn is_active_precompile(addr: &PrecompileAddress, p: &crate::proposals::ProposalSet) -> bool {
    PrecompileImpl::from_address(addr).is_some_and(|pre| precompile_enabled(pre, p))
}

impl PrecompileImpl {
    pub const fn address(self) -> PrecompileAddress {
        match self {
            Self::EcRecover => ADDR_ECRECOVER,
            Self::Sha256 => ADDR_SHA256,
            Self::Ripemd160 => ADDR_RIPEMD160,
            Self::Identity => ADDR_IDENTITY,
            Self::ModExp => ADDR_MODEXP,
            Self::Bn128Add => ADDR_BN128_ADD,
            Self::Bn128Mul => ADDR_BN128_MUL,
            Self::Bn128Pairing => ADDR_BN128_PAIRING,
            Self::BatchValidateSign => ADDR_BATCH_VALIDATE_SIGN,
            Self::ValidateMultiSign => ADDR_VALIDATE_MULTI_SIGN,
            Self::VerifyMintProof => ADDR_VERIFY_MINT_PROOF,
            Self::VerifyTransferProof => ADDR_VERIFY_TRANSFER_PROOF,
            Self::VerifyBurnProof => ADDR_VERIFY_BURN_PROOF,
            Self::MerkleHash => ADDR_MERKLE_HASH,
            Self::RewardBalance => ADDR_REWARD_BALANCE,
            Self::IsSrCandidate => ADDR_IS_SR_CANDIDATE,
            Self::VoteCount => ADDR_VOTE_COUNT,
            Self::UsedVoteCount => ADDR_USED_VOTE_COUNT,
            Self::ReceivedVoteCount => ADDR_RECEIVED_VOTE_COUNT,
            Self::TotalVoteCount => ADDR_TOTAL_VOTE_COUNT,
            Self::GetChainParameter => ADDR_GET_CHAIN_PARAMETER,
            Self::AvailableUnfreezeV2Size => ADDR_AVAILABLE_UNFREEZE_V2_SIZE,
            Self::UnfreezableBalanceV2 => ADDR_UNFREEZABLE_BALANCE_V2,
            Self::ExpireUnfreezeBalanceV2 => ADDR_EXPIRE_UNFREEZE_BALANCE_V2,
            Self::DelegatableResource => ADDR_DELEGATABLE_RESOURCE,
            Self::ResourceV2 => ADDR_RESOURCE_V2,
            Self::CheckUnDelegateResource => ADDR_CHECK_UN_DELEGATE_RESOURCE,
            Self::ResourceUsage => ADDR_RESOURCE_USAGE,
            Self::TotalResource => ADDR_TOTAL_RESOURCE,
            Self::TotalDelegatedResource => ADDR_TOTAL_DELEGATED_RESOURCE,
            Self::TotalAcquiredResource => ADDR_TOTAL_ACQUIRED_RESOURCE,
            Self::EthRipemd160 => ADDR_ETH_RIPEMD160,
            Self::Blake2F => ADDR_BLAKE2F,
            Self::P256Verify => ADDR_P256_VERIFY,
            Self::VerifyFnDsa512 => ADDR_VERIFY_FN_DSA_512,
            Self::BatchValidateFnDsa512 => ADDR_BATCH_VALIDATE_FN_DSA_512,
            Self::ValidateMultiPqSig => ADDR_VALIDATE_MULTI_PQ_SIG,
        }
    }

    /// Look up the precompile assigned to a given 20-byte address.
    pub fn from_address(addr: &PrecompileAddress) -> Option<Self> {
        ALL_PRECOMPILES.iter().copied().find(|p| &p.address() == addr)
    }

    /// Energy cost for this precompile call.
    ///
    /// java-tron charges precompiles their flat `getEnergyForData(data)` with
    /// NO dynamic-energy penalty: `Program.callToPrecompiledAddress`
    /// (Program.java:1737) compares `requiredEnergy = contract.getEnergyForData(
    /// data)` directly against the forwarded energy — the `ALLOW_DYNAMIC_ENERGY`
    /// per-contract scaling (`VM.getEnergyCost` → `adjustGasEnergyForDynamic`)
    /// only ever multiplies ordinary opcode costs, never a precompile call's
    /// `getEnergyForData`. The earlier penalty applied here was consensus-
    /// harmless (the factor is 0 for the precompile addresses, which are not
    /// `ALLOW_DYNAMIC_ENERGY`-tracked contracts) but did not match java.
    ///
    /// Use this at the boundary between the interpreter and the precompile: it's
    /// the consensus-correct energy charge. `ctx` is retained for signature
    /// stability (the dispatch site already holds it).
    pub fn effective_energy_cost(
        self,
        input: &[u8],
        ctx: &dyn EvmContext,
    ) -> Result<u64, crate::energy::EnergyError> {
        if matches!(self, Self::ModExp) && ctx.allow_tvm_osaka() {
            return Ok(modexp_energy_cost_tip7883(input));
        }
        Ok(self.energy_cost(input))
    }

    /// Compute the energy cost. Mirrors `getEnergyForData` in each
    /// java-tron precompile.
    pub fn energy_cost(self, input: &[u8]) -> u64 {
        match self {
            // Constants per java-tron.
            Self::IsSrCandidate => 20,
            Self::UsedVoteCount => 20,
            Self::ReceivedVoteCount => 20,
            Self::TotalVoteCount => 20,
            Self::AvailableUnfreezeV2Size => 50,
            Self::UnfreezableBalanceV2 => 50,
            Self::ExpireUnfreezeBalanceV2 => 50,
            Self::DelegatableResource => 50,
            Self::ResourceV2 => 50,
            Self::CheckUnDelegateResource => 50,
            Self::ResourceUsage => 50,
            Self::TotalResource => 50,
            Self::TotalDelegatedResource => 50,
            Self::TotalAcquiredResource => 50,
            Self::RewardBalance => 500,
            Self::VoteCount => 500,
            // java-tron `GetChainParameter.getEnergyForData` returns 50, not 500
            // (PrecompiledContracts.java) — a 10x over-charge that bit every
            // contract reading a chain parameter (e.g. SimpleEnergyV1: +450 per
            // call, +900 on its 2 calls).
            Self::GetChainParameter => 50,
            // 1 signature = 1500 energy; data layout has 5 header words + 6 words per sig
            Self::BatchValidateSign => {
                const WORD_SIZE: usize = 32;
                let total_words = input.len() / WORD_SIZE;
                if total_words < 5 {
                    return 0;
                }
                let entries = (total_words - 5) / 6;
                (entries as u64) * 1500
            }
            // java-tron `ValidateMultiSign.getEnergyForData` scales per signature:
            // `cnt = (data.length / WORD_SIZE - 5) / 5; return cnt * ENGERYPERSIGN`
            // (ENGERYPERSIGN = 1500). A flat 1500 over/under-charged depending on
            // the signature count. (Guard `< 5` words → 0, since the Rust subtraction
            // would underflow; java's negative-cnt case only arises on invalid input.)
            Self::ValidateMultiSign => {
                const WORD_SIZE: usize = 32;
                let total_words = input.len() / WORD_SIZE;
                if total_words < 5 {
                    return 0;
                }
                let entries = (total_words - 5) / 5;
                (entries as u64) * 1500
            }
            // Shielded zk-SNARK verifiers — flat costs per java-tron's
            // `PrecompiledContracts.VerifyMintProof.getEnergyForData`
            // (and Burn/Transfer/MerkleHash siblings). NO per-spend or
            // per-output scaling — the cost is constant regardless of
            // how many spends/outputs the transfer payload encodes.
            // Source: org/tron/core/vm/PrecompiledContracts.java (the
            // upstream commit pinned in vendored/java-tron/).
            Self::VerifyMintProof => 150_000,
            Self::VerifyTransferProof => 200_000,
            Self::VerifyBurnProof => 150_000,
            Self::MerkleHash => 500,
            // EVM-compat extras with java-tron's pinned costs.
            Self::Blake2F => blake2f_energy_cost(input),
            Self::P256Verify => 6_900,
            Self::VerifyFnDsa512 => crate::pq_precompiles::VERIFY_FN_DSA_512_ENERGY,
            Self::BatchValidateFnDsa512 => {
                crate::pq_precompiles::batch_validate_fn_dsa_512_energy(input)
            }
            Self::ValidateMultiPqSig => crate::pq_precompiles::validate_multi_pq_sig_energy(input),
            // java-tron `Ripempd160.getEnergyForData`: `600 + 120 per
            // 32-byte word (rounded up)`. Identical to revm's RIPEMD160
            // cost, but charged here because TRON's 0x03 output differs
            // from real ripemd160 (see `ripemd160_precompile`).
            Self::Ripemd160 => {
                600u64.saturating_add((input.len() as u64).div_ceil(32).saturating_mul(120))
            }
            // java-tron `EthRipemd160.getEnergyForData`: the same
            // `600 + 120 per 32-byte word (rounded up)` schedule as 0x03.
            // Kept as its own arm because the two addresses run different
            // digests and must never share an execute path.
            Self::EthRipemd160 => {
                600u64.saturating_add((input.len() as u64).div_ceil(32).saturating_mul(120))
            }
            // java-tron `ModExp.getEnergyForData` is permanently the
            // EIP-198 (Byzantium) formula — it never adopted EIP-2565,
            // so the energy is ~10x higher than revm's resolved
            // (≥ Berlin) cost. Computed locally to match java.
            Self::ModExp => modexp_energy_cost(input),
            // java `ECRecover.getEnergyForData` — flat, input-independent.
            Self::EcRecover => 3000,
            // The remaining standard EVM precompiles (Sha256, Identity,
            // Bn128Add, Bn128Mul, Bn128Pairing) are handled by the
            // interpreter — their execute() returns HandledByInterpreter
            // and the cost calculation lives in revm.
            _ => 0,
        }
    }

    /// Execute the precompile. Standard EVM precompiles return
    /// `PrecompileError::HandledByInterpreter`; shielded ZK return
    /// `PrecompileError::NotImplemented`.
    pub fn execute(
        self,
        input: &[u8],
        ctx: &dyn EvmContext,
    ) -> PrecompileResult {
        let result = self.execute_inner(input, ctx);
        maybe_trace_resource_precompile(self, input, ctx, &result);
        result
    }

    fn execute_inner(
        self,
        input: &[u8],
        ctx: &dyn EvmContext,
    ) -> PrecompileResult {
        match self {
            // === Implemented ===
            Self::BatchValidateSign => batch_validate_sign(input, ctx),
            Self::ValidateMultiSign => validate_multi_sign(input, ctx),
            Self::IsSrCandidate => is_sr_candidate(input, ctx),
            Self::VoteCount => vote_count(input, ctx),
            Self::UsedVoteCount => used_vote_count(input, ctx),
            Self::ReceivedVoteCount => received_vote_count(input, ctx),
            Self::TotalVoteCount => total_vote_count(input, ctx),
            Self::RewardBalance => reward_balance(ctx),
            Self::GetChainParameter => get_chain_parameter(input, ctx),
            Self::AvailableUnfreezeV2Size => available_unfreeze_v2_size(input, ctx),
            Self::UnfreezableBalanceV2 => unfreezable_balance_v2(input, ctx),
            Self::ExpireUnfreezeBalanceV2 => expire_unfreeze_balance_v2(input, ctx),
            Self::DelegatableResource => delegatable_resource(input, ctx),
            Self::ResourceV2 => resource_v2(input, ctx),
            Self::CheckUnDelegateResource => check_un_delegate_resource(input, ctx),
            Self::ResourceUsage => resource_usage_precompile(input, ctx),
            Self::TotalResource => total_resource(input, ctx),
            Self::TotalDelegatedResource => total_delegated_resource(input, ctx),
            Self::TotalAcquiredResource => total_acquired_resource(input, ctx),

            // TRON's 0x03 / 0x05 diverge from the standard EVM
            // precompiles, so they're implemented here rather than
            // deferred to the interpreter.
            Self::Ripemd160 => Ok(ripemd160_precompile(input)),
            Self::ModExp => modexp_precompile(input, ctx.allow_tvm_osaka()),

            // TRON's 0x01 returns the recovered address in the 21-byte form
            // and an empty payload on failure, so it can't defer upstream.
            Self::EcRecover => Ok(ecrecover_precompile(input)),

            // === Standard EVM (handled upstream) ===
            Self::Sha256
            | Self::Identity
            | Self::Bn128Add
            | Self::Bn128Mul
            | Self::Bn128Pairing => Err(PrecompileError::HandledByInterpreter),

            // `0x00020003` is where real ripemd160 lives on TRON; there is
            // no upstream precompile at that address, so it is implemented
            // here alongside the other Ethereum-compat extras.
            Self::EthRipemd160 => Ok(eth_ripemd160_precompile(input)),

            // === Shielded zk-SNARK precompiles — all four are implemented. ===
            Self::MerkleHash => merkle_hash_precompile(input),
            Self::VerifyMintProof => Ok(crate::shielded::verify_mint_proof(input)),
            Self::VerifyTransferProof => Ok(crate::shielded::verify_transfer_proof(input)),
            Self::VerifyBurnProof => Ok(crate::shielded::verify_burn_proof(input)),
            Self::Blake2F => blake2f_precompile(input),
            Self::P256Verify => Ok(p256_verify_precompile(input)),
            Self::VerifyFnDsa512 => Ok(crate::pq_precompiles::verify_fn_dsa_512(input)),
            Self::BatchValidateFnDsa512 => crate::pq_precompiles::batch_validate_fn_dsa_512(input),
            Self::ValidateMultiPqSig => crate::pq_precompiles::validate_multi_pq_sig(input, ctx),
        }
    }
}

/// `0x01000004` — Sapling `MerkleHash`. Wraps `tron_tvm::shielded::merkle_hash`.
fn merkle_hash_precompile(input: &[u8]) -> PrecompileResult {
    let Some((depth, lhs, rhs)) = crate::shielded::decode_merkle_hash_input(input) else {
        // java `MerkleHash.execute` (PrecompiledContracts.java:1686) catches a
        // short-input / bad-level throw and returns `Pair.of(false, EMPTY)`,
        // which `Program.callToPrecompiledAddress` (Program.java:1762-1768)
        // turns into `refundEnergy(0)` — spend ALL forwarded energy, push 0,
        // revert. Map that to `SpendAllRevert` (NOT a zero-cost revert, which is
        // reserved for the `Ok(false)`-style success-with-DATA_FALSE outputs).
        return Err(PrecompileError::SpendAllRevert);
    };
    Ok(crate::shielded::merkle_hash(depth, &lhs, &rhs).to_vec())
}

/// `0x0002_0009` — EIP-152 Blake2F compression. Input layout (213 bytes):
/// `[rounds(4 BE)|h(64 LE = 8×u64)|m(128 LE = 16×u64)|t(16 LE = 2×u64)|f(1)]`.
///
/// Energy cost for Blake2F. Mirrors java-tron's
/// `PrecompiledContracts.Blake2F.getEnergyForData`:
///
/// * Returns `0` if the input is malformed — exactly 213 bytes are
///   required AND `data[212]` must be 0 or 1 (the finalization flag).
///   A malformed input executes to an error and costs nothing.
/// * Otherwise returns the round count from `u32` BE of `data[0..4]`
///   (one energy per Blake2b round, matching EIP-152).
pub(crate) fn blake2f_energy_cost(input: &[u8]) -> u64 {
    const INPUT_LEN: usize = 213;
    if input.len() != INPUT_LEN || (input[212] & 0xFEu8) != 0 {
        return 0;
    }
    u32::from_be_bytes(input[0..4].try_into().unwrap()) as u64
}

/// Output: 64 bytes (the post-compression `h` state, little-endian).
/// Matches java-tron's `PrecompiledContracts.Blake2F.execute` byte-for-byte
/// by delegating to `revm::precompile::blake2::compress` for the actual
/// compression — same primitive, no re-implementation.
fn blake2f_precompile(input: &[u8]) -> PrecompileResult {
    const INPUT_LEN: usize = 213;
    // java `Blake2F.execute` (PrecompiledContracts.java:1898-1906) returns
    // `Pair.of(false, DataWord.ZERO().getData())` on a wrong length OR a bad
    // finalization flag (`data[212] & 0xFE != 0`). `Program.callToPrecompiledAddress`
    // (Program.java:1762-1768) maps a `false` precompile result to
    // `refundEnergy(0)` — spend ALL forwarded energy, push 0, revert. Map both
    // malformed cases to `SpendAllRevert` (NOT a zero-cost revert).
    if input.len() != INPUT_LEN {
        return Err(PrecompileError::SpendAllRevert);
    }
    // Finalization flag must be 0 or 1 (java-tron rejects anything else;
    // the bitmask `& 0xFE != 0` means any non-zero high bit).
    let f_byte = input[212];
    if f_byte & 0xFEu8 != 0 {
        return Err(PrecompileError::SpendAllRevert);
    }
    let f = f_byte == 1;

    let rounds = u32::from_be_bytes(input[0..4].try_into().unwrap());

    let mut h = [0u64; 8];
    for (i, chunk) in input[4..68].chunks_exact(8).enumerate() {
        h[i] = u64::from_le_bytes(chunk.try_into().unwrap());
    }
    let mut m = [0u64; 16];
    for (i, chunk) in input[68..196].chunks_exact(8).enumerate() {
        m[i] = u64::from_le_bytes(chunk.try_into().unwrap());
    }
    let t = [
        u64::from_le_bytes(input[196..204].try_into().unwrap()),
        u64::from_le_bytes(input[204..212].try_into().unwrap()),
    ];

    revm::precompile::blake2::compress(rounds, &mut h, &m, &t, f);

    let mut out = vec![0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    Ok(out)
}

/// `0x03` — TRON's RIPEMD160 quirk. Despite the address, java-tron's
/// `PrecompiledContracts.Ripempd160.execute` does NOT compute ripemd160:
/// it takes the first 20 bytes of `SHA256(input)` and returns
/// `SHA256(those 20 bytes)` — a 32-byte digest, left-aligned, no padding.
/// (The real ripemd160 lives at `0x00020003` / `EthRipemd160`.)
fn ripemd160_precompile(input: &[u8]) -> Vec<u8> {
    let first = sha256(input);
    sha256(&first[..20]).to_vec()
}

/// `0x00020003` — genuine RIPEMD-160, the address java-tron reserves for it
/// because 0x03 is occupied by the double-SHA256 quirk above. java's
/// `EthRipemd160.execute` wraps the digest in `new DataWord(result)`, and
/// `DataWord`'s constructor right-aligns any array shorter than 32 bytes,
/// so the 20-byte digest comes back left-padded with 12 zero bytes.
/// Always succeeds — java returns `Pair.of(true, ...)` unconditionally.
fn eth_ripemd160_precompile(input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; WORD_SIZE];
    out[12..].copy_from_slice(&ripemd160(input));
    out
}

/// java-tron `ModExp.parseLen` — the `idx`-th 32-byte big-endian length
/// word, run through `DataWord.intValueSafe` (saturates to
/// `Integer.MAX_VALUE` when more than 4 bytes are occupied or the value
/// would be negative as an `int`). Words past the end of `data` read as
/// zero (java's `parseBytes` right-pads).
fn modexp_parse_len(data: &[u8], idx: usize) -> usize {
    let off = idx * WORD_SIZE;
    let mut word = [0u8; WORD_SIZE];
    if off < data.len() {
        let n = (data.len() - off).min(WORD_SIZE);
        word[..n].copy_from_slice(&data[off..off + n]);
    }
    // intValueSafe: occupying more than 4 bytes, or a high bit in the
    // low 4 bytes (negative int), saturates to Integer.MAX_VALUE.
    if word[..28].iter().any(|&b| b != 0) || word[28] & 0x80 != 0 {
        return i32::MAX as usize;
    }
    u32::from_be_bytes(word[28..32].try_into().unwrap()) as usize
}

/// java-tron `BIUtil.addSafely` for the `int` offsets used in ModExp:
/// the sum saturates to `Integer.MAX_VALUE`.
fn modexp_add_safely(a: usize, b: usize) -> usize {
    a.saturating_add(b).min(i32::MAX as usize)
}

/// java-tron `ByteUtil.parseBytes(data, offset, len)` — `len` bytes from
/// `offset`, right-padded with zeros when `data` is too short; empty when
/// `offset >= data.len()` or `len == 0`.
fn modexp_parse_bytes(data: &[u8], offset: usize, len: usize) -> Vec<u8> {
    if offset >= data.len() || len == 0 {
        return Vec::new();
    }
    let mut out = vec![0u8; len];
    let avail = (data.len() - offset).min(len);
    out[..avail].copy_from_slice(&data[offset..offset + avail]);
    out
}

const MODEXP_ARGS_OFFSET: usize = 32 * 3;

/// java-tron `ModExp.getEnergyForData` — the permanent EIP-198 (Byzantium)
/// energy formula. java never adopted EIP-2565, so this is ~10x the gas
/// revm charges at the resolved (≥ Berlin) spec. The result is computed in
/// `i128` to avoid overflow and clamped to `i64` (`Long.MAX_VALUE` when it
/// would not fit), matching java's `BigInteger` math.
fn modexp_energy_cost(input: &[u8]) -> u64 {
    let base_len = modexp_parse_len(input, 0);
    let exp_len = modexp_parse_len(input, 1);
    let mod_len = modexp_parse_len(input, 2);

    // expHighBytes = parseBytes(data, ARGS_OFFSET + baseLen, min(expLen, 32)).
    let exp_high = modexp_parse_bytes(
        input,
        modexp_add_safely(MODEXP_ARGS_OFFSET, base_len),
        exp_len.min(32),
    );

    let mult_complexity = modexp_mult_complexity(base_len.max(mod_len));
    let adj_exp_len = modexp_adjusted_exp_length(&exp_high, exp_len);

    // energy = multComplexity * max(adjExpLen, 1) / GQUAD_DIVISOR(=20).
    let energy = (mult_complexity as i128)
        .saturating_mul(adj_exp_len.max(1) as i128)
        / 20;
    if energy >= i64::MAX as i128 {
        i64::MAX as u64
    } else {
        energy as u64
    }
}

/// java-tron `ModExp.getMultComplexity(x)` where `x = max(baseLen, modLen)`.
fn modexp_mult_complexity(x: usize) -> i128 {
    let x = x as i128;
    let x2 = x * x;
    if x <= 64 {
        x2
    } else if x <= 1024 {
        x2 / 4 + 96 * x - 3072
    } else {
        x2 / 16 + 480 * x - 199680
    }
}

/// java-tron `ModExp.getAdjustedExponentLength(expHighBytes, expLen)`.
/// `highestBit` is the index of the highest set bit across `expHighBytes`
/// (0 when none are set); for `expLen > 32` the high 8*(expLen-32) bits
/// are added.
fn modexp_adjusted_exp_length(exp_high: &[u8], exp_len: usize) -> i128 {
    // numberOfLeadingZeros over the big-endian byte array.
    let leading_zeros = exp_high
        .iter()
        .position(|&b| b != 0)
        .map(|i| i * 8 + (exp_high[i].leading_zeros() as usize))
        .unwrap_or(exp_high.len() * 8);
    let mut highest_bit = (8 * exp_high.len()).saturating_sub(leading_zeros);
    if highest_bit > 0 {
        highest_bit -= 1;
    }
    if exp_len <= 32 {
        highest_bit as i128
    } else {
        8 * (exp_len as i128 - 32) + highest_bit as i128
    }
}

/// Largest `baseLen` / `expLen` / `modLen` MODEXP accepts under Osaka
/// (TIP-7823 / EIP-7823).
const MODEXP_UPPER_BOUND: usize = 1024;

/// java-tron `ModExp.getEnergyTIP7883` — the Osaka (EIP-7883) schedule:
/// `max(500, multComplexity * iterationCount)`, where `multComplexity` is 16
/// up to 32-byte operands and `2 * ceil(maxLen / 8)^2` beyond, and exponents
/// longer than 32 bytes count 16 per extra byte (8 under EIP-198). Clamped to
/// `Long.MAX_VALUE` like the legacy formula.
fn modexp_energy_cost_tip7883(input: &[u8]) -> u64 {
    let base_len = modexp_parse_len(input, 0);
    let exp_len = modexp_parse_len(input, 1);
    let mod_len = modexp_parse_len(input, 2);

    let exp_high = modexp_parse_bytes(
        input,
        modexp_add_safely(MODEXP_ARGS_OFFSET, base_len),
        exp_len.min(32),
    );

    let max_len = base_len.max(mod_len) as i128;
    let mult_complexity: i128 = if max_len <= 32 {
        16
    } else {
        let words = (max_len + 7) / 8;
        2 * words * words
    };

    let leading_zeros = exp_high
        .iter()
        .position(|&b| b != 0)
        .map(|i| i * 8 + (exp_high[i].leading_zeros() as usize))
        .unwrap_or(exp_high.len() * 8);
    let mut highest_bit = (8 * exp_high.len()).saturating_sub(leading_zeros) as i128;
    if highest_bit > 0 {
        highest_bit -= 1;
    }
    let iteration_count = if exp_len <= 32 {
        highest_bit
    } else {
        16 * (exp_len as i128 - 32) + highest_bit
    }
    .max(1);

    let energy = mult_complexity * iteration_count;
    if energy < 500 {
        500
    } else if energy >= i64::MAX as i128 {
        i64::MAX as u64
    } else {
        energy as u64
    }
}

/// `0x05` — modular exponentiation. The energy is java's EIP-198 cost
/// (see `modexp_energy_cost`; TIP-7883 under Osaka); the OUTPUT bytes mirror
/// java-tron's `ModExp.execute` exactly: parse `base`/`exp`/`mod` as
/// unsigned big-endian and return `base^exp mod m` left-padded to `modLen`
/// bytes. A zero modulus yields empty bytes, or `modLen` zero bytes under
/// Osaka (TIP-871). Under Osaka any length above 1024 is a failure result
/// (TIP-7823), which spends the forwarded energy.
fn modexp_precompile(input: &[u8], osaka: bool) -> PrecompileResult {
    let base_len = modexp_parse_len(input, 0);
    let exp_len = modexp_parse_len(input, 1);
    let mod_len = modexp_parse_len(input, 2);

    if osaka
        && (base_len > MODEXP_UPPER_BOUND
            || exp_len > MODEXP_UPPER_BOUND
            || mod_len > MODEXP_UPPER_BOUND)
    {
        return Err(PrecompileError::SpendAllRevert);
    }

    let base = modexp_parse_bytes(input, MODEXP_ARGS_OFFSET, base_len);
    let exp = modexp_parse_bytes(
        input,
        modexp_add_safely(MODEXP_ARGS_OFFSET, base_len),
        exp_len,
    );
    let modulus = modexp_parse_bytes(
        input,
        modexp_add_safely(modexp_add_safely(MODEXP_ARGS_OFFSET, base_len), exp_len),
        mod_len,
    );

    // java `isZero(mod)` → empty output pre-Osaka (NOT modLen zeros);
    // TIP-871 makes it `modLen` zero bytes.
    if modulus.iter().all(|&b| b == 0) {
        return Ok(if osaka { vec![0u8; mod_len] } else { Vec::new() });
    }

    // `aurora_engine_modexp::modexp` returns the stripped big-endian
    // result (the same primitive revm uses). Left-pad to `modLen`,
    // matching java's `adjRes` length adjustment.
    let res = aurora_engine_modexp::modexp(&base, &exp, &modulus);
    Ok(if res.len() >= mod_len {
        res
    } else {
        let mut adj = vec![0u8; mod_len];
        adj[mod_len - res.len()..].copy_from_slice(&res);
        adj
    })
}

/// TIP-854 (`PrecompiledContracts.isValidAbiEncoding`): under Osaka the
/// signature precompiles only accept calldata that is whole 32-byte words,
/// `header_words` of head, then a positive whole number of `item_words`
/// items.
fn is_canonical_sig_abi(data: &[u8], header_words: usize, item_words: usize) -> bool {
    if data.len() % WORD_SIZE != 0 {
        return false;
    }
    let tail = data.len() as i64 - (header_words * WORD_SIZE) as i64;
    tail > 0 && tail % (item_words * WORD_SIZE) as i64 == 0
}

/// `0x0000_0100` — EIP-7951 P256Verify (ECDSA over secp256r1 = NIST P-256).
///
/// Input layout (160 bytes): `[hash(32) | r(32) | s(32) | Qx(32) | Qy(32)]`.
///
/// Output: 32-byte word `0x...01` on successful verification, empty bytes
/// on any failure (per EIP-7951 the precompile never reverts). Mirrors
/// java-tron's `PrecompiledContracts.P256Verify` byte-for-byte.
#[allow(deprecated)] // GenericArray 0.x is the version p256 0.13 pins
fn p256_verify_precompile(input: &[u8]) -> Vec<u8> {
    use p256::ecdsa::{signature::hazmat::PrehashVerifier, Signature, VerifyingKey};
    use p256::elliptic_curve::generic_array::GenericArray;
    use p256::elliptic_curve::sec1::FromEncodedPoint;
    use p256::{AffinePoint, EncodedPoint};

    const INPUT_LEN: usize = 160;
    if input.len() != INPUT_LEN {
        return Vec::new();
    }
    let hash = &input[0..32];
    let r_bytes = GenericArray::clone_from_slice(&input[32..64]);
    let s_bytes = GenericArray::clone_from_slice(&input[64..96]);
    let qx = GenericArray::clone_from_slice(&input[96..128]);
    let qy = GenericArray::clone_from_slice(&input[128..160]);

    // Reject the (0, 0) "identity-like" public key explicitly — java-tron
    // does this before handing off to BouncyCastle. The other range
    // checks (r, s in [1, n-1]; Qx, Qy in [0, p-1]; on-curve) all fall
    // out of Signature::from_scalars / AffinePoint::from_encoded_point.
    if qx.iter().all(|b| *b == 0) && qy.iter().all(|b| *b == 0) {
        return Vec::new();
    }
    let encoded = EncodedPoint::from_affine_coordinates(&qx, &qy, false);
    let affine = match Option::<AffinePoint>::from(AffinePoint::from_encoded_point(&encoded)) {
        Some(p) => p,
        None => return Vec::new(),
    };
    let vk = match VerifyingKey::from_affine(affine) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let signature = match Signature::from_scalars(r_bytes, s_bytes) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    match vk.verify_prehash(hash, &signature) {
        Ok(()) => {
            let mut out = vec![0u8; 32];
            out[31] = 1;
            out
        }
        Err(_) => Vec::new(),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PrecompileError {
    #[error("input has wrong length: got {got}, expected {expected}")]
    BadInputLength { got: usize, expected: usize },
    #[error("malformed input")]
    Malformed,
    /// java-tron's precompile returned `Pair.of(false, ...)` — an explicit
    /// failure result, not a throw. `Program.callToPrecompiledAddress`
    /// (Program.java:1762-1768) maps that to `refundEnergy(0,
    /// CALL_PRE_COMPILED)` + `stackPushZero()`: the energy forwarded to the
    /// call is consumed in full, a zero is pushed, and the CALLING frame
    /// continues with the rest of its own budget intact.
    ///
    /// Produced by `MerkleHash` (bad level / short input) and `Blake2F`
    /// (wrong length / bad finalization flag). The interpreter bridge
    /// (`evm.rs::dispatch_tron`) maps it to a revert consuming the whole
    /// forwarded `gas_limit`, NOT to a zero-cost revert (which is reserved
    /// for the success-with-false `Ok(..)` precompile outputs).
    ///
    /// Distinct from [`PrecompileError::UncaughtThrow`], where java raises
    /// an exception instead of returning a value.
    #[error("precompile returned failure: spend the forwarded energy and revert")]
    SpendAllRevert,
    /// java-tron's `MUtil.checkCPUTime*` threw a deterministic
    /// `OutOfTimeException` inside the precompile body. Transaction-fatal:
    /// `VM.play` rethrows it through every frame and `VMActuator.execute`
    /// settles it with `spendAllEnergy()` and `contractResult OUT_OF_TIME`.
    /// The interpreter bridge maps it to `InstructionResult::TronOutOfTime`.
    #[error("deterministic OutOfTimeException: the whole transaction fails OUT_OF_TIME")]
    OutOfTime,
    /// An access that throws an *uncaught* exception in java-tron's
    /// precompile body — e.g. an out-of-range `words[]` index or an
    /// `Arrays.copyOfRange` past the end of the call data in
    /// `ValidateMultiSign`, whose try-block starts only after those
    /// statements. The resulting `ArrayIndexOutOfBoundsException` escapes
    /// `Program.callToPrecompiledAddress` (which does not wrap
    /// `contract.execute`) into `VM.java`, whose `catch (RuntimeException)`
    /// runs `program.spendAllEnergy()` on the frame that executed the CALL
    /// and halts it.
    ///
    /// The interpreter bridge maps this to
    /// `InstructionResult::PrecompileThrow`, which spends the CALLING
    /// frame's entire remaining energy and terminates it — no stack push, no
    /// return data. It is NOT transaction-fatal: `VM.play`'s outer catch
    /// turns it into `setRuntimeFailure`, and `Program.callToAddress`
    /// (Program.java:1156-1170) lets a parent frame push zero and continue.
    #[error("uncaught precompile throw: spend the calling frame's energy and halt")]
    UncaughtThrow,
    #[error("context error: {0}")]
    Context(#[from] EvmContextError),
    #[error("handled by the EVM interpreter, not here")]
    HandledByInterpreter,
    #[error("not yet implemented: {0}")]
    NotImplemented(&'static str),
}

// =============================================================================
// Helpers
// =============================================================================

const WORD_SIZE: usize = 32;

/// TRON's address prefix byte (java `Constant.ADD_PRE_FIX_BYTE_MAINNET`).
const TRON_ADDR_PREFIX: u8 = 0x41;

/// Big-endian 32-byte representation of a signed `i64`. java-tron's
/// `longTo32Bytes` — sign-extends.
fn long_to_32_bytes(v: i64) -> Vec<u8> {
    let mut out = vec![0u8; WORD_SIZE];
    let bytes = v.to_be_bytes();
    // Sign-extend: for v < 0, fill high bytes with 0xff.
    if v < 0 {
        for b in &mut out[..24] {
            *b = 0xff;
        }
    }
    out[24..].copy_from_slice(&bytes);
    out
}

/// `dataBoolean(true) = [0x..0x01]` (32 bytes, last byte = 0/1).
pub(crate) fn data_boolean(v: bool) -> Vec<u8> {
    let mut out = vec![0u8; WORD_SIZE];
    out[31] = u8::from(v);
    out
}

/// java-tron `DataWord.longValueSafe()` — the low 64 bits as a signed long,
/// saturated to `i64::MAX` when the word occupies more than 8 bytes (so an
/// out-of-range `amount`/`type` clamps instead of wrapping).
fn word_to_long_safe(word: &[u8; WORD_SIZE]) -> i64 {
    if word[..24].iter().any(|&b| b != 0) {
        return i64::MAX;
    }
    let v = i64::from_be_bytes(word[24..32].try_into().unwrap());
    if v < 0 {
        i64::MAX
    } else {
        v
    }
}

/// Decode a 32-byte word as a TRON address: take the last 20 bytes and
/// prepend the mainnet `0x41` prefix. Matches java-tron's
/// `DataWord.toTronAddress`.
pub(crate) fn word_to_tron_address(word: &[u8; WORD_SIZE]) -> Address {
    let mut buf = [0u8; ADDRESS_LENGTH];
    buf[0] = 0x41;
    buf[1..].copy_from_slice(&word[12..32]);
    Address::from_raw(buf)
}

/// Split `input` into 32-byte words. Trailing partial bytes are zero-padded.
pub(crate) fn parse_words(input: &[u8]) -> Vec<[u8; WORD_SIZE]> {
    let mut out = Vec::with_capacity(input.len().div_ceil(WORD_SIZE));
    for chunk in input.chunks(WORD_SIZE) {
        let mut w = [0u8; WORD_SIZE];
        w[..chunk.len()].copy_from_slice(chunk);
        out.push(w);
    }
    out
}

// =============================================================================
// IsSrCandidate (0x01000006)
// =============================================================================

fn is_sr_candidate(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    if input.len() != WORD_SIZE {
        // java-tron returns false for malformed input rather than erroring.
        return Ok(data_boolean(false));
    }
    let mut word = [0u8; WORD_SIZE];
    word.copy_from_slice(input);
    let addr = word_to_tron_address(&word);
    let exists = ctx.get_witness(&addr)?.is_some();
    Ok(data_boolean(exists))
}

// =============================================================================
// VoteCount (0x01000007)
// =============================================================================

fn vote_count(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    if input.len() != 2 * WORD_SIZE {
        return Ok(long_to_32_bytes(0));
    }
    let words = parse_words(input);
    let voter = word_to_tron_address(&words[0]);
    let witness = word_to_tron_address(&words[1]);

    let mut total = 0i64;
    if let Some(account) = ctx.get_account(&voter)? {
        for v in account.votes {
            if v.vote_address == witness.as_bytes() {
                total = total.saturating_add(v.vote_count);
            }
        }
    }
    Ok(long_to_32_bytes(total))
}

// =============================================================================
// UsedVoteCount (0x01000008): total votes the caller has cast
// =============================================================================

fn used_vote_count(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    if input.len() != WORD_SIZE {
        return Ok(long_to_32_bytes(0));
    }
    let mut word = [0u8; WORD_SIZE];
    word.copy_from_slice(input);
    let addr = word_to_tron_address(&word);
    let mut total = 0i64;
    if let Some(account) = ctx.get_account(&addr)? {
        for v in account.votes {
            total = total.saturating_add(v.vote_count);
        }
    }
    Ok(long_to_32_bytes(total))
}

// =============================================================================
// ReceivedVoteCount (0x01000009): votes received by a witness
// =============================================================================

fn received_vote_count(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    if input.len() != WORD_SIZE {
        return Ok(long_to_32_bytes(0));
    }
    let mut word = [0u8; WORD_SIZE];
    word.copy_from_slice(input);
    let addr = word_to_tron_address(&word);
    let count = ctx
        .get_witness(&addr)?
        .map(|w| w.vote_count)
        .unwrap_or(0);
    Ok(long_to_32_bytes(count))
}

// =============================================================================
// TotalVoteCount (0x0100000a): the queried account's TRON Power (in TRX)
// =============================================================================

/// Despite the name, java-tron's `PrecompiledContracts.TotalVoteCount` returns
/// the **TRON Power of the account named in the input**, divided by
/// `TRX_PRECISION` — i.e. the total voting weight that account may cast, not a
/// sum of witness vote counts. The input is a single 32-byte word holding the
/// address; a missing/wrong-length input or an absent account yields 0.
///
/// The power source matches java's `getAllTronPower()`/`getTronPower()` switch:
/// when `supportUnfreezeDelay()` (`UNFREEZE_DELAY_DAYS > 0`) **and**
/// `supportAllowNewResourceModel()` (`ALLOW_NEW_RESOURCE_MODEL == 1`) are both
/// active it uses `getAllTronPower()`, otherwise `getTronPower()`. Mainnet runs
/// with `ALLOW_NEW_RESOURCE_MODEL = 0`, so the legacy `getTronPower()` path is
/// the live one — the same source the VOTEWITNESS validation caps against.
fn total_vote_count(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    let addr = match parse_address_only(input) {
        Some(a) => a,
        None => return Ok(long_to_32_bytes(0)),
    };
    let account = match ctx.get_account(&addr)? {
        Some(a) => a,
        None => return Ok(long_to_32_bytes(0)),
    };
    let support_unfreeze_delay =
        ctx.chain_parameter_long(b"UNFREEZE_DELAY_DAYS")?.unwrap_or(0) > 0;
    let support_new_resource_model =
        ctx.chain_parameter_long(b"ALLOW_NEW_RESOURCE_MODEL")?.unwrap_or(0) == 1;
    let tron_power = if support_unfreeze_delay && support_new_resource_model {
        crate::votes::all_tron_power(&account)
    } else {
        crate::votes::tron_power(&account)
    };
    Ok(long_to_32_bytes(tron_power / crate::votes::TRX_PRECISION))
}

// =============================================================================
// RewardBalance (0x01000005): pending reward for caller
// =============================================================================

fn reward_balance(ctx: &dyn EvmContext) -> PrecompileResult {
    // Mirrors java-tron's `MortgageService.queryReward`. The default
    // `EvmContext::query_reward` returns just `Account.allowance`;
    // chainbase-backed contexts override with the full Vi-accumulator
    // walk that adds in unclaimed per-cycle rewards.
    let caller = ctx.caller();
    let total = ctx.query_reward(&caller)?;
    Ok(long_to_32_bytes(total))
}

// =============================================================================
// GetChainParameter (0x0100000b)
// =============================================================================

/// java-tron `GetChainParameter` — `ChainParameterEnum.fromCode(code)`. Only
/// SIX codes exist (java's enum); everything else (and code 0) returns 0. The
/// earlier mapping used a completely different, invented code table (code 3 →
/// TRANSACTION_FEE instead of TOTAL_ENERGY_CURRENT_LIMIT, etc.), so every
/// energy-rental contract that read the energy limit/weight here got garbage
/// and reverted "not enough energy".
fn get_chain_parameter(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    if input.len() != WORD_SIZE {
        return Ok(long_to_32_bytes(0));
    }
    let mut word = [0u8; WORD_SIZE];
    word.copy_from_slice(input);
    let code = word_to_long_safe(&word);
    let value = match code {
        // 1 TOTAL_NET_LIMIT — getTotalNetLimit() (init default 43_200_000_000).
        1 => ctx
            .chain_parameter_long(b"TOTAL_NET_LIMIT")?
            .unwrap_or(43_200_000_000),
        // 2 TOTAL_NET_WEIGHT
        2 => ctx.chain_parameter_long(b"TOTAL_NET_WEIGHT")?.unwrap_or(0),
        // 3 TOTAL_ENERGY_CURRENT_LIMIT
        3 => ctx
            .chain_parameter_long(b"TOTAL_ENERGY_CURRENT_LIMIT")?
            .unwrap_or(0),
        // 4 TOTAL_ENERGY_WEIGHT
        4 => ctx.chain_parameter_long(b"TOTAL_ENERGY_WEIGHT")?.unwrap_or(0),
        // 5 UNFREEZE_DELAY_DAYS
        5 => ctx.chain_parameter_long(b"UNFREEZE_DELAY_DAYS")?.unwrap_or(0),
        // 0 INVALID_PARAMETER_KEY + any unknown code → 0.
        _ => 0,
    };
    Ok(long_to_32_bytes(value))
}

// =============================================================================
// Signature-array (Solidity `bytes[]`) parsing + recovery
// =============================================================================

const SIG_LENGTH: usize = 65;

/// java-tron `DataWord.intValueSafe()` — the low 32 bits as a non-negative
/// `int`, saturated to `Integer.MAX_VALUE` when the word occupies more than
/// 4 bytes or the low word would read as a negative `int`.
pub(crate) fn word_int_value_safe(word: &[u8; WORD_SIZE]) -> usize {
    if word[..28].iter().any(|&b| b != 0) || word[28] & 0x80 != 0 {
        return i32::MAX as usize;
    }
    u32::from_be_bytes(word[28..32].try_into().unwrap()) as usize
}

/// java-tron `ByteUtil.extractBytes(data, offset, len)` =
/// `Arrays.copyOfRange(data, offset, offset + len)`: `len` bytes from
/// `offset`, zero-padded when the slice runs past the end of `data`.
/// Returns `None` when `offset > data.len()` (java throws
/// `ArrayIndexOutOfBoundsException`, which fails the whole call).
fn extract_bytes(data: &[u8], offset: usize, len: usize) -> Option<Vec<u8>> {
    if offset > data.len() {
        return None;
    }
    let mut out = vec![0u8; len];
    let avail = (data.len() - offset).min(len);
    out[..avail].copy_from_slice(&data[offset..offset + avail]);
    Some(out)
}

/// java-tron `PrecompiledContracts.extractSigArray` — the
/// `allowTvmSelfdestructRestriction` (proposal #94, active on mainnet) path
/// for parsing the signature `bytes[]`. `offset` is the array-head word
/// index (`words[i].intValueSafe() / WORD_SIZE`). The `len` word is at
/// `offset`; the `N` words after it are per-element relative byte offsets,
/// and each 65-byte signature is read from
/// `(bytesOffset + offset + 2) * WORD_SIZE` in the raw input.
///
/// Returns `None` if any element word index is out of range or a 65-byte
/// signature read would start past the end of `data` — both throw an
/// `ArrayIndexOutOfBoundsException` in java (`words[...]` /
/// `Arrays.copyOfRange`). This throw is OUTSIDE `ValidateMultiSign`'s
/// try-block but INSIDE `BatchValidateSign.doExecute`'s, so each caller
/// maps `None` differently: `BatchValidateSign` returns the caught
/// all-zero word, while `ValidateMultiSign` propagates
/// [`PrecompileError::UncaughtThrow`].
pub(crate) fn extract_sig_array(words: &[[u8; WORD_SIZE]], offset: usize, data: &[u8]) -> Option<Vec<Vec<u8>>> {
    if words.is_empty() || offset > words.len() - 1 {
        return Some(Vec::new());
    }
    let len = word_int_value_safe(&words[offset]);
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let ptr_word = words.get(offset + i + 1)?;
        let bytes_offset = word_int_value_safe(ptr_word) / WORD_SIZE;
        let read_at = bytes_offset
            .saturating_add(offset)
            .saturating_add(2)
            .saturating_mul(WORD_SIZE);
        out.push(extract_bytes(data, read_at, SIG_LENGTH)?);
    }
    Some(out)
}

/// One element of a pre-#94 `bytes[]`. `real` is the portion actually present
/// in the call data; `declared_len` is the value of the element's length word.
/// java materialises `declared_len` bytes via `Arrays.copyOfRange`, zero-padding
/// past the end of the call data — `real` plus that implied padding is the same
/// value without allocating an attacker-controlled length.
struct BytesElem {
    real: Vec<u8>,
    declared_len: usize,
}

/// Two pre-#94 elements are equal iff their zero-extensions are: the same
/// declared length, and the shorter `real` a prefix of the longer whose
/// remaining bytes are all zero.
fn elems_equal(a: &BytesElem, b: &BytesElem) -> bool {
    if a.declared_len != b.declared_len {
        return false;
    }
    let (short, long) = if a.real.len() <= b.real.len() {
        (a, b)
    } else {
        (b, a)
    };
    long.real[..short.real.len()] == short.real[..]
        && long.real[short.real.len()..].iter().all(|&x| x == 0)
}

/// java-tron `PrecompiledContracts.extractBytesArray` — the parser used
/// BEFORE `allowTvmSelfdestructRestriction` (proposal #94). Identical to
/// [`extract_sig_array`] except that each element carries its own declared
/// length word at `words[offset + bytesOffset + 1]` instead of the fixed
/// `SIG_LENGTH`.
///
/// Returns `None` where java throws: an out-of-range element pointer or
/// length word (`words[...]`), or a read starting past the end of the call
/// data (`Arrays.copyOfRange`). `ValidateMultiSign` maps that to a spend-all
/// revert; `BatchValidateSign` catches it and returns the all-zero word.
fn extract_bytes_array(
    words: &[[u8; WORD_SIZE]],
    offset: usize,
    data: &[u8],
) -> Option<Vec<BytesElem>> {
    if words.is_empty() || offset > words.len() - 1 {
        return Some(Vec::new());
    }
    let len = word_int_value_safe(&words[offset]);
    // NOT `with_capacity(len)`: `len` is attacker-controlled up to i32::MAX.
    let mut out = Vec::new();
    for i in 0..len {
        let ptr_word = words.get(offset + i + 1)?;
        let bytes_offset = word_int_value_safe(ptr_word) / WORD_SIZE;
        let len_word = words.get(offset.checked_add(bytes_offset)?.checked_add(1)?)?;
        let declared_len = word_int_value_safe(len_word);
        let read_at = bytes_offset
            .saturating_add(offset)
            .saturating_add(2)
            .saturating_mul(WORD_SIZE);
        if read_at > data.len() {
            return None;
        }
        let real_len = declared_len.min(data.len() - read_at);
        out.push(BytesElem {
            real: data[read_at..read_at + real_len].to_vec(),
            declared_len,
        });
    }
    Some(out)
}

/// Recover the signer from a pre-#94 `bytes[]` element, applying java's
/// length rule: `recoverAddrBySign` rejects anything shorter than
/// `SIG_LENGTH` outright (`sign.length < 65` → empty address → weight 0).
/// A longer or truncated-by-call-data element is read as its first 65
/// bytes, zero-padded where the call data ran out.
fn recover_addr_by_elem(elem: &BytesElem, hash: &[u8; WORD_SIZE]) -> Option<[u8; 20]> {
    if elem.declared_len < SIG_LENGTH {
        return None;
    }
    let mut sig = [0u8; SIG_LENGTH];
    let n = elem.real.len().min(SIG_LENGTH);
    sig[..n].copy_from_slice(&elem.real[..n]);
    recover_addr_by_sign(&sig, hash)
}

/// java-tron `recoverAddrBySign` — recover the signer's 20-byte (EVM-style,
/// low 20 of the keccak of the pubkey) address from a 65-byte `[r|s|v]`
/// signature over `hash`. Returns `None` on any failure (empty/short sig,
/// invalid components, recovery error) so the caller skips it (java returns
/// an empty address, which matches no permission key / address).
pub(crate) fn recover_addr_by_sign(sign: &[u8], hash: &[u8; WORD_SIZE]) -> Option<[u8; 20]> {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    if sign.len() < SIG_LENGTH {
        return None;
    }
    let mut rs = [0u8; 64];
    rs.copy_from_slice(&sign[0..64]);
    let v = sign[64];
    let recid = if v >= 27 { v - 27 } else { v };
    let mut rec_id = RecoveryId::try_from(recid).ok()?;
    let mut sig = Signature::from_slice(&rs).ok()?;
    // java bounds `s` only by the group order (`ECDSASignature.validateComponents`
    // requires `1 <= s < n`), so a high-s signature recovers normally. k256
    // refuses to recover from one, so fold it to its low-s equivalent and flip
    // the recovery parity: with `s' = n - s` the recovered point is `-R`, and
    // `r^-1 * (s'(-R) - eG)` is the same key as `r^-1 * (sR - eG)`.
    if let Some(normalized) = sig.normalize_s() {
        sig = normalized;
        rec_id = RecoveryId::try_from(rec_id.to_byte() ^ 1).ok()?;
    }
    let vk = VerifyingKey::recover_from_prehash(hash, &sig, rec_id).ok()?;
    let enc = vk.to_encoded_point(false);
    let pub_bytes = enc.as_bytes();
    if pub_bytes.len() != 65 {
        return None;
    }
    let pub_hash = keccak256(&pub_bytes[1..]);
    let mut low20 = [0u8; 20];
    low20.copy_from_slice(&pub_hash[12..32]);
    Some(low20)
}

/// secp256k1 group order — java `ECKey.SECP256K1N`.
const SECP256K1_N: [u8; WORD_SIZE] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// java `ECDSASignature.validateComponents` bounds on `r` / `s`: non-zero and
/// strictly below the group order.
fn is_valid_signature_scalar(x: &[u8; WORD_SIZE]) -> bool {
    x.iter().any(|b| *b != 0) && x[..] < SECP256K1_N[..]
}

/// java-tron `ECRecover.execute` (`PrecompiledContracts.java`), flat 3000
/// energy. Two divergences from the standard EVM precompile:
///
///   * the recovered address goes through `Hash.sha3omit12`, which returns
///     TRON's 21-byte form, so the output word carries the prefix byte at
///     index 11 rather than a twelfth zero;
///   * every failure path returns an EMPTY byte array, not a zero word —
///     java builds the result only on success and otherwise falls through to
///     `EMPTY_BYTE_ARRAY`.
fn ecrecover_precompile(input: &[u8]) -> Vec<u8> {
    // java copies `h`, `v` and `r` out of the input with `System.arraycopy`,
    // which throws below 96 bytes; the surrounding catch turns that into the
    // empty result.
    if input.len() < 96 {
        return Vec::new();
    }
    let mut h = [0u8; WORD_SIZE];
    h.copy_from_slice(&input[0..32]);
    let v = &input[32..64];
    let mut r = [0u8; WORD_SIZE];
    r.copy_from_slice(&input[64..96]);
    // `sLength` is `data.length - 96` below 128 bytes, and the copy targets
    // offset 0, so a truncated `s` is left-aligned and zero-filled.
    let s_len = if input.len() < 128 { input.len() - 96 } else { 32 };
    let mut s = [0u8; WORD_SIZE];
    s[..s_len].copy_from_slice(&input[96..96 + s_len]);

    // java `validateV` — every byte above the last must be zero.
    if v[..WORD_SIZE - 1].iter().any(|b| *b != 0) {
        return Vec::new();
    }
    // java `ECDSASignature.validateComponents` — `v` is exactly 27 or 28.
    let v_byte = v[WORD_SIZE - 1];
    if v_byte != 27 && v_byte != 28 {
        return Vec::new();
    }
    if !is_valid_signature_scalar(&r) || !is_valid_signature_scalar(&s) {
        return Vec::new();
    }

    let mut sig = [0u8; SIG_LENGTH];
    sig[..32].copy_from_slice(&r);
    sig[32..64].copy_from_slice(&s);
    sig[64] = v_byte;
    match recover_addr_by_sign(&sig, &h) {
        Some(addr20) => {
            let mut out = vec![0u8; WORD_SIZE];
            out[11] = TRON_ADDR_PREFIX;
            out[12..].copy_from_slice(&addr20);
            out
        }
        None => Vec::new(),
    }
}

// =============================================================================
// BatchValidateSign (0x09)
// =============================================================================
//
// ABI (java-tron `BatchValidateSign.doExecute`):
//   word[0]    = hash to verify
//   word[1]    = byte offset to the signature `bytes[]` array
//   word[2]    = byte offset to the address `bytes32[]` array
//   ...        = the two arrays, encoded per Solidity ABI (offset indirection
//                for `bytes[]`, contiguous words for `bytes32[]`)
//
// Returns a 32-byte word where byte `i` is 1 iff signature `i` recovers to
// addresses[i], 0 otherwise. On any malformed input it returns the all-zero
// word (java's `execute` catches every Throwable and returns `new byte[32]`).

fn batch_validate_sign(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    const MAX_SIZE: usize = 16;

    // TIP-854: java `doExecute` returns `Pair.of(false, EMPTY)` for
    // non-canonical calldata (5 header words + 6 words per signature) — a
    // failure result, not a caught throw.
    if ctx.allow_tvm_osaka() && !is_canonical_sig_abi(input, 5, 6) {
        return Err(PrecompileError::SpendAllRevert);
    }

    // java `DataWord.parseArray` floors `len = data.length / WORD_SIZE`,
    // discarding any trailing partial word; `parse_words` rounds up. Truncate
    // to the floor count so `words.len()` and every `words[i]` access match
    // java's array exactly. (BatchValidateSign catches all throws and returns
    // the all-zero word, so the floor count only affects which path produces
    // that word, never the result.)
    let word_count = input.len() / WORD_SIZE;
    let parsed = parse_words(input);
    let words = &parsed[..word_count];
    if words.len() < 5 {
        return Ok(data_boolean(false));
    }

    let hash = words[0];
    // Array heads: java reads `words[wordIdx].intValueSafe()` where
    // `wordIdx = words[1|2].intValueSafe() / WORD_SIZE`.
    let sig_head_idx = word_int_value_safe(&words[1]) / WORD_SIZE;
    let addr_head_idx = word_int_value_safe(&words[2]) / WORD_SIZE;

    // `allowTvmSelfdestructRestriction` (proposal #94) selects the parser.
    // With the restriction ON java reads the declared array sizes, rejects
    // oversized ones up front, and parses fixed 65-byte elements; with it OFF
    // neither read happens and each element carries its own declared length.
    //
    // Every failure here is an `Ok(..)` result: `BatchValidateSign.execute`
    // wraps `doExecute` in `catch (Throwable t)` and returns the 32-byte zero
    // word, so a parse throw is never a spend-all revert on this address.
    let restriction = ctx.allow_tvm_selfdestruct_restriction();
    let addr_array_size = {
        let Some(addr_head) = words.get(addr_head_idx) else {
            return Ok(data_boolean(false));
        };
        word_int_value_safe(addr_head)
    };
    let signatures: Vec<BytesElem> = if restriction {
        let Some(sig_head) = words.get(sig_head_idx) else {
            return Ok(data_boolean(false));
        };
        let sig_array_size = word_int_value_safe(sig_head);
        if sig_array_size > MAX_SIZE || addr_array_size > MAX_SIZE {
            return Ok(data_boolean(false));
        }
        match extract_sig_array(words, sig_head_idx, input) {
            Some(s) => s
                .into_iter()
                .map(|real| BytesElem {
                    declared_len: SIG_LENGTH,
                    real,
                })
                .collect(),
            None => return Ok(data_boolean(false)),
        }
    } else {
        match extract_bytes_array(words, sig_head_idx, input) {
            Some(s) => s,
            None => return Ok(data_boolean(false)),
        }
    };
    // addresses := contiguous 32-byte words after the array-length word
    // (java `extractBytes32Array`). java eagerly reads `words[addr_head_idx +
    // i + 1]` for every `i` in `0..addr_array_size`; an out-of-range index
    // throws `ArrayIndexOutOfBoundsException`, which `BatchValidateSign`'s
    // outer try-block catches and turns into the all-zero word. Mirror that
    // by rejecting up front when the declared address-array size runs past
    // the available words, rather than partially filling the result. The
    // well-formed path is unaffected: there `addr_array_size == cnt` and
    // every address word exists.
    let addr_count = addr_array_size;
    if addr_head_idx
        .saturating_add(addr_array_size)
        .saturating_add(1)
        > words.len()
    {
        return Ok(data_boolean(false));
    }

    let cnt = signatures.len();
    if cnt == 0 || cnt > MAX_SIZE || cnt != addr_count {
        return Ok(data_boolean(false));
    }

    let mut result = vec![0u8; WORD_SIZE];
    for (i, sig) in signatures.iter().enumerate() {
        let Some(addr_word) = words.get(addr_head_idx + i + 1) else {
            continue;
        };
        let Some(recovered) = recover_addr_by_elem(sig, &hash) else {
            continue;
        };
        // java `DataWord.equalAddressByteArray` compares the low 20 bytes.
        if recovered == addr_word[12..32] {
            result[i] = 1;
        }
    }

    Ok(result)
}

// =============================================================================
// ValidateMultiSign (0x0a)
// =============================================================================
//
// ABI (java-tron `ValidateMultiSign.execute`):
//   word[0]     = address (target account)
//   word[1]     = permission_id (int32 in low bytes)
//   word[2]     = 32-byte payload (mixed into the recovery prehash)
//   word[3]     = byte offset to the signature `bytes[]` array
//   ...         = the `bytes[]` array (offset indirection, 65-byte elements)
//
// The recovery prehash is `SHA256(address(21) || int32_BE(permissionId) ||
// words[2])`. For each signature: recover the signer's address; look up its
// weight in the named permission. A recovered signer whose weight is 0
// fails the whole call (`DATA_FALSE`). Each unique signer counts once.
// Returns true iff the total weight reaches the permission threshold.

/// java `ForkController.pass(VERSION_4_7_1)`, approximated by the fork's
/// `hardForkTime` (2020-08-07) the same way `tron-actuator`'s multisig
/// tx-level dedup gates it. Exact for the pre-2020 era; the real 80%-witness
/// activation landed a few maintenance cycles later.
fn version_4_7_1_passed(ctx: &dyn EvmContext) -> bool {
    const VERSION_4_7_1_HARD_FORK_TIME_MS: i64 = 1_596_780_000_000;
    ctx.block_timestamp_ms() >= VERSION_4_7_1_HARD_FORK_TIME_MS
}

fn validate_multi_sign(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    const MAX_SIZE: usize = 5;

    // TIP-854: checked before the `words[]` accesses below, so non-canonical
    // calldata (5 header words + 5 words per signature) is a failure result
    // rather than an uncaught throw.
    if ctx.allow_tvm_osaka() && !is_canonical_sig_abi(input, 5, 5) {
        return Err(PrecompileError::SpendAllRevert);
    }

    // java `DataWord.parseArray` is FLOOR division: `len = data.length /
    // WORD_SIZE`, discarding any trailing partial word. Our `parse_words`
    // rounds UP (zero-padding the last partial word), so truncate to the
    // floor count to reproduce java's exact `words.length` — the value that
    // governs which `words[i]` accesses throw `ArrayIndexOutOfBoundsException`.
    let word_count = input.len() / WORD_SIZE;
    let parsed = parse_words(input);
    let words = &parsed[..word_count];

    // java-tron `ValidateMultiSign.execute` accesses `words[0]`, `words[1]`,
    // `words[2]` and `words[3]` BEFORE its try-block. An out-of-range index
    // here throws `ArrayIndexOutOfBoundsException`, which is uncaught →
    // `VM.java` runs `spendAllEnergy()` on the calling frame and halts it.
    // These are NOT the success-with-false `Pair.of(true, DATA_FALSE)`
    // returns inside the body; they burn that frame's whole energy budget.
    let (Some(w0), Some(w1), Some(w2), Some(w3)) =
        (words.first(), words.get(1), words.get(2), words.get(3))
    else {
        return Err(PrecompileError::UncaughtThrow);
    };

    let addr = word_to_tron_address(w0);
    let permission_id = word_int_value_safe(w1) as i32;

    // Recovery prehash: SHA256(address(21) || ByteArray.fromInt(permissionId)
    // || words[2].getData()). `ByteArray.fromInt` is a 4-byte big-endian int.
    let mut combine = Vec::with_capacity(ADDRESS_LENGTH + 4 + WORD_SIZE);
    combine.extend_from_slice(addr.as_bytes());
    combine.extend_from_slice(&permission_id.to_be_bytes());
    combine.extend_from_slice(w2);
    let hash: [u8; WORD_SIZE] = sha256(&combine);

    let sig_head_idx = word_int_value_safe(w3) / WORD_SIZE;

    // `allowTvmSelfdestructRestriction` (proposal #94) selects the parser.
    //
    // With the restriction ON java reads the declared array size from
    // `words[words[3].intValueSafe() / WORD_SIZE]` — a pre-try access, so an
    // out-of-range head index throws, NOT a false result — rejects oversized
    // arrays up front, and parses fixed 65-byte elements.
    //
    // With it OFF neither the head-word read nor the size check happens at
    // all (both sit inside the `if (VMConfig.allowTvmSelfdestructRestriction())`
    // block), and `extractBytesArray` absorbs an out-of-range head index with
    // its own `offset > words.length - 1` guard, yielding the empty array and
    // a plain `Pair.of(true, DATA_FALSE)`.
    //
    // Either parser is pre-try in `ValidateMultiSign`, so an out-of-range
    // element word or a read past the end of the call data throws. This
    // differs from `BatchValidateSign`, whose identical throw is caught and
    // returns a false word.
    let restriction = ctx.allow_tvm_selfdestruct_restriction();
    let signatures: Vec<BytesElem> = if restriction {
        let Some(sig_head) = words.get(sig_head_idx) else {
            return Err(PrecompileError::UncaughtThrow);
        };
        // `sigArraySize > MAX_SIZE` is an explicit `Pair.of(true, DATA_FALSE)`
        // return in java — a successful precompile with a false word.
        if word_int_value_safe(sig_head) > MAX_SIZE {
            return Ok(data_boolean(false));
        }
        match extract_sig_array(words, sig_head_idx, input) {
            Some(s) => s
                .into_iter()
                .map(|real| BytesElem {
                    declared_len: SIG_LENGTH,
                    real,
                })
                .collect(),
            None => return Err(PrecompileError::UncaughtThrow),
        }
    } else {
        match extract_bytes_array(words, sig_head_idx, input) {
            Some(s) => s,
            None => return Err(PrecompileError::UncaughtThrow),
        }
    };
    // `signatures.length == 0 || > MAX_SIZE` is an explicit
    // `Pair.of(true, DATA_FALSE)` return — a successful false result.
    if signatures.is_empty() || signatures.len() > MAX_SIZE {
        return Ok(data_boolean(false));
    }

    // Resolve the account's permission for this id.
    let account = match ctx.get_account(&addr)? {
        Some(a) => a,
        None => return Ok(data_boolean(false)),
    };
    let permission = match select_permission(&account, permission_id) {
        Some(p) => p,
        None => return Ok(data_boolean(false)),
    };

    // java `TransactionCapsule.getWeight` matches the recovered signer
    // against each key's full 21-byte address; the 0x41 prefix is constant,
    // so comparing the low 20 bytes is equivalent.
    let weight_of = |signer: &[u8; 20]| -> i64 {
        for k in &permission.keys {
            if k.address.len() == ADDRESS_LENGTH && &k.address[1..] == signer {
                return k.weight;
            }
        }
        0
    };

    // java walks the recovered signers, summing weights. A recovered signer
    // whose weight is 0 (foreign / not in the permission) fails the whole
    // call. The same `(addr, sig)` pair is skipped on a repeat; a repeated
    // signer with a *different* sig still passes through (its weight is added
    // again — but java de-dups exact `(recoveredAddr, sign)` pairs, so a
    // byte-identical signature counts once).
    // java's `merge(recoveredAddr, sign)` de-dup key is the recovered address
    // followed by the element's bytes, so a pair repeats only when both halves
    // repeat. The address is a fixed 20 bytes, so comparing `(recovered, elem)`
    // is equivalent — and avoids materialising an element whose declared
    // length is attacker-controlled.
    let mut executed: Vec<(&BytesElem, [u8; 20])> = Vec::new();
    let mut total_weight: i64 = 0;
    for sign in &signatures {
        let Some(recovered) = recover_addr_by_elem(sign, &hash) else {
            // recoverAddrBySign returns an empty address → getWeight == 0.
            return Ok(data_boolean(false));
        };
        let seen_addr = executed.iter().any(|(_, a)| a == &recovered);
        if seen_addr {
            let seen_pair = executed
                .iter()
                .any(|(e, a)| a == &recovered && elems_equal(e, sign));
            if seen_pair {
                continue;
            }
            // java `MUtil.checkCPUTime()`: the same signer with a DIFFERENT
            // signature (a malleability twin or another nonce) throws
            // `OutOfTimeException` once `VERSION_4_7_1` has passed. Before
            // that fork the weight is simply counted again.
            if version_4_7_1_passed(ctx) {
                return Err(PrecompileError::OutOfTime);
            }
        }
        let weight = weight_of(&recovered);
        if weight == 0 {
            return Ok(data_boolean(false));
        }
        // java accumulates into a plain `long`, which wraps on overflow.
        // A checked add would panic in debug and wrap in release, making
        // consensus behaviour depend on the build profile.
        total_weight = total_weight.wrapping_add(weight);
        executed.push((sign, recovered));
    }

    Ok(data_boolean(total_weight >= permission.threshold))
}

/// Select the right `Permission` for the given id, mirroring java-tron's
/// `AccountCapsule.getPermissionById`:
///
/// * `0` → `owner_permission`
/// * `1` → `witness_permission`
/// * `2..` → `active_permission[id - 2]`
pub(crate) fn select_permission(account: &tron_proto::Account, id: i32) -> Option<tron_proto::Permission> {
    match id {
        // java `getPermissionById(0)` falls back to `getDefaultPermission` when
        // the account carries no stored owner permission: a synthetic
        // single-key permission over the account's own address, weight and
        // threshold 1 (`createDefaultOwnerPermission`). Accounts created before
        // ALLOW_MULTI_SIGN never materialized one, so on mainnet the fallback
        // is the live path rather than an edge case.
        0 => Some(account.owner_permission.clone().unwrap_or_else(|| {
            tron_proto::Permission {
                r#type: tron_proto::permission::PermissionType::Owner as i32,
                id: 0,
                permission_name: "owner".to_string(),
                threshold: 1,
                parent_id: 0,
                operations: Vec::new(),
                keys: vec![tron_proto::Key {
                    address: account.address.clone(),
                    weight: 1,
                }],
            }
        })),
        // java returns null for a missing witness permission — no default.
        1 => account.witness_permission.clone(),
        n if n >= 2 => {
            // Active permissions are indexed by their own `id` field, not
            // by Vec position. Walk to find the matching one.
            account
                .active_permission
                .iter()
                .find(|p| p.id == n)
                .cloned()
        }
        _ => None,
    }
}

// =============================================================================
// FreezeV2 / resource queries
// =============================================================================
//
// All of these take (address, resource_type) — the address word holds a
// 20-byte EVM-style address; the type word holds an i64 in its low 8 bytes
// (matching `ResourceCode`).
//
// Input layouts vary slightly:
//   - 2 words (addr, type)              : ResourceV2 / DelegatableResource / etc.
//   - 1 word  (addr)                    : AvailableUnfreezeV2Size
//   - 3 words (addr, time, type)        : ExpireUnfreezeBalanceV2
//   - 3 words (addr, amount, type)      : CheckUnDelegateResource
//
// On malformed input most return `0`/`false`/three zeros without erroring,
// matching java-tron's permissive precompile semantics.

const RESOURCE_BANDWIDTH: i32 = 0;
const RESOURCE_ENERGY: i32 = 1;
/// java `Common.ResourceCode.TRON_POWER`. Selectable at
/// `UnfreezableBalanceV2` and at `ResourceV2`'s self-branch, both of which
/// route through `FreezeV2Util.queryUnfreezableBalanceV2` — its type-2 arm
/// is `AccountCapsule.getTronPowerFrozenV2Balance()`. The other resource
/// precompiles have no type-2 arm and return zero for it.
const RESOURCE_TRON_POWER: i32 = 2;

/// Diagnostic: when `TRON_PRECOMPILE_TRACE_BLOCK` is set to a block number,
/// log every FreezeV2 resource-precompile call (address, input, output) made
/// while executing that block. Off (zero overhead) unless the env var is set —
/// used to capture clean-state precompile I/O at a known divergence block
/// without a debugger or archive replay.
fn maybe_trace_resource_precompile(
    p: PrecompileImpl,
    input: &[u8],
    ctx: &dyn EvmContext,
    result: &PrecompileResult,
) {
    use std::sync::OnceLock;
    // Off by default; set TRON_PRECOMPILE_TRACE_BLOCK=<n> to log the clean-state
    // resource-precompile I/O for a single block n (parity diffing without a
    // debugger or archive replay). Unset or 0 disables it.
    static TRACE_BLOCKS: OnceLock<Vec<i64>> = OnceLock::new();
    let targets = TRACE_BLOCKS.get_or_init(|| {
        // Off by default now that the precompiles are confirmed byte-exact;
        // re-enable for a specific block with TRON_PRECOMPILE_TRACE_BLOCK=<n>.
        match std::env::var("TRON_PRECOMPILE_TRACE_BLOCK") {
            Ok(s) => s.trim().parse::<i64>().ok().filter(|&n| n != 0).into_iter().collect(),
            Err(_) => Vec::new(),
        }
    });
    let blk = ctx.block_number();
    if !targets.contains(&blk) {
        return;
    }
    let target = blk;
    let name = match p {
        PrecompileImpl::GetChainParameter
        | PrecompileImpl::AvailableUnfreezeV2Size
        | PrecompileImpl::UnfreezableBalanceV2
        | PrecompileImpl::ExpireUnfreezeBalanceV2
        | PrecompileImpl::DelegatableResource
        | PrecompileImpl::ResourceV2
        | PrecompileImpl::CheckUnDelegateResource
        | PrecompileImpl::ResourceUsage
        | PrecompileImpl::TotalResource
        | PrecompileImpl::TotalDelegatedResource
        | PrecompileImpl::TotalAcquiredResource => format!("{p:?}"),
        _ => return,
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let out = match result {
        Ok(o) => hex(o),
        Err(e) => format!("<err {e:?}>"),
    };
    eprintln!(
        "PRECOMPILE_TRACE blk={} {} caller={} in={} out={}",
        target,
        name,
        hex(ctx.caller().as_bytes()),
        hex(input),
        out,
    );
    // Dump the resolved target account's resource fields + the chain-global
    // weights/limits so the precompile math can be verified against java
    // byte-for-byte from the log alone (word[0] is the target for every member).
    if input.len() >= WORD_SIZE {
        let mut w = [0u8; WORD_SIZE];
        w.copy_from_slice(&input[..WORD_SIZE]);
        let addr = word_to_tron_address(&w);
        if let Ok(Some(a)) = ctx.get_account(&addr) {
            let ar = a.account_resource.clone().unwrap_or_default();
            let g = |k: &[u8]| ctx.chain_parameter_long(k).ok().flatten().unwrap_or(0);
            eprintln!(
                "  TRACE_ACCT {} now_slot={} TEW={} TEL={} TNW={} TNL={} \
                 e_usage={} e_lct={} e_winsz={} e_winopt={} n_usage={} n_lct={} n_winsz={} n_winopt={} \
                 fv2_e={} fv2_n={} v1_e={} dlg_v1e={} dlg_v2e={} acq_v1e={} acq_v2e={}",
                hex(addr.as_bytes()),
                ctx.latest_block_timestamp_ms() / BLOCK_PRODUCED_INTERVAL_MS,
                g(b"TOTAL_ENERGY_WEIGHT"), g(b"TOTAL_ENERGY_CURRENT_LIMIT"),
                g(b"TOTAL_NET_WEIGHT"), g(b"TOTAL_NET_LIMIT"),
                ar.energy_usage, ar.latest_consume_time_for_energy, ar.energy_window_size, ar.energy_window_optimized,
                a.net_usage, a.latest_consume_time, a.net_window_size, a.net_window_optimized,
                frozen_v2_balance(&a, RESOURCE_ENERGY), frozen_v2_balance(&a, RESOURCE_BANDWIDTH),
                ar.frozen_balance_for_energy.as_ref().map(|f| f.frozen_balance).unwrap_or(0),
                ar.delegated_frozen_balance_for_energy, ar.delegated_frozen_v2_balance_for_energy,
                ar.acquired_delegated_frozen_balance_for_energy, ar.acquired_delegated_frozen_v2_balance_for_energy,
            );
        }
    }
}

/// Decode the `(address, resourceType)` pair these precompiles take.
///
/// The type word goes through java's `DataWord.longValueSafe()` — 64-bit,
/// saturating to `Long.MAX_VALUE` when the word occupies more than eight
/// bytes or when its low eight bytes read as a negative `long` — and each
/// caller compares the result as a 64-bit value. A word that is not
/// numerically 0, 1 or 2 therefore selects no resource, however its low
/// bytes happen to look.
fn parse_address_and_type(input: &[u8]) -> Option<(Address, i64)> {
    if input.len() != 2 * WORD_SIZE {
        return None;
    }
    let words = parse_words(input);
    let addr = word_to_tron_address(&words[0]);
    let resource_type = word_to_long_safe(&words[1]);
    Some((addr, resource_type))
}

fn parse_address_only(input: &[u8]) -> Option<Address> {
    if input.len() != WORD_SIZE {
        return None;
    }
    let mut w = [0u8; WORD_SIZE];
    w.copy_from_slice(input);
    Some(word_to_tron_address(&w))
}

/// Sum of `frozen_v2[type=t].amount` for a single account. java-tron's
/// `AccountCapsule.getFrozenV2BalanceForBandwidth/Energy`.
fn frozen_v2_balance(account: &tron_proto::Account, resource_type: i32) -> i64 {
    account
        .frozen_v2
        .iter()
        .filter(|f| f.r#type == resource_type)
        .map(|f| f.amount)
        .sum()
}

/// Own v1 (Stake-1.0) frozen balance — java `AccountCapsule.getFrozenBalance`
/// (bandwidth = sum of the `frozen` list) / `getEnergyFrozenBalance`.
fn frozen_v1(account: &tron_proto::Account, resource_type: i32) -> i64 {
    match resource_type {
        RESOURCE_BANDWIDTH => account.frozen.iter().map(|f| f.frozen_balance).sum(),
        RESOURCE_ENERGY => account
            .account_resource
            .as_ref()
            .and_then(|r| r.frozen_balance_for_energy.as_ref())
            .map(|f| f.frozen_balance)
            .unwrap_or(0),
        _ => 0,
    }
}

/// Delegated-out v2 for the given resource type. The Bandwidth value
/// lives at the top level; Energy lives nested under `account_resource`.
fn delegated_v2(account: &tron_proto::Account, resource_type: i32) -> i64 {
    match resource_type {
        RESOURCE_BANDWIDTH => account.delegated_frozen_v2_balance_for_bandwidth,
        RESOURCE_ENERGY => account
            .account_resource
            .as_ref()
            .map(|r| r.delegated_frozen_v2_balance_for_energy)
            .unwrap_or(0),
        _ => 0,
    }
}

/// Delegated-in (acquired) v2 for the given resource type.
fn acquired_delegated_v2(account: &tron_proto::Account, resource_type: i32) -> i64 {
    match resource_type {
        RESOURCE_BANDWIDTH => account.acquired_delegated_frozen_v2_balance_for_bandwidth,
        RESOURCE_ENERGY => account
            .account_resource
            .as_ref()
            .map(|r| r.acquired_delegated_frozen_v2_balance_for_energy)
            .unwrap_or(0),
        _ => 0,
    }
}

/// Delegated-out v1 (Stake-1.0) for the given resource type.
fn delegated_v1(account: &tron_proto::Account, resource_type: i32) -> i64 {
    match resource_type {
        RESOURCE_BANDWIDTH => account.delegated_frozen_balance_for_bandwidth,
        RESOURCE_ENERGY => account
            .account_resource
            .as_ref()
            .map(|r| r.delegated_frozen_balance_for_energy)
            .unwrap_or(0),
        _ => 0,
    }
}

/// Delegated-in (acquired) v1 for the given resource type.
fn acquired_delegated_v1(account: &tron_proto::Account, resource_type: i32) -> i64 {
    match resource_type {
        RESOURCE_BANDWIDTH => account.acquired_delegated_frozen_balance_for_bandwidth,
        RESOURCE_ENERGY => account
            .account_resource
            .as_ref()
            .map(|r| r.acquired_delegated_frozen_balance_for_energy)
            .unwrap_or(0),
        _ => 0,
    }
}

/// java-tron `AccountCapsule.getTotalDelegatedFrozenBalanceFor{Bandwidth,Energy}`
/// — Stake-1.0 + Stake-2.0 delegated-out.
fn total_delegated(account: &tron_proto::Account, resource_type: i32) -> i64 {
    delegated_v1(account, resource_type).saturating_add(delegated_v2(account, resource_type))
}

/// java-tron `AccountCapsule.getTotalAcquiredDelegatedFrozenBalanceFor{…}` —
/// Stake-1.0 + Stake-2.0 acquired (delegated-in).
fn total_acquired(account: &tron_proto::Account, resource_type: i32) -> i64 {
    acquired_delegated_v1(account, resource_type)
        .saturating_add(acquired_delegated_v2(account, resource_type))
}

/// `(usageBalanceInSun, restoreSeconds)` for an account's current decayed usage
/// — java's `getAccount{Net,Energy}UsageBalanceAndRestoreSeconds`. Reads the
/// chain-global weights/limits from dyn-props.
fn account_usage_balance(
    account: &tron_proto::Account,
    kind: ResourceKind,
    ctx: &dyn EvmContext,
) -> Result<(i64, i64), EvmContextError> {
    // java `getHeadSlot()` = getLatestBlockHeaderTimestamp()/interval — the
    // committed head (block N-1 during apply), NOT the executing block.
    let now_slot = ctx.latest_block_timestamp_ms() / BLOCK_PRODUCED_INTERVAL_MS;
    let (total_weight, total_limit) = match kind {
        ResourceKind::Bandwidth => (
            ctx.chain_parameter_long(b"TOTAL_NET_WEIGHT")?.unwrap_or(0),
            ctx.chain_parameter_long(b"TOTAL_NET_LIMIT")?.unwrap_or(0),
        ),
        ResourceKind::Energy => (
            ctx.chain_parameter_long(b"TOTAL_ENERGY_WEIGHT")?.unwrap_or(0),
            ctx.chain_parameter_long(b"TOTAL_ENERGY_CURRENT_LIMIT")?.unwrap_or(0),
        ),
    };
    // ALLOW_HARDEN_RESOURCE_CALCULATION (proposal #97) is OFF on mainnet → the
    // legacy double/long arithmetic is the byte-exact path.
    let harden = ctx
        .chain_parameter_long(b"ALLOW_HARDEN_RESOURCE_CALCULATION")?
        .unwrap_or(0)
        == 1;
    Ok(account_usage_balance_and_restore_seconds(
        account, kind, now_slot, total_weight, total_limit, harden,
    ))
}

// === 0x0100000c — AvailableUnfreezeV2Size ====================================

/// Number of *unused* unfreezeV2 slots. java-tron caps this at
/// `UNFREEZE_V2_MAX_NUM = 32` per resource type per account, total 32
/// across all resources (matches `Common.MAX_UNFREEZE_V2_SIZE`).
const MAX_UNFREEZE_V2_SIZE: i64 = 32;

fn available_unfreeze_v2_size(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    let addr = match parse_address_only(input) {
        Some(a) => a,
        None => return Ok(long_to_32_bytes(0)),
    };
    let account = match ctx.get_account(&addr)? {
        Some(a) => a,
        None => return Ok(long_to_32_bytes(0)),
    };
    // java `getUnfreezingV2Count(now)` counts only entries still unfreezing
    // (expire > now); matured ones have freed their slot. java's
    // `now = getLatestBlockHeaderTimestamp()` = the committed head.
    let now = ctx.latest_block_timestamp_ms();
    let unfreezing = account
        .unfrozen_v2
        .iter()
        .filter(|u| u.unfreeze_expire_time > now)
        .count() as i64;
    Ok(long_to_32_bytes(MAX_UNFREEZE_V2_SIZE.saturating_sub(unfreezing).max(0)))
}

// === 0x0100000d — UnfreezableBalanceV2 ======================================

/// java-tron `FreezeV2Util.queryUnfreezableBalanceV2` — the account's currently
/// **frozen-v2 balance** for the resource (what is eligible to be unfrozen), NOT
/// the already-unfrozen/withdrawable amount (that is `ExpireUnfreezeBalanceV2`).
/// `getFrozenV2BalanceFor{Bandwidth,Energy}` / `getTronPowerFrozenV2Balance`.
fn unfreezable_balance_v2(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    let (addr, rtype) = match parse_address_and_type(input) {
        Some(p) => p,
        None => return Ok(long_to_32_bytes(0)),
    };
    let account = match ctx.get_account(&addr)? {
        Some(a) => a,
        None => return Ok(long_to_32_bytes(0)),
    };
    // types 0/1/2 (BANDWIDTH/ENERGY/TRON_POWER) each sum the account's
    // frozen_v2 entries of that kind; every other type returns 0.
    let balance = match rtype {
        0 => frozen_v2_balance(&account, RESOURCE_BANDWIDTH),
        1 => frozen_v2_balance(&account, RESOURCE_ENERGY),
        2 => frozen_v2_balance(&account, RESOURCE_TRON_POWER),
        _ => 0,
    };
    Ok(long_to_32_bytes(balance))
}

// === 0x0100000e — ExpireUnfreezeBalanceV2 ===================================

/// java-tron `ExpireUnfreezeBalanceV2` — the total withdrawable amount across
/// **all resource types** whose unfreeze matures at or before `time` (supplied
/// in **seconds**, converted to ms). Input is two words `(address, time)`; there
/// is no resource-type argument (withdrawal returns plain TRX).
fn expire_unfreeze_balance_v2(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    if input.len() != 2 * WORD_SIZE {
        return Ok(long_to_32_bytes(0));
    }
    let words = parse_words(input);
    let addr = word_to_tron_address(&words[0]);
    let time_secs = word_to_long_safe(&words[1]);
    if time_secs < 0 {
        return Ok(long_to_32_bytes(0));
    }
    // java: `time >= Long.MAX/1000 ? Long.MAX : time * 1000`.
    let time_ms = if time_secs >= i64::MAX / 1_000 {
        i64::MAX
    } else {
        time_secs * 1_000
    };
    let account = match ctx.get_account(&addr)? {
        Some(a) => a,
        None => return Ok(long_to_32_bytes(0)),
    };
    let total: i64 = account
        .unfrozen_v2
        .iter()
        .filter(|u| u.unfreeze_expire_time <= time_ms)
        .map(|u| u.unfreeze_amount)
        .sum();
    Ok(long_to_32_bytes(total))
}

// === 0x0100000f — DelegatableResource =======================================

/// `frozen_v2[type] - delegated_v2[type]` — the amount this account can
/// still delegate out for the given resource.
/// java-tron `FreezeV2Util.queryDelegatableResource` — how much of the account's
/// own frozen-v2 balance is free to delegate: `frozenV2 - v2Usage`, where
/// `v2Usage = usageBalance - v1Frozen - acquiredV1 - acquiredV2` (clamped ≥ 0).
/// When the account has no current usage, the whole frozen-v2 balance is free.
fn delegatable_resource(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    let (addr, rtype) = match parse_address_and_type(input) {
        Some(p) => p,
        None => return Ok(long_to_32_bytes(0)),
    };
    // java `queryDelegatableResource` has arms for type 0 and type 1 only;
    // type 2 and everything else return 0.
    let (kind, rcode) = match rtype {
        0 => (ResourceKind::Bandwidth, RESOURCE_BANDWIDTH),
        1 => (ResourceKind::Energy, RESOURCE_ENERGY),
        _ => return Ok(long_to_32_bytes(0)),
    };
    let account = match ctx.get_account(&addr)? {
        Some(a) => a,
        None => return Ok(long_to_32_bytes(0)),
    };
    let frozen_v2_resource = frozen_v2_balance(&account, rcode);
    let (usage_balance, _restore) = account_usage_balance(&account, kind, ctx)?;
    if usage_balance <= 0 {
        return Ok(long_to_32_bytes(frozen_v2_resource));
    }
    // java `getV2{Net,Energy}Usage`.
    let v2_usage = usage_balance
        .saturating_sub(frozen_v1(&account, rcode))
        .saturating_sub(acquired_delegated_v1(&account, rcode))
        .saturating_sub(acquired_delegated_v2(&account, rcode))
        .max(0);
    Ok(long_to_32_bytes(frozen_v2_resource.saturating_sub(v2_usage).max(0)))
}

// === 0x01000010 — ResourceV2 ================================================

/// Just `frozen_v2[type]`.
/// java-tron `ResourceV2` — input is **three** words `(target, from, type)`.
/// When `from == target` it is the account's own frozen-v2 balance
/// (`queryUnfreezableBalanceV2`); otherwise it is the resource `from`
/// delegated to `target` (`queryResourceV2`), summing the unlocked + locked
/// v2 delegation rows.
fn resource_v2(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    if input.len() != 3 * WORD_SIZE {
        return Ok(long_to_32_bytes(0));
    }
    let words = parse_words(input);
    let target = word_to_tron_address(&words[0]);
    let from = word_to_tron_address(&words[1]);
    let rtype = word_to_long_safe(&words[2]);

    if from == target {
        // queryUnfreezableBalanceV2(from, type) — types 0/1/2, else 0.
        let balance = match ctx.get_account(&from)? {
            Some(a) => match rtype {
                0 => frozen_v2_balance(&a, RESOURCE_BANDWIDTH),
                1 => frozen_v2_balance(&a, RESOURCE_ENERGY),
                2 => frozen_v2_balance(&a, RESOURCE_TRON_POWER),
                _ => 0,
            },
            None => 0,
        };
        return Ok(long_to_32_bytes(balance));
    }

    // queryResourceV2(from, target, type): unlocked + locked delegation rows.
    let pick = |dr: &tron_proto::DelegatedResource| match rtype {
        0 => dr.frozen_balance_for_bandwidth,
        1 => dr.frozen_balance_for_energy,
        _ => 0,
    };
    let unlocked = ctx.get_delegated_resource(&from, &target)?;
    let locked = ctx.get_locked_delegated_resource(&from, &target)?;
    if unlocked.is_none() && locked.is_none() {
        return Ok(long_to_32_bytes(0));
    }
    if !matches!(rtype, 0 | 1) {
        return Ok(long_to_32_bytes(0));
    }
    let amount = unlocked.as_ref().map(pick).unwrap_or(0)
        .saturating_add(locked.as_ref().map(pick).unwrap_or(0));
    Ok(long_to_32_bytes(amount))
}

// === 0x01000011 — CheckUnDelegateResource ===================================

/// java-tron `FreezeV2Util.checkUndelegateResource(address, amount, type)`.
///
/// Returns three concatenated words `(clean, amount - clean, restoreSeconds)`
/// where `clean` is the portion of `amount` covered by the *target account's*
/// currently-unused (decayed) frozen balance for the resource, and
/// `restoreSeconds` is how long until its in-use portion fully recovers.
///
/// NB: despite the opcode name this inspects the **target account's own
/// resource usage vs. its total frozen balance** — it does *not* look at a
/// delegation between caller and target. (The earlier placeholder did, which
/// returned zeros and reverted every energy-rental contract that called it.)
///
/// Reference: `FreezeV2Util.checkUndelegateResource` +
/// `RepositoryImpl.getAccount{Net,Energy}UsageBalanceAndRestoreSeconds`.
fn check_un_delegate_resource(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    let zeros = || {
        let mut z = vec![0u8; 3 * WORD_SIZE];
        z.fill(0);
        z
    };
    if input.len() != 3 * WORD_SIZE {
        return Ok(zeros());
    }
    let words = parse_words(input);
    let target = word_to_tron_address(&words[0]);
    let amount = word_to_long_safe(&words[1]);
    let rtype = word_to_long_safe(&words[2]);

    // `amount <= 0` / unknown resource type / missing account → zeros.
    if amount <= 0 {
        return Ok(zeros());
    }
    let account = match ctx.get_account(&target)? {
        Some(a) => a,
        None => return Ok(zeros()),
    };
    // java `checkUndelegateResource` has arms for type 0 and type 1 only;
    // every other type returns `Triple.of(0L, 0L, 0L)`.
    let (kind, rcode, resource_limit) = match rtype {
        0 => (
            ResourceKind::Bandwidth,
            RESOURCE_BANDWIDTH,
            all_frozen_balance_for_bandwidth(&account),
        ),
        1 => (
            ResourceKind::Energy,
            RESOURCE_ENERGY,
            all_frozen_balance_for_energy(&account),
        ),
        _ => return Ok(zeros()),
    };

    let (usage_balance, restore_seconds) = account_usage_balance(&account, kind, ctx)?;

    // java: `amount = min(amount, resourceLimit)`.
    let amount = amount.min(resource_limit);
    let (clean, remaining) = if resource_limit <= usage_balance {
        (0, amount)
    } else {
        // java: `(long)(amount * ((double)(resourceLimit - usageBalance) / resourceLimit))`.
        let clean =
            (amount as f64 * ((resource_limit - usage_balance) as f64 / resource_limit as f64)) as i64;
        (clean, amount - clean)
    };

    // Env-gated diagnostic (TRON_PCDUMP): dump the CheckUnDelegateResource
    // precompile internals (resource_limit / usage_balance / energy_usage),
    // gated on the queried address so the volume stays tiny. Off by default.
    if std::env::var("TRON_PCDUMP").is_ok() {
        let th: String = target.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        if th.contains("ed396169118f826b1001231180b3609d6f120a48")
            || th.contains("e40803bc8cfc145176656d79257a6a478a226839")
            || th.contains("5a03038f0753dcde97c1c8ca81bde7b168778b63")
        {
            let r = account.account_resource.clone().unwrap_or_default();
            let fv2 = frozen_v2_balance(&account, rcode);
            let fv1 = frozen_v1(&account, rcode);
            let aq1 = acquired_delegated_v1(&account, rcode);
            let aq2 = acquired_delegated_v2(&account, rcode);
            let tew = ctx.chain_parameter_long(b"TOTAL_ENERGY_WEIGHT").ok().flatten().unwrap_or(0);
            let tel = ctx
                .chain_parameter_long(b"TOTAL_ENERGY_CURRENT_LIMIT")
                .ok()
                .flatten()
                .unwrap_or(0);
            eprintln!(
                "PCDUMP addr={th} type={rtype} amount={amount} rl={resource_limit} ub={usage_balance} \
                 restore={restore_seconds} clean={clean} remaining={remaining} \
                 e_usage={} lct={} win_raw={} win_opt={} fv2={fv2} fv1={fv1} aq1={aq1} aq2={aq2} \
                 TEW={tew} TEL={tel}",
                r.energy_usage, r.latest_consume_time_for_energy, r.energy_window_size,
                r.energy_window_optimized,
            );
        }
    }

    let mut out = Vec::with_capacity(3 * WORD_SIZE);
    out.extend_from_slice(&long_to_32_bytes(clean));
    out.extend_from_slice(&long_to_32_bytes(remaining));
    out.extend_from_slice(&long_to_32_bytes(restore_seconds));
    Ok(out)
}

// === 0x01000012 — ResourceUsage =============================================

/// java-tron `FreezeV2Util.queryFrozenBalanceUsage` — returns the **two-word**
/// pair `(usageBalanceInSun, restoreSeconds)` (java `encodeRes`), the same
/// `getAccount{Net,Energy}UsageBalanceAndRestoreSeconds` used by
/// CheckUnDelegateResource — NOT the raw usage counter.
fn resource_usage_precompile(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    let zeros = || {
        let mut z = vec![0u8; 2 * WORD_SIZE];
        z.fill(0);
        z
    };
    let (addr, rtype) = match parse_address_and_type(input) {
        Some(p) => p,
        None => return Ok(zeros()),
    };
    // java `queryFrozenBalanceUsage` has arms for type 0 and type 1 only;
    // every other type returns `Pair.of(0L, 0L)`.
    let kind = match rtype {
        0 => ResourceKind::Bandwidth,
        1 => ResourceKind::Energy,
        _ => return Ok(zeros()),
    };
    let account = match ctx.get_account(&addr)? {
        Some(a) => a,
        None => return Ok(zeros()),
    };
    let (balance, restore_seconds) = account_usage_balance(&account, kind, ctx)?;
    let mut out = Vec::with_capacity(2 * WORD_SIZE);
    out.extend_from_slice(&long_to_32_bytes(balance));
    out.extend_from_slice(&long_to_32_bytes(restore_seconds));
    Ok(out)
}

// === 0x01000013 — TotalResource =============================================

/// java-tron `AccountCapsule.getAllFrozenBalanceFor{Bandwidth,Energy}` — every
/// weight source: own v1 frozen + own v2 frozen + acquired-delegated (v1 + v2).
fn total_resource(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    let (addr, rtype) = match parse_address_and_type(input) {
        Some(p) => p,
        None => return Ok(long_to_32_bytes(0)),
    };
    let account = match ctx.get_account(&addr)? {
        Some(a) => a,
        None => return Ok(long_to_32_bytes(0)),
    };
    let total = match rtype {
        0 => all_frozen_balance_for_bandwidth(&account),
        1 => all_frozen_balance_for_energy(&account),
        _ => 0,
    };
    Ok(long_to_32_bytes(total))
}

// === 0x01000014 — TotalDelegatedResource ====================================

/// java-tron `AccountCapsule.getTotalDelegatedFrozenBalanceFor{…}` — v1 + v2
/// delegated-out (the placeholder returned v2 only, undercounting v1 rentals).
fn total_delegated_resource(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    let (addr, rtype) = match parse_address_and_type(input) {
        Some(p) => p,
        None => return Ok(long_to_32_bytes(0)),
    };
    let account = match ctx.get_account(&addr)? {
        Some(a) => a,
        None => return Ok(long_to_32_bytes(0)),
    };
    // java reads `type == 0` / `type == 1` only; anything else returns 0.
    let total = match rtype {
        0 => total_delegated(&account, RESOURCE_BANDWIDTH),
        1 => total_delegated(&account, RESOURCE_ENERGY),
        _ => 0,
    };
    Ok(long_to_32_bytes(total))
}

// === 0x01000015 — TotalAcquiredResource =====================================

/// java-tron `AccountCapsule.getTotalAcquiredDelegatedFrozenBalanceFor{…}` —
/// v1 + v2 acquired (delegated-in).
fn total_acquired_resource(input: &[u8], ctx: &dyn EvmContext) -> PrecompileResult {
    let (addr, rtype) = match parse_address_and_type(input) {
        Some(p) => p,
        None => return Ok(long_to_32_bytes(0)),
    };
    let account = match ctx.get_account(&addr)? {
        Some(a) => a,
        None => return Ok(long_to_32_bytes(0)),
    };
    // java reads `type == 0` / `type == 1` only; anything else returns 0.
    let total = match rtype {
        0 => total_acquired(&account, RESOURCE_BANDWIDTH),
        1 => total_acquired(&account, RESOURCE_ENERGY),
        _ => 0,
    };
    Ok(long_to_32_bytes(total))
}
