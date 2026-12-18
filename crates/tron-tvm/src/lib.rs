//! TRON Virtual Machine port — Phase 1 + Phase 2.
//!
//! ## What's here (consensus-critical, fully tested)
//!
//! ### EVM interpreter (revm-based)
//! `revm` 40.x is wired in as a library dependency (not a maintained
//! fork). TRON-specific extensions plug in via revm's extension points:
//! * [`evm::TronPrecompiles`] — a custom `PrecompileProvider` that
//!   dispatches `0x09`, `0x0a`, and `0x01000005..0x01000015` (plus the
//!   Ethereum-compat extras at `0x0002_0003`, `0x0002_0009`,
//!   `0x0000_0100`) to our [`PrecompileImpl`] registry, falling back
//!   to revm's `EthPrecompiles` for `0x01..=0x08`.
//! * [`database::TronDatabase`] — adapts revm's `Database` /
//!   `DatabaseRef` / `DatabaseCommit` to our `AccountStore`,
//!   `CodeStore`, and `StorageRowStore` (v2 composite-key layout),
//!   handling the 20-byte ↔ 21-byte address conversion.
//! * [`execute::execute_trigger`] — high-level entry point for
//!   `TriggerSmartContract` execution. The block executor calls this.
//!
//! ### Precompile registry
//! Every precompile address from `org.tron.core.vm.PrecompiledContracts`
//! mapped to a typed [`PrecompileImpl`]. The registry round-trips
//! address ↔ impl and has no duplicates (pinned by tests).
//!
//! ### Implemented precompiles (Phase 1 + Phase 2a)
//! * **`BatchValidateSign` (0x09)** — recoverable ECDSA, up to 16 sigs.
//! * **`ValidateMultiSign` (0x0a)** — reads on-chain `Permission`,
//!   sums weighted-key matches, compares to `threshold`. Resolves
//!   owner / witness / active permissions by id.
//! * **`IsSrCandidate`, `VoteCount`, `UsedVoteCount`,
//!   `ReceivedVoteCount`, `TotalVoteCount`** — vote/SR queries.
//! * **`RewardBalance`** — returns `Account.allowance` (the
//!   proper queryReward needs the Vi-accumulator).
//! * **`GetChainParameter`** — 8 selector → key mappings pinned.
//! * **`AvailableUnfreezeV2Size`, `UnfreezableBalanceV2`,
//!   `ExpireUnfreezeBalanceV2`** — read `Account.unfrozen_v2`.
//! * **`DelegatableResource`, `ResourceV2`, `ResourceUsage`,
//!   `TotalResource`, `TotalDelegatedResource`,
//!   `TotalAcquiredResource`** — read `Account.frozen_v2` and the
//!   per-resource delegated/acquired fields.
//! * **`CheckUnDelegateResource`** — reads
//!   `DelegatedResourceStore` and returns the three-word tuple
//!   `(free, max_undelegate, expire)`.
//!
//! ### Energy model
//! * Gas ↔ energy conversion (1:1 currently, but routed through
//!   a helper so a future renormalisation lives in one place).
//! * `energy_fee_in_sun(energy, fee_per_unit)` with overflow checks.
//! * `energy_with_dynamic_penalty(base, factor)` — pinned formula
//!   `effective = base * (DECIMAL + factor) / DECIMAL`.
//! * `effective_energy_cost(base, factor, allow_dynamic)` — combines
//!   the chain-parameter gate with the per-contract factor, falling
//!   back to `base` when the gate is off.
//! * `PrecompileImpl::effective_energy_cost(input, ctx)` — final
//!   charge after applying the per-contract factor read from
//!   `ContractStateStore` via the [`EvmContext`] seam.
//!
//! ### `EvmContext` trait
//! The interface between the (future) EVM interpreter and everything
//! it needs to read: accounts, witnesses, chain parameters, delegated
//! resources, dynamic-energy factors, `all_witnesses` (for
//! consensus paths that scan the SR set).
//!
//! ## Deliberately deferred (each its own follow-up session)
//!
//! None right now — every previously-deferred item has shipped. Future
//! work flagged in individual files (e.g. `shielded_transfer.rs` for
//! the MerkleContainer note-tree port) is tracked there.

pub mod address;
pub mod context;
pub mod database;
pub mod energy;
pub mod evm;
pub mod execute;
pub mod internal_tx;
pub mod pq_precompiles;
pub mod precompiles;
pub mod proposals;
pub mod reward;
pub mod shielded;
pub mod staking_journal;
pub mod tracer;
pub mod trc10;
pub mod tron_host;
pub mod votes;

pub use address::PrecompileAddress;
pub use context::{EvmContext, EvmContextError};
pub use energy::{
    effective_energy_cost, energy_fee_in_sun, energy_to_gas, energy_with_dynamic_penalty,
    gas_to_energy, tron_gas_params, tron_gas_params_for, tron_static_gas_table, EnergyError,
    EnergyParams,
    DYNAMIC_ENERGY_FACTOR_DECIMAL,
};
pub use precompiles::{
    PrecompileError, PrecompileImpl, PrecompileResult, ALL_PRECOMPILES,
};
pub use proposals::ProposalSet;

/// Private test builds shorten native V2 unfreeze days; ordinary builds retain
/// the protocol's 86,400,000 ms. Never use devnet-fast on a public network.
pub const fn unfreeze_day_ms() -> i64 {
    if cfg!(feature = "devnet-fast") { 30_000 } else { 86_400_000 }
}

/// Actual V2 unfreeze delay. The isolated private binary alone recognizes this
/// immutable genesis property; ordinary public builds retain protocol behavior.
pub fn unfreeze_delay_ms(properties: &tron_chainbase::DynamicPropertiesStore) -> i64 {
    #[cfg(feature = "private-network")]
    if let Some(delay) = properties.get_long(b"PRIVATE_UNFREEZE_DELAY_MS") {
        if (60_000..=86_400_000).contains(&delay) {
            return delay;
        }
    }
    properties.get_long(b"UNFREEZE_DELAY_DAYS").unwrap_or(14).max(0)
        .saturating_mul(unfreeze_day_ms())
}

#[cfg(test)]
mod unfreeze_period_tests {
    #[test]
    fn public_build_ignores_private_timing_and_protocol_properties() {
        #[cfg(not(feature = "private-network"))]
        {
            let dp = tron_chainbase::DynamicPropertiesStore::new(
                std::sync::Arc::new(tron_chainbase::MemBackend::new()));
            dp.put_long(b"UNFREEZE_DELAY_DAYS", 14);
            dp.put_long(b"PRIVATE_UNFREEZE_DELAY_MS", 300_000);
            dp.put_long(b"PRIVATE_PROTOCOL_VERSION", tron_chainbase::BLOCK_VERSION as i64);
            assert_eq!(super::unfreeze_delay_ms(&dp), 14 * super::unfreeze_day_ms());
            assert!(!tron_chainbase::energy_limit_hard_fork_active(&dp));
        }
    }
    #[test]
    fn native_day_is_protocol_default_except_explicit_devnet_feature() {
        assert_eq!(super::unfreeze_day_ms(), if cfg!(feature="devnet-fast") {30_000} else {86_400_000});
    }
}
