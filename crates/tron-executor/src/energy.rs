//! Energy accounting per java-tron's `EnergyProcessor`.
//!
//! Smart-contract execution charges *energy*, not bytes. Source of truth:
//! `chainbase/src/main/java/org/tron/core/db/EnergyProcessor.java`.
//!
//! The processing order, mirroring java-tron's `TransactionTrace.pay()`:
//!
//! 1. **`useEnergy(caller, energy_used)`** — windowed-average decay of
//!    `account.account_resource.energy_usage` against the global-scaled
//!    `energy_limit` derived from `frozen_v2[ENERGY]` via
//!    `TOTAL_ENERGY_CURRENT_LIMIT / TOTAL_ENERGY_WEIGHT`.
//! 2. **TRX fee fallback** — any energy not covered by the frozen quota
//!    is paid in TRX: `(energy_used - quota_covered) * ENERGY_FEE` sun
//!    is deducted from the caller's balance.
//!
//! Bumps `BLOCK_ENERGY_USAGE` when `ALLOW_ADAPTIVE_ENERGY == 1`, so the
//! maintenance pass can drive the `TOTAL_ENERGY_CURRENT_LIMIT` adaptive
//! adjustment (see [`crate::adaptive`]).
//!
//! ## Origin / caller split
//!
//! For `TriggerSmartContract`, java-tron's `TransactionTrace.pay()` →
//! `ReceiptCapsule.payEnergyBill` splits the total energy cost between
//! the contract's `origin_address` (the deployer who agreed to subsidize
//! `100 - consume_user_resource_percent` of each call) and the
//! `caller_address` (the user invoking the contract). [`pay_energy_bill`]
//! implements that split; [`consume_energy`] remains the per-account
//! frozen-quota-then-TRX-fee primitive used by both halves of the
//! split as well as by non-VM bandwidth charging.
//!
//! `CreateSmartContract` has no pre-existing origin (the caller IS the
//! origin), so the split degenerates and the caller pays everything.

use tron_chainbase::{AccountStore, DynamicPropertiesStore, StoreError};
use tron_crypto::address::Address;
use tron_proto::account::AccountResource;
use tron_proto::Account;

use crate::resource::{
    calculate_global_limit_v1, calculate_global_limit_v2, increase_account, increase_default,
    recovery_account, set_latest_time, set_new_window_size, set_new_window_size_v2, set_usage,
    update_usage, usage as resource_usage, window_size, window_size_v2, ResourceGates,
    ResourceKind, TRX_PRECISION,
};

/// Per-account BUDGET-TIME energy capture — java `VMActuator`'s
/// `getAccountEnergyLimitWithFixRatio` / `getTotalEnergyLimitWithFixRatio`
/// PRE-CONSUME the caller's (and origin's) available frozen energy *before* the
/// VM runs (`updateUsage`-decay → `setLatestConsumeTimeForEnergy(now)` →
/// `setEnergyUsage(increase(usage, min(leftFrozen,feeLimit/spe), now, now))`)
/// and PERSIST it, so an in-VM `UNDELEGATE`/`DELEGATE` reads the un-decayed,
/// now-stamped usage. `ReceiptCapsule.payEnergyBill` later splits frozen-vs-fee
/// against the captured `left` (NOT a post-exec re-read), and on the SUCCESS
/// path `TransactionTrace.resetAccountUsage(V2)` removes the pre-consumed
/// window-area using `usage/size/merged_usage/merged_size` — restoring the
/// post-decay state so a tx that touched no energy mid-VM nets byte-identical.
#[derive(Clone, Copy, Default)]
pub struct EnergyPreConsume {
    /// `callerEnergyLeft` / `originEnergyLeft` — the pay-time frozen-vs-fee
    /// split clamp (captured pre-consume; the self-rent fix).
    pub left: i64,
    /// post-`updateUsage`-decay, pre-merge usage (the `D` the success reset
    /// restores to).
    pub usage: i64,
    /// energy window AFTER the budget decay (v1).
    pub size: i64,
    /// energy window AFTER the budget decay (v2 / precision-scaled).
    pub size_v2: i64,
    /// usage AFTER the pre-consume merge-add.
    pub merged_usage: i64,
    /// energy window AFTER the pre-consume merge-add (v1).
    pub merged_size: i64,
    // --- ORIGINAL pre-budget RAW fields (snapshot before updateUsage) ---
    // On VM revert java never commits the budget pre-consume, so payEnergyBill
    // reads the ORIGINAL accountStore row and `useEnergy` decays from there.
    // We persist the pre-consume to the outer session (it survives revert), so
    // on revert we must RESTORE these to reproduce java's un-decayed base.
    pub orig_usage: i64,
    pub orig_lct: i64,
    pub orig_window: i64,
    pub orig_window_optimized: bool,
    /// The row had no `account_resource` message at all. java's discarded
    /// pre-consume leaves it that way, and an absent message is not the same
    /// bytes as an empty one.
    pub orig_resource_absent: bool,
}

impl EnergyPreConsume {
    /// Put back the energy fields the budget overwrote (VM revert).
    fn restore_original(&self, account: &mut Account) {
        if self.orig_resource_absent {
            account.account_resource = None;
            return;
        }
        let r = account.account_resource.get_or_insert_with(Default::default);
        r.energy_usage = self.orig_usage;
        r.latest_consume_time_for_energy = self.orig_lct;
        r.energy_window_size = self.orig_window;
        r.energy_window_optimized = self.orig_window_optimized;
    }
}

thread_local! {
    /// Keyed by address bytes; cleared per VM tx (before its budget).
    static PRE_TX_ENERGY: std::cell::RefCell<std::collections::HashMap<Vec<u8>, EnergyPreConsume>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

fn set_pre_tx_energy(addr: &[u8], cap: EnergyPreConsume) {
    PRE_TX_ENERGY.with(|m| {
        m.borrow_mut().insert(addr.to_vec(), cap);
    });
}

/// Budget-time capture for an account (caller or origin), if pre-consumed.
pub fn get_pre_tx_energy(addr: &Address) -> Option<EnergyPreConsume> {
    let key: &[u8] = addr.as_bytes();
    PRE_TX_ENERGY.with(|m| m.borrow().get(key).copied())
}

/// Clear the budget-time captures (call once per tx, before its budget).
pub fn clear_pre_tx_energy_quota() {
    PRE_TX_ENERGY.with(|m| m.borrow_mut().clear());
}

/// The captured budget-time frozen quota (`left`) for the pay-time split clamp.
fn pre_tx_energy_quota_for(addr: &Address) -> Option<i64> {
    let key: &[u8] = addr.as_bytes();
    PRE_TX_ENERGY.with(|m| m.borrow().get(key).map(|c| c.left))
}

thread_local! {
    /// The current VM-tx's OUT_OF_TIME status, set once per tx by the executor
    /// immediately before [`pay_energy_bill`] (the sole production caller of the
    /// energy charge path). [`pay_energy_fee`] reads it to mirror java's
    /// `ReceiptCapsule.payEnergyBill` fee-pool guard
    /// (`!contractResult.equals(OUT_OF_TIME)`) without threading the contract
    /// result through the per-account charge primitives. Defaults `false`
    /// (non-OUT_OF_TIME) for any path that does not set it.
    static TX_OUT_OF_TIME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Record the current VM-tx's OUT_OF_TIME status. The executor calls this once
/// per tx, just before [`pay_energy_bill`].
pub fn set_tx_out_of_time(is_out_of_time: bool) {
    TX_OUT_OF_TIME.with(|c| c.set(is_out_of_time));
}

fn tx_out_of_time() -> bool {
    TX_OUT_OF_TIME.with(std::cell::Cell::get)
}

/// java `VMActuator.getAccountEnergyLimitWithFixRatio` (the pre-consume block,
/// VMActuator.java:574-591) and the identical origin block in
/// `getTotalEnergyLimitWithFixRatio` (:757-773): BUDGET-TIME pre-consume of
/// `reserve` frozen energy onto `account`, mutating it in place (decay →
/// `lastTime=now` → merge-add `reserve`) and returning the capture
/// [`reset_account_usage`] needs. Caller only when `support_unfreeze_delay`
/// (== java `allowTvmFreezeV2`). `left_frozen` is the budget-time
/// `getAccountLeftEnergyFromFreeze` (the pay-time split clamp). Caller's
/// `reserve = min(leftFrozen, feeLimit/spe)`; origin's `reserve =
/// creatorEnergyLimit` (may be 0 at `consume_user_resource_percent == 100`,
/// in which case this is just a decay + now-stamp + window-rewrite, as java).
fn apply_energy_pre_consume(
    account: &mut Account,
    dyn_props: &DynamicPropertiesStore,
    now_slot: i64,
    left_frozen: i64,
    reserve: i64,
) -> EnergyPreConsume {
    let gates = ResourceGates {
        support_unfreeze_delay: true,
        support_allow_cancel_all_unfreeze_v2: dyn_props.support_allow_cancel_all_unfreeze_v2(),
    };
    // Snapshot the ORIGINAL raw energy fields BEFORE any mutation — java never
    // commits this pre-consume on VM revert, so on revert we restore these so
    // the charge decays from the original row exactly as java's `useEnergy`.
    let (orig_usage, orig_lct, orig_window, orig_window_optimized) = account
        .account_resource
        .as_ref()
        .map(|r| {
            (
                r.energy_usage,
                r.latest_consume_time_for_energy,
                r.energy_window_size,
                r.energy_window_optimized,
            )
        })
        .unwrap_or((0, 0, 0, false));
    let orig_resource_absent = account.account_resource.is_none();
    // c. updateUsage: decay the stored usage to `now`, rewrite the window.
    update_usage(
        account,
        ResourceKind::Energy,
        now_slot,
        gates,
        dyn_props.allow_harden_resource_calculation(),
    );
    // d. setLatestConsumeTimeForEnergy(now) — AFTER the decay.
    set_latest_time(account, ResourceKind::Energy, now_slot);
    // e. capture the post-decay state (what resetAccountUsage restores to).
    let usage = resource_usage(account, ResourceKind::Energy);
    let size = window_size(account, ResourceKind::Energy);
    let size_v2 = window_size_v2(account, ResourceKind::Energy);
    // f. pre-consume `reserve`: increase(usage, reserve, now, now). lastTime==now
    //    so the decay branch is skipped — a pure window-merge add. `increase_account`
    //    returns the new usage AND rewrites the per-account window in place.
    let merged_usage = increase_account(
        account,
        ResourceKind::Energy,
        usage,
        reserve,
        now_slot,
        now_slot,
        gates,
        dyn_props.allow_harden_resource_calculation(),
    );
    set_usage(account, ResourceKind::Energy, merged_usage);
    // g. capture the post-merge state.
    let merged_size = window_size(account, ResourceKind::Energy);
    EnergyPreConsume {
        left: left_frozen,
        usage,
        size,
        size_v2,
        merged_usage,
        merged_size,
        orig_usage,
        orig_lct,
        orig_window,
        orig_window_optimized,
        orig_resource_absent,
    }
}

/// java `TransactionTrace.resetAccountUsage` / `resetAccountUsageV2`
/// (TransactionTrace.java:290-325): on the SUCCESS path, REMOVE the budget-time
/// pre-consumed window-area from `account` (giving back the unused reserved
/// frozen energy), restoring the post-decay usage/window. For a tx that touched
/// no energy mid-VM this restores `account` EXACTLY to the captured post-decay
/// `usage`/window, so the net is byte-identical to the no-pre-consume flow.
/// Uses raw i64 `wrapping_mul` to match java's `long` area arithmetic (NOT
/// i128/saturating). Does NOT touch `latest_consume_time` (stays `now`).
fn reset_account_usage(account: &mut Account, cap: &EnergyPreConsume, support_v2: bool) {
    let current_size = window_size(account, ResourceKind::Energy);
    let current_usage = resource_usage(account, ResourceKind::Energy);
    // newArea = currentUsage*currentSize - (mergedUsage*mergedSize - usage*size)
    let new_area = current_usage.wrapping_mul(current_size).wrapping_sub(
        cap.merged_usage
            .wrapping_mul(cap.merged_size)
            .wrapping_sub(cap.usage.wrapping_mul(cap.size)),
    );
    // If an area-merge happened during suicide, mergedSize != currentSize → keep
    // the current window; else restore the captured post-decay window.
    let new_size = if cap.merged_size == current_size { cap.size } else { current_size };
    if new_size == 0 {
        return; // defensive: java would ArithmeticException; an energy account never has a 0 window.
    }
    let new_usage = (new_area / new_size).max(0);
    set_usage(account, ResourceKind::Energy, new_usage);
    if support_v2 {
        let current_size_v2 = window_size_v2(account, ResourceKind::Energy);
        let new_size_v2 =
            if cap.merged_size == current_size { cap.size_v2 } else { current_size_v2 };
        set_new_window_size_v2(
            account,
            ResourceKind::Energy,
            if new_usage == 0 { 0 } else { new_size_v2 },
        );
    } else {
        set_new_window_size(
            account,
            ResourceKind::Energy,
            if new_usage == 0 { 0 } else { new_size },
        );
    }
}

/// The two-step caller energy quota (`energy_limit - recover(decayed_D)`),
/// computed IDENTICALLY to [`consume_energy`]'s `quota_left`, captured at budget
/// time so the frozen-vs-fee split bills against the PRE-rent value (java
/// `payEnergyBill` parity).
pub fn caller_energy_quota_left(
    account: &Account,
    dyn_props: &DynamicPropertiesStore,
    now_slot: i64,
) -> i64 {
    let res = account.account_resource.clone().unwrap_or_default();
    let decayed_usage = if dyn_props.support_unfreeze_delay() {
        let gates = ResourceGates {
            support_unfreeze_delay: true,
            support_allow_cancel_all_unfreeze_v2: dyn_props.support_allow_cancel_all_unfreeze_v2(),
        };
        let mut q = account.clone();
        update_usage(
            &mut q,
            ResourceKind::Energy,
            now_slot,
            gates,
            dyn_props.allow_harden_resource_calculation(),
        );
        let decayed_d = resource_usage(&q, ResourceKind::Energy);
        recovery_account(
            &q,
            ResourceKind::Energy,
            decayed_d,
            now_slot,
            now_slot,
            dyn_props.allow_harden_resource_calculation(),
        )
    } else {
        increase_default(res.energy_usage, 0, res.latest_consume_time_for_energy, now_slot)
    };
    let energy_limit = calculate_global_energy_limit(account, dyn_props);
    energy_limit.saturating_sub(decayed_usage).max(0)
}

/// What happened during a `consume_energy` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnergyCharge {
    /// All the energy was covered by the caller's frozen-energy quota.
    Frozen {
        energy_used: i64,
        new_energy_usage: i64,
    },
    /// All the energy was paid in TRX (`energy_used * energy_fee`).
    Fee { energy_used: i64, fee_sun: i64 },
    /// Mixed: some covered by the frozen quota, the remainder by TRX
    /// fee. java-tron splits the bill this way when the quota covers
    /// part of the cost — the frozen-quota slice is debited first, then
    /// the leftover energy is converted to TRX.
    Mixed {
        energy_used: i64,
        energy_from_frozen: i64,
        fee_sun: i64,
        new_energy_usage: i64,
    },
}

/// Hard errors — caller should mark the tx as failed (or revert).
#[derive(Debug, thiserror::Error)]
pub enum EnergyError {
    #[error("account not found")]
    AccountMissing,
    #[error("account has insufficient frozen energy + balance to cover {energy_used} energy ({fee_sun} sun fee)")]
    Insufficient { energy_used: i64, fee_sun: i64 },
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Consume energy for the given caller. Mirrors
/// `EnergyProcessor.useEnergy(accountCapsule, energy, now)` plus the
/// TRX-fee fallback from `TransactionTrace.pay`.
///
/// Returns the kind of charge applied. Mutates `caller`'s account row
/// in `accounts`. If the caller has neither sufficient quota nor TRX,
/// returns [`EnergyError::Insufficient`] and leaves state untouched
/// (caller will revert the tx session).
///
/// In the pre-`ALLOW_TVM_FREEZE`, pre-Stake-2.0 era `useEnergy` can bail out
/// before touching the account at all; see `over_limit_bailout` below. The
/// returned [`EnergyCharge`] is shaped the same either way, matching java —
/// `ReceiptCapsule` sets the receipt's energy fields from the requested split
/// regardless of what `useEnergy` returned.
pub fn consume_energy(
    accounts: &AccountStore,
    dyn_props: &DynamicPropertiesStore,
    caller: &Address,
    energy_used: u64,
    now_slot: i64,
) -> Result<EnergyCharge, EnergyError> {
    // NOTE: do NOT early-return on `energy_used == 0`. java-tron's
    // `payEnergyBill` calls `useEnergy(account, usage, now)` even with
    // `usage == 0` (origin charged 0% under `consume_user_resource_percent
    // == 100`, or caller charged 0 when the origin covers all), and past its
    // over-limit bail-out (`over_limit_bailout` below) `useEnergy` decays
    // `energy_usage`, rewrites the per-account window, and stamps
    // `latest_consume_time` whatever the charge is. Skipping that for a 0
    // charge left the account's usage stale-high, so its NEXT charge decayed
    // from the wrong base and over-charged `energy_fee` by a unit or
    // two — a silent per-account drift that cascades. The executor only calls
    // into the energy path when the tx's TOTAL energy is > 0 (java's
    // `energyUsageTotal <= 0` guard), so a 0 here is always a real split slice.
    let energy_used_i = energy_used as i64;
    let mut account = accounts.get(caller)?.ok_or(EnergyError::AccountMissing)?;

    // Read current windowed-decay of the caller's energy_usage. java-tron
    // uses `recovery()` when supportUnfreezeDelay is on (preserves the
    // per-account window), else `increase()` with the default window.
    let support_unfreeze_delay = dyn_props.support_unfreeze_delay();
    // Clone (not move) so `account.account_resource` stays intact: the
    // account-aware growth path mutates the window fields on it in place.
    let res = account.account_resource.clone().unwrap_or_default();
    let current_usage = res.energy_usage;
    let latest_consume = res.latest_consume_time_for_energy;
    let decayed_usage = if support_unfreeze_delay {
        // java computes the caller's remaining frozen-energy quota in
        // `ReceiptCapsule.payEnergyBill` via `getAccountLeftEnergyFromFreeze`,
        // and by then the VM's `updateUsage` has ALREADY decayed+floored
        // `energy_usage` to `decayed_D` and rewritten the per-account window.
        // `getAccountLeftEnergyFromFreeze` then `recover(decayed_D, now, now)` —
        // `lastTime == now` so no further time-decay, but the
        // `divideCeil(decayed_D*precision, window_after)*window_after/precision`
        // round-trip can nudge it up a unit. A single `recover(current_usage)`
        // (one decay, no re-quantize) undershoots that quota by the occasional
        // unit, so the staked-vs-fee split — and hence the stored
        // `energy_usage` — drifts vs java. Replicate the two-step quota on a
        // clone (no mutation of the real account before the balance pre-flight).
        let gates = ResourceGates {
            support_unfreeze_delay: true,
            support_allow_cancel_all_unfreeze_v2: dyn_props.support_allow_cancel_all_unfreeze_v2(),
        };
        let mut q = account.clone();
        update_usage(
            &mut q,
            ResourceKind::Energy,
            now_slot,
            gates,
            dyn_props.allow_harden_resource_calculation(),
        );
        let decayed_d = resource_usage(&q, ResourceKind::Energy);
        recovery_account(
            &q,
            ResourceKind::Energy,
            decayed_d,
            now_slot,
            now_slot,
            dyn_props.allow_harden_resource_calculation(),
        )
    } else {
        increase_default(current_usage, 0, latest_consume, now_slot)
    };

    let energy_limit = calculate_global_energy_limit(&account, dyn_props);
    let quota_left = energy_limit.saturating_sub(decayed_usage).max(0);
    // SELF-RENT FIX (verified java-exact, e.g. 9fa74013 energy_fee 0→842900):
    // bill the frozen-vs-fee split against the budget-time `callerEnergyLeft`,
    // not this post-execution re-read (which is inflated when the caller
    // self-rented mid-tx). Identical to `quota_left` when the caller did NOT
    // self-rent, so a no-op there.
    //
    // java selects between the capture and a live re-read on the same gate it
    // uses for the origin clamp (`ReceiptCapsule.payEnergyBill`:289-294):
    //
    //   if (getAllowTvmFreeze() == 1 || supportUnfreezeDelay()) {
    //     accountEnergyLeft = callerEnergyLeft;
    //   } else {
    //     accountEnergyLeft = energyProcessor.getAccountLeftEnergyFromFreeze(account);
    //   }
    //
    // Before proposal #52 the FREEZE/UNFREEZE opcodes do not exist, so nothing
    // can self-rent and java bills against the live value; matching that keeps
    // the frozen slice — which is the `energy` argument java hands to
    // `useEnergy`, and so the left-hand side of its over-limit bail-out — equal
    // to java's in every era.
    let quota_left = if dyn_props.allow_tvm_freeze() == 1 || support_unfreeze_delay {
        pre_tx_energy_quota_for(caller).unwrap_or(quota_left)
    } else {
        quota_left
    };
    let energy_window_before = window_size(&account, ResourceKind::Energy);
    let energy_window_before_v2 = window_size_v2(&account, ResourceKind::Energy);
    let account_pre_decay = account.clone();

    let energy_from_frozen = quota_left.min(energy_used_i);
    let energy_remainder = energy_used_i - energy_from_frozen;

    let fee_per_energy = dyn_props.energy_fee().max(0);
    let fee = energy_remainder.saturating_mul(fee_per_energy);

    // Pre-flight: if there's a remainder, the caller must have the TRX.
    if energy_remainder > 0 && account.balance < fee {
        return Err(EnergyError::Insufficient {
            energy_used: energy_used_i,
            fee_sun: fee,
        });
    }

    // java `EnergyProcessor.useEnergy` returns early — before ANY mutation —
    // when the charge exceeds the account's headroom and neither
    // ALLOW_TVM_FREEZE nor the Stake-2.0 unfreeze delay is active
    // (EnergyProcessor.java:112-116). Everything that touches the row sits
    // after that return: the growth `increase`, `setEnergyUsage`,
    // `setLatestOperationTime`, `setLatestConsumeTimeForEnergy`, the
    // `accountStore.put` and the adaptive `BLOCK_ENERGY_USAGE` bump
    // (EnergyProcessor.java:118-136).
    //
    // The subtraction is SIGNED and deliberately unclamped. An account already
    // past its limit has negative headroom, and the callers pre-clamp the
    // frozen slice to `max(limit - decayed, 0)` — so the comparison reads
    // `0 > negative`, holds, and the row is left completely untouched. That
    // frozen anchor is load-bearing: a later charge then decays it with a
    // SINGLE linear `increase` step across the whole elapsed span
    // (`u * (1 - N / window)`), where a row re-stamped on every call would
    // instead compound one decay per slot (`u * (1 - 1 / window)^N`). The
    // compounding form is strictly larger, so a re-stamped account keeps a
    // higher usage and a smaller quota, and regains its headroom several
    // blocks later than java does.
    //
    // Both operands are the values computed here rather than any pay-time
    // clamp held elsewhere: java's `useEnergy` re-derives `energyLimit` and the
    // decayed usage itself.
    let over_limit_bailout = energy_from_frozen > energy_limit.saturating_sub(decayed_usage)
        && dyn_props.allow_tvm_freeze() == 0
        && !support_unfreeze_delay;

    // Charge the frozen-quota slice. java-tron's `ReceiptCapsule.payEnergyBill`
    // ALWAYS calls `EnergyProcessor.useEnergy(account, frozenPortion, now)` —
    // including when the frozen portion is 0 (the caller pays the whole bill by
    // fee). Past the bail-out above, `useEnergy` decays `energy_usage` (the
    // windowed `increase()`), rewrites the per-account window, and stamps
    // `latest_consume_time`. The previous code special-cased `frozen == 0` to
    // ONLY stamp the time — skipping the decay + window rewrite — which left
    // `energy_usage` stale-high and the window un-recomputed, so the account's
    // NEXT charge decayed from the wrong base and over-charged `energy_fee` by a
    // unit or two: a silent per-account drift that cascades into balance/
    // contractRet divergences. Run the identical path for `frozen == 0` (the
    // `increase` with `usage = 0` is exactly java's `useEnergy(.., 0, now)`).
    let new_energy_usage = if over_limit_bailout {
        // Nothing is written back, so the stored usage keeps its anchor value.
        current_usage
    } else if support_unfreeze_delay {
        // java-tron `useEnergy`: the account-aware `increase()` recomputes AND
        // writes back the per-account energy window (energy_window_size /
        // energy_window_optimized) in place.
        let gates = ResourceGates {
            support_unfreeze_delay: true,
            support_allow_cancel_all_unfreeze_v2: dyn_props.support_allow_cancel_all_unfreeze_v2(),
        };
        // java's VM energy is TWO-PHASE, and the two phases now live in two
        // places: the budget (`vm_energy_budget_trigger`/`_create`) does phase 1
        // — `EnergyProcessor.updateUsage` (decay+floor to `decayed_D`, rewrite
        // window, stamp `latest_consume_time = now`) plus the frozen pre-consume
        // — and persists it BEFORE the VM, so an in-VM UNDELEGATE/DELEGATE reads
        // the un-decayed base. On success `TransactionTrace.resetAccountUsage`
        // then restores `decayed_D` (un-touched-energy txs net unchanged). So by
        // the time we get here the row is ALREADY at `(decayed_D, window_after,
        // latest_consume_time = now)` (or, on revert, the un-reset merged value).
        // Phase 2 — `ReceiptCapsule.payEnergyBill -> EnergyProcessor.useEnergy`
        // — is then a SINGLE `increase(currentUsage, staked, latestConsumeTime,
        // now)`. `latestConsumeTime == now` so the decay branch is skipped (pure
        // window-merge add). Do NOT `updateUsage` again here: that extra
        // div-ceil re-quantize is not in java's `useEnergy` and would drift.
        let new = increase_account(
            &mut account,
            ResourceKind::Energy,
            res.energy_usage,
            energy_from_frozen,
            res.latest_consume_time_for_energy,
            now_slot,
            gates,
            dyn_props.allow_harden_resource_calculation(),
        );
        let r = account.account_resource.get_or_insert_with(Default::default);
        r.energy_usage = new;
        r.latest_consume_time_for_energy = now_slot;
        new
    } else {
        let new = increase_default(decayed_usage, energy_from_frozen, now_slot, now_slot);
        let new_res = AccountResource {
            energy_usage: new,
            latest_consume_time_for_energy: now_slot,
            ..res.clone()
        };
        account.account_resource = Some(new_res);
        new
    };

    // Apply the TRX fee slice, if any.
    if energy_remainder > 0 {
        account.balance -= fee;
        pay_energy_fee(accounts, dyn_props, fee)?;
    }
    if over_limit_bailout {
        // `useEnergy` persisted nothing, but its two callers differ. The caller
        // path runs the TRX-fee remainder logic and then `accountStore.put`
        // whatever `useEnergy` returned (ReceiptCapsule.java:306-355), so the
        // fee slice and its balance deduction still land. The origin path is a
        // bare `useEnergy(origin, originUsage, now)` with no surrounding write
        // (ReceiptCapsule.java:254), and the origin share is pre-clamped to the
        // origin's own quota so it never carries a remainder — leaving that row
        // genuinely untouched.
        if energy_remainder > 0 {
            accounts.put(caller, &account)?;
        }
    } else {
        account.latest_opration_time = head_block_timestamp(dyn_props);
        accounts.put(caller, &account)?;
    }

    // BLOCK_ENERGY_USAGE accumulator: drives the adaptive-energy
    // recalculation at every block boundary (or maintenance, depending
    // on java-tron's path). java accumulates it in two separate places:
    // `EnergyProcessor.useEnergy` adds only the FROZEN slice, and only past
    // the over-limit bail-out (EnergyProcessor.java:133-136), while
    // `ReceiptCapsule.payEnergyBill` adds the TRX-paid remainder in its own
    // bump (ReceiptCapsule.java:309-314) which the bail-out does not reach.
    // `wrapping_add` matches java's plain `long +=` (both sites do
    // `getBlockEnergyUsage() + energy`, which wraps on i64 overflow rather
    // than saturating). It is also the exact fold the Block-STM
    // commutative-delta commit replays (`base + Σ delta` via `wrapping_add`),
    // so the serial and parallel paths stay byte-identical for this
    // accumulator at the (physically unreachable) overflow boundary.
    //
    // java gates the remainder bump additionally on
    // `forkController.pass(VERSION_3_6_5)`. That predicate reads SR
    // block-version adoption statistics (`statsByVersion(9)`), state this node
    // does not track, so the remainder is accumulated ungated here. Both bumps
    // are inert while ALLOW_ADAPTIVE_ENERGY is 0 — its mainnet value — and
    // block version 9 reached unanimous adoption long before proposal 21 could
    // turn adaptive energy on.
    if dyn_props.allow_adaptive_energy() == 1 {
        let frozen_bump = if over_limit_bailout { 0 } else { energy_from_frozen };
        let cur = dyn_props.block_energy_usage();
        dyn_props
            .save_block_energy_usage(cur.wrapping_add(frozen_bump).wrapping_add(energy_remainder));
    }

    if let Ok(t) = std::env::var("TRON_ETRACE") {
        let addr: String = caller.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
        if t.split(',').any(|x| addr == x.trim().trim_start_matches("0x")) {
            // DECAY-PATH CONSISTENCY CHECK: caller_left uses recovery_account
            // (increase_legacy), new_usage uses increase_account (increase_v2).
            // Recompute the decayed usage via the increase_account(usage=0) path
            // on a clone and compare — a difference proves the two paths decay
            // the same usage inconsistently (the off-by-1 stake-vs-burn split).
            let mut clone = account_pre_decay.clone();
            let gates_dbg = ResourceGates {
                support_unfreeze_delay: dyn_props.support_unfreeze_delay(),
                support_allow_cancel_all_unfreeze_v2: dyn_props
                    .support_allow_cancel_all_unfreeze_v2(),
            };
            let decayed_via_increase = increase_account(
                &mut clone,
                ResourceKind::Energy,
                current_usage,
                0,
                latest_consume,
                now_slot,
                gates_dbg,
                dyn_props.allow_harden_resource_calculation(),
            );
            eprintln!(
                "EDECAY addr={addr} cusage={current_usage} decayed_recovery={decayed_usage} decayed_via_increase={decayed_via_increase} delta={}",
                decayed_via_increase - decayed_usage
            );
            eprintln!(
                "ETRACE addr={addr} cusage={current_usage} lct={latest_consume} now={now_slot} \
                 win_before={energy_window_before} winv2_before={energy_window_before_v2} \
                 decayed={decayed_usage} limit={energy_limit} froze={} \
                 quota_left={quota_left} eused={energy_used_i} from_frozen={energy_from_frozen} \
                 new_usage={new_energy_usage} win_after={} winv2_after={} fee={fee} tew={} tel={}",
                all_frozen_balance_for_energy(&account),
                window_size(&account, ResourceKind::Energy),
                window_size_v2(&account, ResourceKind::Energy),
                dyn_props.total_energy_weight(),
                dyn_props.total_energy_current_limit(),
            );
        }
    }

    Ok(match (energy_from_frozen, energy_remainder) {
        (frozen, 0) => EnergyCharge::Frozen {
            energy_used: frozen,
            new_energy_usage,
        },
        (0, _) => EnergyCharge::Fee {
            energy_used: energy_used_i,
            fee_sun: fee,
        },
        (frozen, _) => EnergyCharge::Mixed {
            energy_used: energy_used_i,
            energy_from_frozen: frozen,
            fee_sun: fee,
            new_energy_usage,
        },
    })
}

/// `EnergyProcessor.calculateGlobalEnergyLimit`. Sum all sources of
/// energy frozen-weight, then scale by `TOTAL_ENERGY_CURRENT_LIMIT /
/// TOTAL_ENERGY_WEIGHT`.
pub fn calculate_global_energy_limit(
    account: &Account,
    dyn_props: &DynamicPropertiesStore,
) -> i64 {
    let froze_balance = all_frozen_balance_for_energy(account);
    let total_limit = dyn_props.total_energy_current_limit();
    let total_weight = dyn_props.total_energy_weight();
    // ALLOW_HARDEN_RESOURCE_CALCULATION (proposal #97) is OFF on mainnet, so
    // java runs the legacy IEEE-754 `double` scaling; we must match it or the
    // stake-vs-TRX-burn split (energy_fee) drifts by a few units.
    let harden = dyn_props.allow_harden_resource_calculation();

    if dyn_props.support_unfreeze_delay() {
        return calculate_global_limit_v2(froze_balance, total_limit, total_weight, harden);
    }
    if froze_balance < TRX_PRECISION {
        return 0;
    }
    if total_weight == 0 {
        return 0;
    }
    if dyn_props.allow_new_reward() && total_weight <= 0 {
        return 0;
    }
    calculate_global_limit_v1(froze_balance, total_limit, total_weight, harden)
}

/// java `RepositoryImpl.calculateGlobalEnergyLimit` — the VM-budget variant,
/// which (unlike `EnergyProcessor`) has NO freeze-v2 branch: it always floors
/// the weight to whole TRX. Under `ALLOW_HARDEN_RESOURCE_CALCULATION` (#97) it
/// scales that floored weight in exact `BigInteger`; otherwise the legacy
/// `double`. Feeds `getAccountLeftEnergyFromFreeze` on the VM path (fix/float
/// ratio budgets and the origin quota), which must NOT keep the fractional
/// weight the `EnergyProcessor` bill path does.
pub fn repository_calculate_global_energy_limit(
    account: &Account,
    dyn_props: &DynamicPropertiesStore,
) -> i64 {
    let froze_balance = all_frozen_balance_for_energy(account);
    if froze_balance < TRX_PRECISION {
        return 0;
    }
    let total_limit = dyn_props.total_energy_current_limit();
    let total_weight = dyn_props.total_energy_weight();
    let harden = dyn_props.allow_harden_resource_calculation();
    calculate_global_limit_v1(froze_balance, total_limit, total_weight, harden)
}

/// Sum of all energy weight: the v2 frozen-for-energy entry, the
/// legacy v1 `frozen_balance_for_energy`, and the acquired-delegated
/// v1/v2 amounts. Mirrors
/// `AccountCapsule.getAllFrozenBalanceForEnergy`.
fn all_frozen_balance_for_energy(account: &Account) -> i64 {
    let res = account.account_resource.unwrap_or_default();
    let v2: i64 = account
        .frozen_v2
        .iter()
        .filter(|fb| fb.r#type == 1) // ENERGY
        .map(|fb| fb.amount)
        .sum();
    let v1 = res
        .frozen_balance_for_energy
        .map(|f| f.frozen_balance)
        .unwrap_or(0);
    v2.saturating_add(v1)
        .saturating_add(res.acquired_delegated_frozen_balance_for_energy)
        .saturating_add(res.acquired_delegated_frozen_v2_balance_for_energy)
}

fn head_block_timestamp(dyn_props: &DynamicPropertiesStore) -> i64 {
    dyn_props.latest_block_header_timestamp().unwrap_or(0)
}

/// Result of `pay_energy_bill`: the origin's contribution (if any) and
/// the caller's. The origin's share is always `EnergyCharge::Frozen`
/// (origin only contributes from its frozen quota, never a TRX fee —
/// the pre-clamp guarantees `originUsage <= origin_quota_left`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnergyBill {
    /// `None` when no split applied (caller == origin, origin missing,
    /// or the percent / origin-quota math produced zero origin usage).
    pub origin_charge: Option<EnergyCharge>,
    /// The caller's slice — always present, may be `EnergyCharge::Frozen`
    /// with `energy_used = 0` if origin covered the whole bill.
    pub caller_charge: EnergyCharge,
}

/// java-tron's `consume_user_resource_percent` is the percentage of
/// each call's energy charged to the CALLER. The origin pays the
/// complement, clamped to `[0, 100]` defensively against bad contract
/// rows. Mirrors `payEnergyBill`'s `percent` derivation.
fn origin_percent(consume_user_resource_percent: i64) -> i64 {
    (100 - consume_user_resource_percent).clamp(0, 100)
}

/// java `EnergyProcessor.getAccountLeftEnergyFromFreeze` — the account's
/// currently-available staked energy: the global limit derived from its
/// frozen-for-energy balance minus its windowed-decayed `energy_usage`,
/// floored at 0. The pre-execution VM energy budget
/// ([`vm_energy_budget_trigger`] / [`account_energy_limit_with_fix_ratio`]) and
/// the per-account `origin_quota_left` charge clamp both read through this so
/// the budget and the charge stay consistent.
pub fn account_left_energy_from_freeze(
    account: &Account,
    dyn_props: &DynamicPropertiesStore,
    now_slot: i64,
) -> i64 {
    let (energy_usage, latest_consume) = account
        .account_resource
        .as_ref()
        .map(|r| (r.energy_usage, r.latest_consume_time_for_energy))
        .unwrap_or((0, 0));
    let decayed_usage = if dyn_props.support_unfreeze_delay() {
        // Window-interpreted decay — see `consume_energy`.
        recovery_account(
            account,
            ResourceKind::Energy,
            energy_usage,
            latest_consume,
            now_slot,
            dyn_props.allow_harden_resource_calculation(),
        )
    } else {
        increase_default(energy_usage, 0, latest_consume, now_slot)
    };
    let energy_limit = repository_calculate_global_energy_limit(account, dyn_props);
    energy_limit.saturating_sub(decayed_usage).max(0)
}

/// How much energy the origin account could pay from its frozen quota
/// right now. Returns 0 if the account has no row.
///
/// Pre-clamping the origin's share by this value guarantees the
/// subsequent `consume_energy` call against origin can never go through
/// the TRX-fee path (origin never pays a fee — that's the caller's
/// responsibility per `payEnergyBill`).
fn origin_quota_left(
    accounts: &AccountStore,
    dyn_props: &DynamicPropertiesStore,
    origin: &Address,
    now_slot: i64,
) -> Result<i64, EnergyError> {
    let Some(account) = accounts.get(origin)? else {
        return Ok(0);
    };
    Ok(account_left_energy_from_freeze(&account, dyn_props, now_slot))
}

/// java `Constant.CREATOR_DEFAULT_ENERGY_LIMIT` (1000 × 10_000). A contract row
/// whose stored `origin_energy_limit` is the proto default `0`
/// (`PB_DEFAULT_ENERGY_LIMIT`) predates the per-contract origin cap and is
/// treated as this value. Mirrors `ContractCapsule.getOriginEnergyLimit`.
pub const CREATOR_DEFAULT_ENERGY_LIMIT: i64 = 1000 * 10_000;

/// java `ContractCapsule.getOriginEnergyLimit`: a stored `0` maps to
/// [`CREATOR_DEFAULT_ENERGY_LIMIT`]. Applied to BOTH the pre-execution energy
/// budget and the post-execution charge so an old contract (`origin_energy_limit
/// == 0`, common for pre-2020 deploys) lets its origin subsidize the caller's
/// energy exactly as java does — without this the caller is over-charged for
/// every call to such a contract.
pub fn effective_origin_energy_limit(raw_origin_energy_limit: i64) -> i64 {
    if raw_origin_energy_limit == 0 {
        CREATOR_DEFAULT_ENERGY_LIMIT
    } else {
        raw_origin_energy_limit
    }
}

/// sun-per-energy, java `VMActuator`: `energyFee` when `> 0`, else
/// `VMConstant.SUN_PER_ENERGY` (100). Differs from [`DynamicPropertiesStore::
/// energy_fee`] only when the stored fee is a non-positive misconfiguration.
fn sun_per_energy(dyn_props: &DynamicPropertiesStore) -> i64 {
    let f = dyn_props.energy_fee();
    if f > 0 {
        f
    } else {
        100
    }
}

/// java `VMActuator.getAccountEnergyLimitWithFixRatio` — the CALLER's energy
/// budget: `min(leftFrozenEnergy + max(balance - callValue, 0) / sunPerEnergy,
/// feeLimit / sunPerEnergy)`. Pure read (no `energy_usage` reservation write —
/// our charge in [`consume_energy`] already lands java's net final state, so
/// replaying java's reserve-then-refund would double-count). Used directly as
/// the budget for `CreateSmartContract` (caller == origin) and as the caller
/// term of [`vm_energy_budget_trigger`].
pub fn account_energy_limit_with_fix_ratio(
    caller: &Account,
    dyn_props: &DynamicPropertiesStore,
    fee_limit: i64,
    call_value: i64,
    now_slot: i64,
) -> i64 {
    let spe = sun_per_energy(dyn_props);
    let left_frozen = account_left_energy_from_freeze(caller, dyn_props, now_slot);
    let energy_from_balance = caller.balance.saturating_sub(call_value).max(0) / spe;
    let available = left_frozen.saturating_add(energy_from_balance);
    let energy_from_fee_limit = fee_limit / spe;
    available.min(energy_from_fee_limit)
}

/// `ENERGY_LIMIT_HARD_FORK` activation block. At or after it the VM energy
/// budget uses the FIX ratio; before it, the FLOAT ratio. Re-exported so the
/// height and its persisted-head comparison live in exactly one place.
pub use tron_chainbase::{energy_limit_hard_fork_active, ENERGY_LIMIT_HARD_FORK_BLOCK};

/// java `VMActuator.getEnergyFee` (VMActuator.java:105-112): the frozen-balance
/// slice corresponding to `frozen` energy out of `total` energy backed by
/// `usage` balance — `frozen * usage / total` (0 when `total <= 0`). Widened to
/// i128 to match java's `BigInteger` intermediate.
fn get_energy_fee(usage: i64, frozen: i64, total: i64) -> i64 {
    if total <= 0 {
        return 0;
    }
    ((frozen as i128 * usage as i128) / total as i128) as i64
}

/// java `VMActuator.getAccountEnergyLimitWithFloatRatio` — the caller budget
/// PRE-`ENERGY_LIMIT_HARD_FORK` (block 4,727,890). Differs from the fix-ratio
/// variant only in `energyFromFeeLimit`: when the account holds frozen energy
/// the fee-limit headroom is the PROPORTIONAL `totalEnergy * feeLimit /
/// totalBalance` (when the left-frozen balance covers the fee) or
/// `leftFrozen + (feeLimit - leftBalance) / sunPerEnergy` (otherwise), rather
/// than the flat `feeLimit / sunPerEnergy`.
pub fn account_energy_limit_with_float_ratio(
    caller: &Account,
    dyn_props: &DynamicPropertiesStore,
    fee_limit: i64,
    call_value: i64,
    now_slot: i64,
) -> i64 {
    let spe = sun_per_energy(dyn_props);
    let left_frozen = account_left_energy_from_freeze(caller, dyn_props, now_slot);
    let call_value = call_value.max(0);
    let energy_from_balance = caller.balance.saturating_sub(call_value).max(0) / spe;

    let total_balance = all_frozen_balance_for_energy(caller);
    let energy_from_fee_limit = if total_balance == 0 {
        fee_limit / spe
    } else {
        let total_energy = repository_calculate_global_energy_limit(caller, dyn_props);
        let left_balance = get_energy_fee(total_balance, left_frozen, total_energy);
        if left_balance >= fee_limit {
            ((total_energy as i128 * fee_limit as i128) / total_balance as i128) as i64
        } else {
            left_frozen.saturating_add((fee_limit - left_balance) / spe)
        }
    };
    left_frozen
        .saturating_add(energy_from_balance)
        .min(energy_from_fee_limit)
}

/// java `VMActuator.getTotalEnergyLimitWithFloatRatio` — the PRE-fork
/// TriggerSmartContract budget (caller + creator split). Simpler than the
/// fix-ratio variant: no per-origin BigInteger cap, just the
/// `caller * 100 / percent` vs `caller + creatorLeftFrozen` branch.
pub fn total_energy_limit_with_float_ratio(
    creator: &Account,
    caller: &Account,
    dyn_props: &DynamicPropertiesStore,
    consume_user_resource_percent: i64,
    fee_limit: i64,
    call_value: i64,
    now_slot: i64,
) -> i64 {
    let caller_energy_limit =
        account_energy_limit_with_float_ratio(caller, dyn_props, fee_limit, call_value, now_slot);
    if creator.address == caller.address {
        return caller_energy_limit;
    }
    let creator_energy_limit = account_left_energy_from_freeze(creator, dyn_props, now_slot);
    // java always passes the clamped `getConsumeUserResourcePercent()` ([0,100],
    // and CREATE-by-contract forces 100); clamp here for parity + safety, as the
    // fix-ratio path does.
    let percent = consume_user_resource_percent.clamp(0, 100);
    // java compares with plain longs; widen to i128 so large frozen-energy values
    // can't overflow (the result fits i64 for any realistic budget). The division
    // only runs when the condition holds, which requires `percent > 0`.
    if creator_energy_limit as i128 * percent as i128
        > (100 - percent) as i128 * caller_energy_limit as i128
    {
        ((caller_energy_limit as i128 * 100) / percent.max(1) as i128) as i64
    } else {
        caller_energy_limit.saturating_add(creator_energy_limit)
    }
}

/// java `TransactionTrace.pay`'s SUCCESS-path reset (TransactionTrace.java:261-279):
/// REMOVE the budget-time pre-consumed frozen energy from the ORIGIN (first) and
/// the CALLER, restoring the post-decay usage so `pay_energy_bill` charges off
/// the right base. MUST be called only on the VM-success path (java gates on
/// `exception == null && !isRevert()`); on revert the pre-consume is left in
/// place (and the charge still applies). No-op under the legacy (pre-Stake2.0)
/// gate or when an account had no capture. Idempotent within a tx (captures
/// cleared at the next budget).
pub fn reset_energy_pre_consume(
    accounts: &AccountStore,
    dyn_props: &DynamicPropertiesStore,
    caller: &Address,
    origin: Option<&Address>,
) -> Result<(), EnergyError> {
    if !dyn_props.support_unfreeze_delay() {
        return Ok(());
    }
    let support_v2 = dyn_props.support_allow_cancel_all_unfreeze_v2();
    // ORIGIN first (java order), only a distinct origin that was pre-consumed.
    if let Some(o) = origin {
        if o != caller {
            if let (Some(cap), Some(mut a)) = (get_pre_tx_energy(o), accounts.get(o)?) {
                reset_account_usage(&mut a, &cap, support_v2);
                accounts.put(o, &a)?;
            }
        }
    }
    if let (Some(cap), Some(mut a)) = (get_pre_tx_energy(caller), accounts.get(caller)?) {
        reset_account_usage(&mut a, &cap, support_v2);
        accounts.put(caller, &a)?;
    }
    Ok(())
}

/// java `TransactionTrace.pay` for a SUCCESS that used NO energy, under
/// `ALLOW_TVM_RESOURCE_OPTIMIZATION` (proposal #104):
///
/// ```java
/// if (dynamicPropertiesStore.allowTvmResourceOptimization()
///     && receipt.getEnergyUsageTotal() <= 0) {
///   if (origin != null && !caller.getAddress().equals(origin.getAddress())) {
///     accountStore.put(origin.getAddress().toByteArray(), origin);
///   }
///   accountStore.put(caller.getAddress().toByteArray(), caller);
/// }
/// ```
///
/// i.e. the `resetAccountUsage`d origin (first, distinct and existing only) and
/// caller are stored even though `ReceiptCapsule.payEnergyBill` returns early.
/// Before #104 nothing stores them, so the caller must NOT run any reset for a
/// zero-energy success: the committed budget reservation simply stays.
///
/// Unlike [`reset_energy_pre_consume`] an account WITHOUT a budget capture is
/// reset and stored as well, with an all-zero capture — java feeds
/// `resetAccountUsage` the receipt's fields, which are all zero when
/// `VMActuator.call` computed no budget (a contract with no code). That leaves
/// the usage as it is but rewrites the window. Same `supportUnfreezeDelay()`
/// gate as the reset itself.
pub fn store_zero_usage_energy_reset(
    accounts: &AccountStore,
    dyn_props: &DynamicPropertiesStore,
    caller: &Address,
    origin: Option<&Address>,
) -> Result<(), EnergyError> {
    if !dyn_props.support_unfreeze_delay() {
        return Ok(());
    }
    let support_v2 = dyn_props.support_allow_cancel_all_unfreeze_v2();
    let reset_and_store = |addr: &Address| -> Result<(), EnergyError> {
        if let Some(mut a) = accounts.get(addr)? {
            let cap = get_pre_tx_energy(addr).unwrap_or_default();
            reset_account_usage(&mut a, &cap, support_v2);
            accounts.put(addr, &a)?;
        }
        Ok(())
    };
    if let Some(o) = origin {
        if o != caller {
            reset_and_store(o)?;
        }
    }
    reset_and_store(caller)
}

/// VM-REVERT energy handling: on a non-Success VM outcome java NEVER commits the
/// budget pre-consume (it lives in the discarded `rootRepository` cache), so
/// `payEnergyBill` reads the ORIGINAL `accountStore` row and `useEnergy` decays
/// from `(orig_usage, orig_lct)`. Our budget persisted the pre-consume to the
/// outer session (which SURVIVES the VM revert), so on revert we must UNDO it —
/// restore the caller (and distinct origin) to their original pre-budget energy
/// fields — so the subsequent `consume_energy` charge decays from the original
/// exactly as java. Call ONLY on the non-Success path, under the budget's gate.
pub fn revert_energy_pre_consume(
    accounts: &AccountStore,
    dyn_props: &DynamicPropertiesStore,
    caller: &Address,
    origin: Option<&Address>,
) -> Result<(), EnergyError> {
    if !dyn_props.support_unfreeze_delay() {
        return Ok(());
    }
    // ORIGIN first (java order), distinct origin only.
    if let Some(o) = origin {
        if o != caller {
            if let (Some(cap), Some(mut a)) = (get_pre_tx_energy(o), accounts.get(o)?) {
                cap.restore_original(&mut a);
                accounts.put(o, &a)?;
            }
        }
    }
    if let (Some(cap), Some(mut a)) = (get_pre_tx_energy(caller), accounts.get(caller)?) {
        cap.restore_original(&mut a);
        accounts.put(caller, &a)?;
    }
    Ok(())
}

/// java `VMActuator.getTotalEnergyLimitWithFixRatio` for a `TriggerSmartContract`
/// call: the caller's budget plus the contract creator's subsidy.
///
/// * `caller` / `creator` are the resolved account rows. Pass `creator = None`
///   when the contract has no distinct origin (origin == caller, or the
///   contract row is missing) — then only the caller term applies.
/// * `consume_user_resource_percent` is the % charged to the caller (clamped to
///   `[0,100]`); the origin subsidizes `100 - percent`.
/// * `raw_origin_energy_limit` is the contract's stored cap (the `0 → default`
///   remap is applied here via [`effective_origin_energy_limit`]).
///
/// Pure reads — the actual split charge happens after execution in
/// [`pay_energy_bill`].
pub fn vm_energy_budget_trigger(
    accounts: &AccountStore,
    dyn_props: &DynamicPropertiesStore,
    caller_addr: &Address,
    caller: &Account,
    creator: Option<(&Address, &Account)>,
    consume_user_resource_percent: i64,
    raw_origin_energy_limit: i64,
    fee_limit: i64,
    call_value: i64,
    now_slot: i64,
) -> i64 {
    // ENERGY_LIMIT_HARD_FORK (block 4,727,890): pre-fork java computes the
    // TriggerSmartContract budget with the FLOAT ratio
    // (`getTotalEnergyLimitWithFloatRatio`), post-fork with the fix ratio.
    // Pre-fork `allowTvmFreezeV2` is always off, so only the legacy read-only
    // pre-consume capture (the pay-time split clamp) applies.
    if !energy_limit_hard_fork_active(dyn_props) {
        set_pre_tx_energy(
            caller_addr.as_bytes(),
            EnergyPreConsume {
                left: caller_energy_quota_left(caller, dyn_props, now_slot),
                ..Default::default()
            },
        );
        return match creator {
            Some((_, creator)) => total_energy_limit_with_float_ratio(
                creator,
                caller,
                dyn_props,
                consume_user_resource_percent,
                fee_limit,
                call_value,
                now_slot,
            ),
            None => {
                account_energy_limit_with_float_ratio(caller, dyn_props, fee_limit, call_value, now_slot)
            }
        };
    }
    let spe = sun_per_energy(dyn_props);
    let energy_from_fee_limit = fee_limit / spe;
    // CALLER term — java `getAccountEnergyLimitWithFixRatio`. `left_frozen` is
    // java's `leftFrozenEnergy` (single recover, read BEFORE updateUsage); it is
    // captured as `callerEnergyLeft` (the pay-time split clamp) AND drives the
    // pre-consume `reserve`, exactly as java uses the one value for both.
    let left_frozen = account_left_energy_from_freeze(caller, dyn_props, now_slot);
    let energy_from_balance = caller.balance.saturating_sub(call_value).max(0) / spe;
    let caller_energy_limit = left_frozen
        .saturating_add(energy_from_balance)
        .min(energy_from_fee_limit);
    // CALLER pre-consume + capture (java VMActuator.java:574-591), gated on
    // support_unfreeze_delay (== allowTvmFreezeV2). Persists usage->limit with
    // lastTime=now BEFORE the VM so an in-VM UNDELEGATE/DELEGATE reads the
    // un-decayed base. The legacy (pre-Stake2.0) path keeps the old read-only
    // `left` capture untouched.
    if dyn_props.support_unfreeze_delay() {
        let reserve = left_frozen.min(energy_from_fee_limit);
        let mut c = caller.clone();
        let cap = apply_energy_pre_consume(&mut c, dyn_props, now_slot, left_frozen, reserve);
        let _ = accounts.put(caller_addr, &c);
        set_pre_tx_energy(caller_addr.as_bytes(), cap);
    } else {
        set_pre_tx_energy(
            caller_addr.as_bytes(),
            EnergyPreConsume {
                left: caller_energy_quota_left(caller, dyn_props, now_slot),
                ..Default::default()
            },
        );
    }
    let Some((creator_addr, creator)) = creator else {
        return caller_energy_limit;
    };
    let percent = consume_user_resource_percent.clamp(0, 100);
    let origin_energy_limit = effective_origin_energy_limit(raw_origin_energy_limit).max(0);
    // `originEnergyLeft` is only read when the origin actually subsidizes part
    // of the call (`percent < 100`), matching java.
    let origin_left = if percent < 100 {
        account_left_energy_from_freeze(creator, dyn_props, now_slot)
    } else {
        0
    };
    let creator_energy_limit = if percent <= 0 {
        origin_left.min(origin_energy_limit)
    } else if percent < 100 {
        // min(callerEnergyLimit * (100 - percent) / percent,
        //     min(originEnergyLeft, originEnergyLimit)) — i128 to avoid the
        // intermediate multiply overflowing i64.
        let by_ratio = ((caller_energy_limit as i128) * ((100 - percent) as i128)
            / (percent as i128)) as i64;
        by_ratio.min(origin_left.min(origin_energy_limit))
    } else {
        0
    };
    // ORIGIN pre-consume + capture (java VMActuator.java:757-773). Runs
    // UNCONDITIONALLY under the gate even at percent==100 (reserve=
    // creator_energy_limit, which is 0 there → just decay + now-stamp + window
    // rewrite + persist, as java).
    //
    // java splits these two concerns across two different gates. The
    // account-mutating pre-consume block is `allowTvmFreezeV2`-only, but the
    // `receipt.setOriginEnergyLeft(originEnergyLeft)` capture that
    // `ReceiptCapsule.getOriginUsage` later clamps by is gated on
    // `VMConfig.allowTvmFreeze() || VMConfig.allowTvmFreezeV2()`
    // (VMActuator.java:736-738), i.e. `getAllowTvmFreeze() == 1 ||
    // supportUnfreezeDelay()` — the same predicate the consume side reads
    // (ReceiptCapsule.java:265-269). In the #52-on / #70-off window the capture
    // therefore exists without the pre-consume, and the origin's share is
    // clamped by the BUDGET-time quota. That window matters because the Stake
    // 1.0 FREEZE/UNFREEZE opcodes are live in it and mutate exactly what
    // `getAccountLeftEnergyFromFreeze` reads — including TOTAL_ENERGY_WEIGHT,
    // so any in-tx energy freeze anywhere shifts the origin's live quota.
    if dyn_props.support_unfreeze_delay() {
        let mut o = creator.clone();
        let cap =
            apply_energy_pre_consume(&mut o, dyn_props, now_slot, origin_left, creator_energy_limit);
        let _ = accounts.put(creator_addr, &o);
        set_pre_tx_energy(creator_addr.as_bytes(), cap);
    } else if dyn_props.allow_tvm_freeze() == 1 {
        // Value-only capture, mirroring the caller-side legacy arm above: no
        // account write, because java's origin pre-consume block is not
        // reachable here. `origin_left` is already 0 at percent >= 100, which
        // reproduces java's untouched `originEnergyLeft = 0` default.
        set_pre_tx_energy(
            creator_addr.as_bytes(),
            EnergyPreConsume { left: origin_left, ..Default::default() },
        );
    }
    caller_energy_limit.saturating_add(creator_energy_limit)
}

/// `CreateSmartContract` energy budget — java
/// `getAccountEnergyLimitWithFixRatio(caller, ...)` (caller IS the origin, no
/// split). Persists the caller pre-consume + capture under the gate, exactly
/// like the caller term of [`vm_energy_budget_trigger`]; NEVER an origin
/// pre-consume (caller == origin).
pub fn vm_energy_budget_create(
    accounts: &AccountStore,
    dyn_props: &DynamicPropertiesStore,
    caller_addr: &Address,
    caller: &Account,
    fee_limit: i64,
    call_value: i64,
    now_slot: i64,
) -> i64 {
    // ENERGY_LIMIT_HARD_FORK (block 4,727,890): pre-fork java computes the
    // CreateSmartContract budget with the FLOAT ratio
    // (`getAccountEnergyLimitWithFloatRatio`), post-fork with the fix ratio.
    // Pre-fork `allowTvmFreezeV2` is off → legacy read-only pre-consume capture.
    if !energy_limit_hard_fork_active(dyn_props) {
        set_pre_tx_energy(
            caller_addr.as_bytes(),
            EnergyPreConsume {
                left: caller_energy_quota_left(caller, dyn_props, now_slot),
                ..Default::default()
            },
        );
        return account_energy_limit_with_float_ratio(
            caller, dyn_props, fee_limit, call_value, now_slot,
        );
    }
    let spe = sun_per_energy(dyn_props);
    let energy_from_fee_limit = fee_limit / spe;
    let left_frozen = account_left_energy_from_freeze(caller, dyn_props, now_slot);
    let energy_from_balance = caller.balance.saturating_sub(call_value).max(0) / spe;
    let limit = left_frozen
        .saturating_add(energy_from_balance)
        .min(energy_from_fee_limit);
    if dyn_props.support_unfreeze_delay() {
        let reserve = left_frozen.min(energy_from_fee_limit);
        let mut c = caller.clone();
        let cap = apply_energy_pre_consume(&mut c, dyn_props, now_slot, left_frozen, reserve);
        let _ = accounts.put(caller_addr, &c);
        set_pre_tx_energy(caller_addr.as_bytes(), cap);
    } else {
        set_pre_tx_energy(
            caller_addr.as_bytes(),
            EnergyPreConsume {
                left: caller_energy_quota_left(caller, dyn_props, now_slot),
                ..Default::default()
            },
        );
    }
    limit
}

/// Top-level energy charge for a smart-contract tx — splits the bill
/// between the contract origin and the caller per java-tron's
/// `TransactionTrace.pay()` + `ReceiptCapsule.payEnergyBill`.
///
/// * `origin`: the contract's deployer (from `SmartContract.origin_address`).
///   Pass `None` for `CreateSmartContract` (no pre-existing origin), for
///   contracts whose row is missing from `ContractStore`, or any other
///   case where the split should collapse to "caller pays everything".
/// * `origin_energy_limit`: the contract's per-tx cap on its deployer's
///   subsidy (`SmartContract.origin_energy_limit`). Ignored when `origin`
///   is `None`.
/// * `consume_user_resource_percent`: the % charged to the caller
///   (`SmartContract.consume_user_resource_percent`); the origin pays
///   `100 - this`, clamped to `[0, 100]`. Ignored when `origin` is `None`.
///
/// Returns an [`EnergyBill`] describing what each party paid. Mutates
/// both account rows. Insufficient caller funds returns
/// [`EnergyError::Insufficient`] and rolls nothing — but ONLY after
/// origin's frozen quota has been debited (mirrors java-tron, which
/// runs `useEnergy(origin)` before `payEnergyBill(caller)`); the
/// session-level revert in the executor undoes both writes atomically.
pub fn pay_energy_bill(
    accounts: &AccountStore,
    dyn_props: &DynamicPropertiesStore,
    caller: &Address,
    origin: Option<&Address>,
    origin_energy_limit: i64,
    consume_user_resource_percent: i64,
    energy_used: u64,
    now_slot: i64,
) -> Result<EnergyBill, EnergyError> {
    // Collapse to caller-pays-all when there's no distinct origin.
    let origin_addr = match origin {
        None => {
            return Ok(EnergyBill {
                origin_charge: None,
                caller_charge: consume_energy(accounts, dyn_props, caller, energy_used, now_slot)?,
            });
        }
        Some(o) if o == caller => {
            return Ok(EnergyBill {
                origin_charge: None,
                caller_charge: consume_energy(accounts, dyn_props, caller, energy_used, now_slot)?,
            });
        }
        Some(o) => o,
    };

    let percent = origin_percent(consume_user_resource_percent);
    let total_i = energy_used as i64;
    // `originUsage = total * percent / 100`, then clamped to the
    // smaller of (a) origin's remaining frozen quota, (b) the
    // per-contract `origin_energy_limit`. Both clamps are non-negative
    // so the result fits in i64 without overflow concerns.
    let origin_share_raw = total_i.saturating_mul(percent) / 100;
    // java `ReceiptCapsule.payEnergyBill` clamps the origin share by the
    // BUDGET-TIME `originEnergyLeft` captured before execution, not a pay-time
    // re-read. Prefer the capture (symmetric with the caller split); fall back
    // to a live read for the pre-ALLOW_TVM_FREEZE path, which has no capture
    // because java's `getOriginUsage` resolves it through arms 2/3 — both of
    // which genuinely re-read `getAccountLeftEnergyFromFreeze(origin)`.
    let origin_left = match pre_tx_energy_quota_for(origin_addr) {
        Some(left) => left,
        None => origin_quota_left(accounts, dyn_props, origin_addr, now_slot)?,
    };
    // java `ReceiptCapsule.getOriginUsage` applies the per-contract
    // `originEnergyLimit` cap only in arm 1 (`getAllowTvmFreeze() ||
    // supportUnfreezeDelay()`) and arm 2 (`checkForEnergyLimit()`, blockNum >=
    // ENERGY_LIMIT_HARD_FORK_BLOCK). In the pre-fork arm-3 window the origin
    // share is clamped ONLY by its live frozen quota — no contract cap. On
    // mainnet ALLOW_TVM_FREEZE and the Stake-2.0 unfreeze-delay both activate
    // strictly AFTER block 4,727,890, so `checkForEnergyLimit` is the binding
    // term — the same gate the budget side uses above.
    let apply_origin_cap = energy_limit_hard_fork_active(dyn_props);
    let origin_usage = if apply_origin_cap {
        origin_share_raw
            .min(origin_left)
            .min(origin_energy_limit.max(0))
            .max(0)
    } else {
        origin_share_raw.min(origin_left).max(0)
    };
    let caller_usage = (total_i - origin_usage).max(0) as u64;

    // Debit origin first (frozen-only — guaranteed by the pre-clamp). java's
    // `ReceiptCapsule.payEnergyBill` calls `useEnergy(origin, originUsage, now)`
    // UNCONDITIONALLY when the origin account EXISTS — even `originUsage == 0`,
    // the common case under `consume_user_resource_percent == 100`: it decays
    // the origin's `energy_usage` and rewrites its window on EVERY call to its
    // contract. Skipping the debit for `origin_usage == 0` left popular contract
    // owners' energy_usage stale-high, drifting their own later charges. A
    // MISSING origin row collapses to caller-pays-all (java's
    // `Objects.isNull(origin)` arm — `origin_quota_left` already returned 0, so
    // `caller_usage == total`), and must not be charged. So decay the origin iff
    // its account exists.
    let origin_charge = if accounts.get(origin_addr)?.is_some() {
        Some(consume_energy(accounts, dyn_props, origin_addr, origin_usage as u64, now_slot)?)
    } else {
        None
    };
    // Then debit caller. If the caller can't cover, `consume_energy`
    // returns `Insufficient` and the executor reverts the whole
    // session — origin's debit comes back with it.
    let caller_charge = consume_energy(accounts, dyn_props, caller, caller_usage, now_slot)?;

    Ok(EnergyBill {
        origin_charge,
        caller_charge,
    })
}

/// Pay the energy-side fee (java `ReceiptCapsule.payEnergyBill`, lines 341-351:
/// fee pool, burn, or blackhole). Unlike the bandwidth path this does NOT bump
/// `TOTAL_TRANSACTION_COST` — java calls `addTotalTransactionCost` ONLY in
/// `BandwidthProcessor.useTransactionFee` (BandwidthProcessor.java:207), never
/// for energy; bumping it here over-counted the counter by every energy fee.
///
/// An OUT_OF_TIME tx's energy fee is excluded from the transaction-fee pool
/// (java's `supportTransactionFeePool() && !contractResult.equals(OUT_OF_TIME)`)
/// — it burns / blackholes instead. The status comes from the per-tx
/// [`TX_OUT_OF_TIME`] flag the executor sets just before `pay_energy_bill`.
fn pay_energy_fee(
    accounts: &AccountStore,
    dyn_props: &DynamicPropertiesStore,
    fee: i64,
) -> Result<(), StoreError> {
    if dyn_props.support_transaction_fee_pool() && !tx_out_of_time() {
        dyn_props.add_transaction_fee_pool(fee);
        Ok(())
    } else {
        // burnTrx once ALLOW_BLACKHOLE_OPTIMIZATION (#49) is active, else credit
        // the blackhole ACCOUNT (the from-genesis arm) — java
        // ReceiptCapsule.payEnergyBill:345-350.
        tron_chainbase::dispose_fee_to_blackhole(accounts, dyn_props, fee)
    }
}
