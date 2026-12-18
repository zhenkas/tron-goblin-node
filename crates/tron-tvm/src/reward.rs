//! Reward computation (the Vi-accumulator algorithm).
//!
//! Mirrors java-tron's `MortgageService.queryReward`. The Vi (Vote-index)
//! accumulator is a running per-witness, per-cycle counter that
//! represents the cumulative reward share per vote unit. The amount a
//! voter has earned between cycle `a` and cycle `b` for witness `W` is:
//!
//! ```text
//! reward = vote_count * (Vi(b - 1, W) - Vi(a - 1, W)) / DECIMAL
//! ```
//!
//! where `DECIMAL = 10^18` (pinned by java-tron's `Decimal` constant).
//! Vi values are stored as variable-length two's-complement big-endian
//! bytes — Java `BigInteger.toByteArray()`. We decode with [`i128`] for
//! the common case; larger values fall back to `i64::MAX` (deliberate:
//! a Vi that overflows i128 would mean ~3.4×10^38 reward, which is far
//! beyond any plausible TRON state).

use tron_chainbase::{
    AccountStore, DelegationStore, DynamicPropertiesStore, RewardViStore, StoreError,
};
use tron_crypto::address::Address;

/// `1e18` — the `Decimal` constant from java-tron's reward algorithm.
pub const REWARD_VI_DECIMAL: i128 = 1_000_000_000_000_000_000;

/// `CURRENT_CYCLE_NUMBER` key in DynamicPropertiesStore.
pub const CURRENT_CYCLE_NUMBER_KEY: &[u8] = b"CURRENT_CYCLE_NUMBER";

/// Change-delegation flag key. java's on-disk key is `CHANGE_DELEGATION`
/// (no `ALLOW_` prefix — a java naming quirk; see the chainbase keys doc).
/// Gates the actuator/consensus/RPC reward path (`MortgageService`).
pub const ALLOW_CHANGE_DELEGATION_KEY: &[u8] = b"CHANGE_DELEGATION";

/// TVM-vote flag key (`ALLOW_TVM_VOTE`, proposal #59). Gates the TVM
/// reward path (`VoteRewardUtil`): the `RewardBalance` precompile, the
/// `WITHDRAWREWARD` opcode, and the reward settlement inside the TVM
/// vote / freeze-v2 / selfdestruct handlers.
pub const ALLOW_TVM_VOTE_KEY: &[u8] = b"ALLOW_TVM_VOTE";

/// First cycle the Vi-accumulator ("new reward") algorithm applies to.
/// Set once when `ALLOW_NEW_REWARD` / `ALLOW_TVM_VOTE` activated;
/// `i64::MAX` (java `Long.MAX_VALUE`) when the new algorithm was never
/// enabled. Cycles BEFORE this use the legacy per-cycle ratio math —
/// see [`old_reward`].
pub const NEW_REWARD_ALGORITHM_EFFECTIVE_CYCLE_KEY: &[u8] =
    b"NEW_REWARD_ALGORITHM_EFFECTIVE_CYCLE";

/// Proposal #79. When on, legacy-cycle rewards are served from the
/// background-computed `reward-vi` store (java's `RewardViCalService`,
/// merkle-pinned) instead of the O(cycles) per-cycle ratio loop.
pub const ALLOW_OLD_REWARD_OPT_KEY: &[u8] = b"ALLOW_OLD_REWARD_OPT";

// =============================================================================
// Per-block + per-maintenance reward distribution
// =============================================================================
//
// Mirrors java-tron's `MortgageService.payReward`, `payBlockReward`,
// `payTransactionFeeReward`, and `payStandbyWitness`. These are the
// WRITE side that produces the Vi-reward cycle pool that
// `query_reward` / `withdraw_reward` later consume.
//
// Flow:
//   apply_block: pay_block_reward(witness, WITNESS_PAY_PER_BLOCK)
//                pay_transaction_fee_reward(witness, total_tx_fees)
//                pay_standby_witness(top_127_active_witnesses)
//   apply_maintenance (cycle boundary):
//                accumulate_witness_vi(cycle, witness, vote_count) for every
//                witness, advancing the Vi numerator into the storable Vi.

/// Credit `witness_address` with the block-production reward (the
/// `WITNESS_PAY_PER_BLOCK` constant value). The brokerage cut goes
/// straight to the witness's `Account.allowance`; the remainder is
/// added to the cycle's reward pool (`DelegationStore::add_reward`).
pub fn pay_block_reward(
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    witness_address: &Address,
    value: i64,
) -> Result<(), StoreError> {
    pay_reward_inner(accounts, delegation, dyn_props, witness_address, value)
}

/// Credit `witness_address` with the cumulative transaction-fee
/// reward for the block. Same brokerage / cycle-pool split as
/// [`pay_block_reward`].
pub fn pay_transaction_fee_reward(
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    witness_address: &Address,
    value: i64,
) -> Result<(), StoreError> {
    pay_reward_inner(accounts, delegation, dyn_props, witness_address, value)
}

/// Distribute `WITNESS_127_PAY_PER_BLOCK` across the top-127 standby
/// witness set, proportionally to each witness's vote_count. Java-tron
/// calls this from every produced block (not just at maintenance).
///
/// `standby_set` must be the top 127 witnesses by vote_count (caller
/// computes this — typically `WitnessStore::all().sorted().take(127)`).
pub fn pay_standby_witness(
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    standby_set: &[(Address, i64)],
) -> Result<(), StoreError> {
    let total_pay = dyn_props.witness_127_pay_per_block();
    let vote_sum: i64 = standby_set.iter().map(|(_, v)| *v).sum();
    if vote_sum < 1 {
        return Ok(());
    }
    // Java uses double division: `pay = vote_count * (totalPay / voteSum)`.
    // Match that EXACTLY (including rounding) so reward totals agree
    // bit-for-bit with java-tron.
    let each_vote_pay = total_pay as f64 / vote_sum as f64;
    for (addr, vote_count) in standby_set {
        let pay = (*vote_count as f64 * each_vote_pay) as i64;
        // Also when `pay` is 0: java calls `payReward` for every standby
        // witness, which leaves a (zero) reward row behind.
        pay_reward_inner(accounts, delegation, dyn_props, addr, pay)?;
    }
    Ok(())
}

/// Split `value` between the witness's brokerage allowance and the
/// cycle's voter-share pool, then persist both.
///
/// Steps (mirrors `MortgageService.payReward`):
///   1. brokerage = delegation.get_brokerage(cycle, witness) (% out of 100)
///   2. brokerage_amount = value * brokerage / 100 → into account.allowance
///   3. voter_share = value - brokerage_amount → into delegation.add_reward(cycle, witness)
/// The witness's brokerage cut of a `value` reward, as a percentage.
///
/// java-tron `MortgageService.payReward` computes this in IEEE-754 double:
/// `brokerageRate = (double) brokerage / 100; brokerageAmount = (long)
/// (brokerageRate * value)`. Integer `value * brokerage / 100` differs by 1 for
/// rates whose `/100` is not exactly representable in f64 (e.g. 29, 47, 70),
/// which would drift every voter payout and the witness allowance. Mirror
/// java's f64 path exactly.
fn brokerage_cut(value: i64, brokerage_pct: i64) -> i64 {
    ((brokerage_pct as f64 / 100.0) * value as f64) as i64
}

fn pay_reward_inner(
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    witness_address: &Address,
    value: i64,
) -> Result<(), StoreError> {
    let cycle = dyn_props.current_cycle_number();
    // Brokerage is a percentage (0..=100). Default value when no row
    // exists is 20 — matches java-tron's `DEFAULT_BROKERAGE`.
    let brokerage = delegation.get_brokerage(cycle, witness_address);
    let brokerage_amount = brokerage_cut(value, brokerage as i64);
    let voter_share = value.saturating_sub(brokerage_amount);
    // 1. Voter-share pool — adds to cycle's reward bucket. Unconditional,
    //    as in java (`delegationStore.addReward(cycle, witnessAddress,
    //    value)`): a witness that keeps the whole reward (brokerage 100) or
    //    earns nothing this block still gets its cycle row, holding 0.
    delegation.add_reward(cycle, witness_address, voter_share);
    // 2. Brokerage — direct to the witness's account allowance.
    if brokerage_amount > 0 {
        adjust_allowance(accounts, witness_address, brokerage_amount)?;
    }
    Ok(())
}

/// Add `amount` (may be negative) to `address.allowance`. Saturates
/// at zero on negative balances (java-tron silently clamps too).
/// No-op if the account doesn't exist — matches java-tron's
/// `AccountStore.put(get(...).setAllowance(...))` which creates a
/// dangling row we'd rather avoid.
fn adjust_allowance(
    accounts: &AccountStore,
    address: &Address,
    amount: i64,
) -> Result<(), StoreError> {
    let Some(mut account) = accounts.get(address)? else {
        return Ok(());
    };
    account.allowance = account.allowance.saturating_add(amount).max(0);
    accounts.put(address, &account)?;
    Ok(())
}

/// Roll the current cycle's reward pool into a per-witness Vi
/// (vote-index) delta and persist `witness_vi(cycle, witness)`.
///
/// Mirrors `DelegationStore.accumulateWitnessVi(cycle, address, voteCount)`:
///   pre_vi = get_witness_vi(cycle - 1, address)
///   reward = get_reward(cycle, address)
///   if reward == 0 or vote_count == 0:
///       # No new reward to distribute this cycle — just forward
///       # pre_vi so future cycles see the running total.
///       if pre_vi != 0: set_witness_vi(cycle, address, pre_vi)
///   else:
///       delta_vi = reward * 1e18 / vote_count
///       set_witness_vi(cycle, address, pre_vi + delta_vi)
pub fn accumulate_witness_vi(
    delegation: &DelegationStore,
    cycle: i64,
    witness: &Address,
    vote_count: i64,
) {
    let pre_vi = read_vi(delegation, cycle - 1, witness);
    let reward = delegation.get_reward(cycle, witness);
    if reward == 0 || vote_count == 0 {
        if pre_vi != 0 {
            // Encode pre_vi back to BigInteger.toByteArray() form so
            // round-trip parity with java-tron is preserved.
            delegation.set_witness_vi_raw(cycle, witness, &encode_signed_be(pre_vi));
        }
        return;
    }
    let delta_vi = (reward as i128).saturating_mul(REWARD_VI_DECIMAL) / (vote_count as i128);
    let new_vi = pre_vi.saturating_add(delta_vi);
    delegation.set_witness_vi_raw(cycle, witness, &encode_signed_be(new_vi));
}

/// Encode an i128 to Java `BigInteger.toByteArray()` form: signed
/// two's-complement big-endian, **minimum-length** representation
/// (drop leading 0x00 bytes from positives, drop leading 0xFF bytes
/// from negatives, but never collapse the sign bit).
pub fn encode_signed_be(v: i128) -> Vec<u8> {
    if v == 0 {
        return vec![0];
    }
    let bytes = v.to_be_bytes();
    let is_negative = v < 0;
    let mut start = 0;
    if is_negative {
        // Strip leading 0xFF bytes, but keep at least one byte whose
        // top bit is set (preserve the sign).
        while start < 15 && bytes[start] == 0xff && (bytes[start + 1] & 0x80 != 0) {
            start += 1;
        }
    } else {
        // Strip leading 0x00 bytes, but keep at least one byte whose
        // top bit is clear (preserve the sign).
        while start < 15 && bytes[start] == 0x00 && (bytes[start + 1] & 0x80 == 0) {
            start += 1;
        }
    }
    bytes[start..].to_vec()
}

#[cfg(test)]
mod encode_tests {
    use super::*;

    #[test]
    fn encode_signed_be_round_trips_zero() {
        assert_eq!(encode_signed_be(0), vec![0]);
        assert_eq!(decode_signed_be_i128(&encode_signed_be(0)), 0);
    }

    #[test]
    fn encode_signed_be_round_trips_positives() {
        for v in [1i128, 127, 128, 255, 256, 65535, 1 << 32, i64::MAX as i128, i128::MAX] {
            assert_eq!(decode_signed_be_i128(&encode_signed_be(v)), v, "v={v}");
        }
    }

    #[test]
    fn encode_signed_be_round_trips_negatives() {
        for v in [-1i128, -128, -129, -256, -(1 << 32), i64::MIN as i128, i128::MIN] {
            assert_eq!(decode_signed_be_i128(&encode_signed_be(v)), v, "v={v}");
        }
    }

    #[test]
    fn encode_signed_be_is_minimum_length() {
        // 0 → [0]
        assert_eq!(encode_signed_be(0).len(), 1);
        // 1 → [0x01] (single byte; sign bit clear is fine since 1 is +)
        assert_eq!(encode_signed_be(1), vec![0x01]);
        // 127 → [0x7F]
        assert_eq!(encode_signed_be(127), vec![0x7f]);
        // 128 → [0x00, 0x80] (need leading zero so sign bit stays +)
        assert_eq!(encode_signed_be(128), vec![0x00, 0x80]);
        // -1 → [0xFF]
        assert_eq!(encode_signed_be(-1), vec![0xff]);
        // -128 → [0x80]
        assert_eq!(encode_signed_be(-128), vec![0x80]);
        // -129 → [0xFF, 0x7F]
        assert_eq!(encode_signed_be(-129), vec![0xff, 0x7f]);
    }

    #[test]
    fn brokerage_cut_matches_java_f64_not_integer_division() {
        // value=100, rate=29: java's f64 path = (long)(0.29 * 100). 0.29 is not
        // exactly representable, so the product lands just below 29.0 and
        // truncates to 28, while integer `100 * 29 / 100` yields 29. We must
        // match java (28) — over-crediting the witness by 1 would drift every
        // voter payout in that cycle.
        assert_eq!(brokerage_cut(100, 29), 28);
        assert_ne!(brokerage_cut(100, 29), 100 * 29 / 100);
        // Another divergent case (rate=57).
        assert_eq!(brokerage_cut(100, 57), 56);
        // Exactly-representable rates agree with integer division.
        assert_eq!(brokerage_cut(1_000_000, 20), 200_000);
        assert_eq!(brokerage_cut(1_000_000, 50), 500_000);
        // 0% and 100% boundaries.
        assert_eq!(brokerage_cut(123_456, 0), 0);
        assert_eq!(brokerage_cut(123_456, 100), 123_456);
    }
}

/// Compute the claimable reward for `voter` against the live stores — an
/// exact port of java-tron's `queryReward`, including the legacy-algorithm
/// branch. The body is shared by both java entry points
/// (`MortgageService.queryReward` and `VoteRewardUtil.queryReward`); they
/// differ ONLY in their chain-parameter gate, which java checks before the
/// shared body and which is therefore the CALLER's responsibility here:
/// the actuator/consensus/RPC path gates on `ALLOW_CHANGE_DELEGATION`, the
/// TVM path on `ALLOW_TVM_VOTE` (see [`ALLOW_TVM_VOTE_KEY`]). Both java
/// functions return `0` when their gate is off.
///
/// 1. `0` when the account is missing.
/// 2. `allowance` when `begin_cycle > current_cycle`.
/// 3. Latest-cycle catch-up: when `begin_cycle + 1 == end_cycle` and the
///    cycle has finalised, the single-cycle reward is computed against
///    the votes SNAPSHOT stored in `account_vote(begin_cycle)` (the votes
///    active when that cycle ran), then `begin_cycle += 1` (unconditional
///    — java increments even when no snapshot exists).
/// 4. `end_cycle = current_cycle`; empty live votes → `reward + allowance`.
/// 5. Bulk window `[begin_cycle, current_cycle)` against the live votes.
///
/// Each window goes through [`compute_reward_window`], which routes
/// pre-new-algorithm cycles to the legacy math (see [`old_reward`]).
///
/// `reward_vi` is the `reward-vi` store used by the `ALLOW_OLD_REWARD_OPT`
/// fast path; pass `None` only in contexts that never see pre-switch
/// accounts (the production node always wires it).
///
/// This is the gate-free shared body. Use [`query_reward_actuator`] for the
/// actuator/consensus/RPC path and [`query_reward_tvm`] for the TVM path —
/// each applies the chain-parameter gate java checks before this body.
pub fn query_reward(
    voter: &Address,
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
) -> Result<i64, StoreError> {
    let Some(account) = accounts.get(voter)? else {
        return Ok(0);
    };
    let allowance = account.allowance;

    let mut begin_cycle = delegation.get_begin_cycle(voter);
    let mut end_cycle = delegation.get_end_cycle(voter);
    let current_cycle = dyn_props.get_long(CURRENT_CYCLE_NUMBER_KEY).unwrap_or(0);
    let mut reward: i64 = 0;

    if begin_cycle > current_cycle {
        return Ok(allowance);
    }
    // Latest-cycle catch-up — computed against the SNAPSHOT votes.
    if begin_cycle + 1 == end_cycle && begin_cycle < current_cycle {
        if let Some(snap) = delegation.get_account_vote(begin_cycle, voter)? {
            reward = compute_reward_window(
                begin_cycle,
                end_cycle,
                &snap.votes,
                delegation,
                dyn_props,
                reward_vi,
            );
        }
        begin_cycle += 1;
    }
    end_cycle = current_cycle;
    if account.votes.is_empty() {
        return Ok(reward.saturating_add(allowance));
    }
    if begin_cycle < end_cycle {
        reward = reward.saturating_add(compute_reward_window(
            begin_cycle,
            end_cycle,
            &account.votes,
            delegation,
            dyn_props,
            reward_vi,
        ));
    }
    Ok(reward.saturating_add(allowance))
}

/// `MortgageService.queryReward` — the actuator/consensus/RPC entry point.
/// Gated on `ALLOW_CHANGE_DELEGATION`; returns `0` when off (java's
/// `if (!dynamicPropertiesStore.allowChangeDelegation()) return 0;`).
pub fn query_reward_actuator(
    voter: &Address,
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
) -> Result<i64, StoreError> {
    if dyn_props.get_long(ALLOW_CHANGE_DELEGATION_KEY).unwrap_or(0) == 0 {
        return Ok(0);
    }
    query_reward(voter, accounts, delegation, dyn_props, reward_vi)
}

/// `VoteRewardUtil.queryReward` — the TVM entry point (the `RewardBalance`
/// precompile). Gated on `ALLOW_TVM_VOTE`; returns `0` when off (java's
/// `if (!VMConfig.allowTvmVote()) return 0;`).
pub fn query_reward_tvm(
    voter: &Address,
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
) -> Result<i64, StoreError> {
    if dyn_props.get_long(ALLOW_TVM_VOTE_KEY).unwrap_or(0) == 0 {
        return Ok(0);
    }
    query_reward(voter, accounts, delegation, dyn_props, reward_vi)
}

/// `MortgageService.computeReward(beginCycle, endCycle, account)` — sum
/// the voter's reward across `[begin_cycle, end_cycle)`, routing cycles
/// before `NEW_REWARD_ALGORITHM_EFFECTIVE_CYCLE` through the legacy math
/// and the rest through the Vi-accumulator walk.
pub fn compute_reward_window(
    mut begin_cycle: i64,
    end_cycle: i64,
    votes: &[tron_proto::Vote],
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
) -> i64 {
    if begin_cycle >= end_cycle {
        return 0;
    }
    let mut reward: i64 = 0;
    let new_algorithm_cycle = dyn_props
        .get_long(NEW_REWARD_ALGORITHM_EFFECTIVE_CYCLE_KEY)
        .unwrap_or(i64::MAX);
    if begin_cycle < new_algorithm_cycle {
        let old_end_cycle = end_cycle.min(new_algorithm_cycle);
        reward = old_reward(begin_cycle, old_end_cycle, votes, delegation, dyn_props, reward_vi);
        begin_cycle = old_end_cycle;
    }
    if begin_cycle < end_cycle {
        reward = reward.saturating_add(vi_window_reward(begin_cycle, end_cycle, votes, |cycle, witness| {
            read_vi(delegation, cycle, witness)
        }));
    }
    reward
}

/// The Vi-accumulator window: per witness,
/// `delta = Vi(end - 1) - Vi(begin - 1)`; non-positive deltas are
/// SKIPPED (java: `if (deltaVi.signum() <= 0) continue`), then
/// `delta * vote_count / 1e18` floor-divided like java's BigInteger.
fn vi_window_reward(
    begin_cycle: i64,
    end_cycle: i64,
    votes: &[tron_proto::Vote],
    read_vi_at: impl Fn(i64, &Address) -> i128,
) -> i64 {
    let mut reward: i64 = 0;
    for vote in votes {
        if vote.vote_address.len() != 21 {
            continue;
        }
        let mut buf = [0u8; 21];
        buf.copy_from_slice(&vote.vote_address);
        let witness = Address::from_raw(buf);
        let begin_vi = read_vi_at(begin_cycle - 1, &witness);
        let end_vi = read_vi_at(end_cycle - 1, &witness);
        let delta = end_vi - begin_vi;
        if delta <= 0 {
            continue;
        }
        let contribution = delta.saturating_mul(vote.vote_count as i128) / REWARD_VI_DECIMAL;
        reward = reward
            .saturating_add(contribution.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
    }
    reward
}

/// Replays java's `RewardViCalService.accumulateWitnessVi` from cycle 1 up to
/// `cycle` for `witness`, returning the cumulative Vi. Used when the `reward-vi`
/// store has no row for the cycle — the from-genesis case, where java
/// background-built the store at boot but we never did. Byte-exact to java's
/// `BigInteger` walk: `Vi(c) = Vi(c-1) + reward(c) * DECIMAL / vote(c)`
/// (truncating division) when both reward and vote are non-zero, else `Vi(c-1)`
/// (java skips on `reward == 0 || vote == 0`; an absent vote reads back as
/// `REMARK`, but an absent vote always pairs with `reward == 0`, so the skip
/// fires on the reward leg first). `i128` spans the real magnitudes (per-cycle
/// term <= 9.2e36, running sum ~1e20 in practice); the multiply cannot overflow
/// (`i64 * 1e18 < i128::MAX`) and the sum saturates on unreachable adversarial
/// input rather than panicking.
fn compute_vi_at(cycle: i64, witness: &Address, delegation: &DelegationStore) -> i128 {
    let mut vi: i128 = 0;
    let mut c: i64 = 1;
    while c <= cycle {
        let reward = delegation.get_reward(c, witness);
        let vote = delegation.get_witness_vote(c, witness);
        if reward != 0 && vote != 0 {
            vi = vi.saturating_add((reward as i128) * REWARD_VI_DECIMAL / (vote as i128));
        }
        c += 1;
    }
    vi
}

/// `MortgageService.getOldReward` — rewards for cycles BEFORE the new
/// algorithm activated.
///
/// With `ALLOW_OLD_REWARD_OPT` (proposal #79) on AND the `reward-vi`
/// store available, the answer is a Vi walk over the background-computed
/// store (java's `RewardViCalService.getNewRewardAlgorithmReward` —
/// values merkle-pinned in java's config, present in any imported
/// mainnet DB). Otherwise the legacy O(cycles) loop: per cycle, per
/// vote, `reward += userVote/totalVote * totalReward` in `double` with
/// java's compound-assignment narrowing (the whole sum is computed in
/// `double` and truncated on every addition — replicated bit-for-bit).
fn old_reward(
    begin_cycle: i64,
    end_cycle: i64,
    votes: &[tron_proto::Vote],
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
) -> i64 {
    if begin_cycle >= end_cycle {
        return 0;
    }
    if dyn_props.get_long(ALLOW_OLD_REWARD_OPT_KEY).unwrap_or(0) == 1 {
        // java `RewardViCalService`: with the opt on, the reward is a Vi walk.
        // Read the background-built `reward-vi` store when a row exists (an
        // imported mainnet DB carries every row); otherwise — the from-genesis
        // case, where we never ran java's boot-time background builder — replay
        // `accumulateWitnessVi` on the fly from the per-cycle reward/vote. The
        // on-the-fly walk is byte-exact `i128`/`BigInteger` math, NOT the legacy
        // `double` loop below, so it stays consensus-correct once #79 is active.
        return vi_window_reward(begin_cycle, end_cycle, votes, |cycle, witness| {
            if let Some(store) = reward_vi {
                if let Ok(Some(bytes)) = store.get(&DelegationStore::vi_key(cycle, witness)) {
                    return decode_signed_be_i128(&bytes);
                }
            }
            compute_vi_at(cycle, witness, delegation)
        });
    }
    // java `MortgageService.getOldReward`: each cycle is computed from a FRESH
    // `long reward = 0` (`computeReward(cycle, votes)`) and the per-cycle
    // results are INTEGER-added. Each cycle therefore starts its per-vote
    // `(long)(reward + voteRate*totalReward)` narrowing from 0, not from the
    // running total — folding the running total into that narrowing would lose
    // mantissa precision once the accumulated reward exceeds ~2^53 sun.
    let mut reward: i64 = 0;
    for cycle in begin_cycle..end_cycle {
        reward = reward.saturating_add(old_reward_one_cycle(cycle, votes, delegation, 0));
    }
    reward
}

/// One legacy cycle, java's `computeReward(cycle, votes)`: a FRESH per-cycle
/// accumulator (callers pass 0) summed across the voter's votes with
/// `reward = (long)(reward + voteRate * totalReward)` double-narrowing.
/// `getOldReward` integer-adds each cycle's result (see [`old_reward`]).
fn old_reward_one_cycle(
    cycle: i64,
    votes: &[tron_proto::Vote],
    delegation: &DelegationStore,
    mut reward: i64,
) -> i64 {
    use tron_chainbase::REMARK;
    for vote in votes {
        if vote.vote_address.len() != 21 {
            continue;
        }
        let mut buf = [0u8; 21];
        buf.copy_from_slice(&vote.vote_address);
        let witness = Address::from_raw(buf);
        let total_reward = delegation.get_reward(cycle, &witness);
        if total_reward <= 0 {
            continue;
        }
        let total_vote = delegation.get_witness_vote(cycle, &witness);
        if total_vote == REMARK || total_vote == 0 {
            continue;
        }
        let vote_rate = vote.vote_count as f64 / total_vote as f64;
        reward = (reward as f64 + vote_rate * total_reward as f64) as i64;
    }
    reward
}

/// Persist the reward claim — the write-side counterpart to
/// [`query_reward`]. An exact port of java-tron's `withdrawReward`. The
/// body is shared by both java entry points (`MortgageService
/// .withdrawReward` and `VoteRewardUtil.withdrawReward`); they differ ONLY
/// in their chain-parameter gate, which java checks before the shared body
/// and which is therefore the CALLER's responsibility here: the
/// actuator/consensus/RPC path gates on `ALLOW_CHANGE_DELEGATION`, the TVM
/// path on `ALLOW_TVM_VOTE` (see [`ALLOW_TVM_VOTE_KEY`]). Both java
/// functions are a no-op (return without settling) when their gate is off.
///
/// 1. No-op if the account doesn't exist.
/// 2. No-op if `begin_cycle > current_cycle` (nothing to settle).
/// 3. No-op if `begin_cycle == current_cycle` AND the voter already has
///    an `account_vote(begin_cycle)` (they've already claimed this cycle).
/// 4. Latest-cycle catch-up: if `begin_cycle + 1 == end_cycle` and there's
///    a stored `account_vote(begin_cycle)`, pay out that single cycle's
///    reward using the *stored* account snapshot (not the current votes),
///    then advance `begin_cycle += 1`.
/// 5. Sum rewards for `[begin_cycle, current_cycle)` against the current
///    votes list and add to `account.allowance`.
/// 6. Final state writes: `begin_cycle = current_cycle`,
///    `end_cycle = current_cycle + 1`,
///    `account_vote(current_cycle, address) = account` — marking the
///    voter as participating in the next cycle's payout window.
///
/// Returns the amount paid out (added to allowance). 0 if nothing was
/// settled. The function is idempotent within a cycle — a second call
/// hits the early-return in step 3.
///
/// This is the gate-free shared body. Use [`withdraw_reward_actuator`] for
/// the actuator/consensus path and [`withdraw_reward_tvm`] for the TVM path
/// — each applies the chain-parameter gate java checks before this body.
pub fn withdraw_reward(
    address: &Address,
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
) -> Result<i64, StoreError> {
    withdraw_reward_seen_with(address, accounts, delegation, dyn_props, reward_vi, None)
}

fn withdraw_reward_seen_with(
    address: &Address,
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
    in_flight_balance: Option<i64>,
) -> Result<i64, StoreError> {
    let Some(mut account) = accounts.get(address)? else {
        return Ok(0);
    };
    let paid = settle_reward_seen_with(
        address,
        &mut account,
        delegation,
        dyn_props,
        reward_vi,
        in_flight_balance,
    )?;
    if paid > 0 {
        accounts.put(address, &account)?;
    }
    Ok(paid)
}

/// The body of [`withdraw_reward`] against a caller-held account: the reward
/// is added to `account.allowance` and the delegation rows are written, but
/// the account itself is not stored. The TVM uses this directly for a
/// contract created earlier in the same transaction, which java's in-flight
/// `Repository` already holds while the committed account store does not —
/// java still settles it, leaving `begin_cycle = current + 1` behind even
/// when the contract self-destructs before the transaction ends.
pub fn settle_reward(
    address: &Address,
    account: &mut tron_proto::Account,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
) -> Result<i64, StoreError> {
    settle_reward_seen_with(address, account, delegation, dyn_props, reward_vi, None)
}

/// [`settle_reward`] with the balance the recorded account snapshot carries.
/// java's TVM entry point snapshots `repository.getAccount(address)`, the
/// in-flight account, whose balance already includes TRX the contract
/// received earlier in the transaction; the account store row does not until
/// the transaction commits. `None` keeps the row's balance (the actuator
/// path, which snapshots the stored account).
fn settle_reward_seen_with(
    address: &Address,
    account: &mut tron_proto::Account,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
    in_flight_balance: Option<i64>,
) -> Result<i64, StoreError> {
    use tron_proto::Account;

    let mut begin_cycle = delegation.get_begin_cycle(address);
    let mut end_cycle = delegation.get_end_cycle(address);
    let current_cycle = dyn_props.get_long(CURRENT_CYCLE_NUMBER_KEY).unwrap_or(0);

    if begin_cycle > current_cycle {
        return Ok(0);
    }
    if begin_cycle == current_cycle
        && delegation.get_account_vote(begin_cycle, address)?.is_some()
    {
        return Ok(0);
    }

    let mut paid: i64 = 0;

    // ── 1. Latest-cycle catch-up ───────────────────────────────────────
    // If end_cycle is exactly one ahead of begin_cycle (the voter has
    // gone unpaid for a single finalised cycle), and the cycle has
    // already finalised (begin < current), pay it out using the snapshot
    // recorded in account_vote(begin_cycle) — that's the votes list
    // active at the time the cycle ran.
    if begin_cycle + 1 == end_cycle && begin_cycle < current_cycle {
        if let Some(snap) = delegation.get_account_vote(begin_cycle, address)? {
            let reward_one = compute_reward_window(
                begin_cycle,
                end_cycle,
                &snap.votes,
                delegation,
                dyn_props,
                reward_vi,
            );
            paid = paid.saturating_add(reward_one);
        }
        // java increments OUTSIDE the snapshot null-check — a voter with
        // no recorded snapshot still skips past the finalised cycle.
        begin_cycle += 1;
    }

    // ── 2. Bulk window [begin_cycle, current_cycle) ───────────────────
    end_cycle = current_cycle;
    if account.votes.is_empty() {
        // No live votes — fast-forward begin_cycle so the next call
        // doesn't re-walk this window. Note: end_cycle + 1 (NOT just
        // end_cycle) matches java-tron's behaviour for the no-votes
        // bail path; the empty-votes voter is "skipped" by a cycle so
        // they aren't constantly considered in the next iteration.
        delegation.set_begin_cycle(address, end_cycle + 1);
        account.allowance = account.allowance.saturating_add(paid);
        return Ok(paid);
    }

    if begin_cycle < end_cycle {
        let reward_bulk = compute_reward_window(
            begin_cycle,
            end_cycle,
            &account.votes,
            delegation,
            dyn_props,
            reward_vi,
        );
        paid = paid.saturating_add(reward_bulk);
    }

    // ── 3. Apply allowance + record this cycle's snapshot ──────────────
    // Persist the account so the *next* withdraw can pay out this cycle's
    // reward against the same vote list. java stores the WHOLE account as
    // it was read on entry (`setAccountVote(endCycle, address,
    // accountCapsule)` — the capsule fetched before any `adjustAllowance`),
    // not just its votes; only the votes are read back later (step 1).
    let mut snapshot: Account = account.clone();
    if let Some(balance) = in_flight_balance {
        snapshot.balance = balance;
    }
    account.allowance = account.allowance.saturating_add(paid);
    delegation.set_begin_cycle(address, end_cycle);
    delegation.set_end_cycle(address, end_cycle + 1);
    delegation.set_account_vote(end_cycle, address, &snapshot)?;

    Ok(paid)
}

/// `MortgageService.withdrawReward` — the actuator/consensus entry point
/// (WithdrawBalance / VoteWitness / UnfreezeBalance / UnfreezeBalanceV2
/// actuators). Gated on `ALLOW_CHANGE_DELEGATION`; a no-op returning `0`
/// when off (java's `if (!dynamicPropertiesStore.allowChangeDelegation())
/// return;`).
pub fn withdraw_reward_actuator(
    address: &Address,
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
) -> Result<i64, StoreError> {
    if dyn_props.get_long(ALLOW_CHANGE_DELEGATION_KEY).unwrap_or(0) == 0 {
        return Ok(0);
    }
    withdraw_reward(address, accounts, delegation, dyn_props, reward_vi)
}

/// `VoteRewardUtil.withdrawReward` — the TVM entry point (the
/// `WITHDRAWREWARD` opcode and the reward settlement inside the TVM
/// vote / freeze-v2 / selfdestruct handlers). Gated on `ALLOW_TVM_VOTE`; a
/// no-op returning `0` when off (java's `if (!VMConfig.allowTvmVote())
/// return;`).
pub fn withdraw_reward_tvm(
    address: &Address,
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
) -> Result<i64, StoreError> {
    withdraw_reward_tvm_in_flight(address, accounts, delegation, dyn_props, reward_vi, None)
}

/// [`withdraw_reward_tvm`] recording the account snapshot with the balance
/// java's in-flight `Repository` holds for the account (see
/// [`settle_reward_seen_with`]).
pub fn withdraw_reward_tvm_in_flight(
    address: &Address,
    accounts: &AccountStore,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
    in_flight_balance: Option<i64>,
) -> Result<i64, StoreError> {
    if dyn_props.get_long(ALLOW_TVM_VOTE_KEY).unwrap_or(0) == 0 {
        return Ok(0);
    }
    withdraw_reward_seen_with(address, accounts, delegation, dyn_props, reward_vi, in_flight_balance)
}

/// [`withdraw_reward_tvm`] for a contract created in the current transaction
/// and therefore absent from the committed account store; see
/// [`settle_reward`].
pub fn settle_reward_tvm(
    address: &Address,
    account: &mut tron_proto::Account,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
) -> Result<i64, StoreError> {
    settle_reward_tvm_in_flight(address, account, delegation, dyn_props, reward_vi, None)
}

/// [`settle_reward_tvm`] with the in-flight balance for the snapshot.
pub fn settle_reward_tvm_in_flight(
    address: &Address,
    account: &mut tron_proto::Account,
    delegation: &DelegationStore,
    dyn_props: &DynamicPropertiesStore,
    reward_vi: Option<&RewardViStore>,
    in_flight_balance: Option<i64>,
) -> Result<i64, StoreError> {
    if dyn_props.get_long(ALLOW_TVM_VOTE_KEY).unwrap_or(0) == 0 {
        return Ok(0);
    }
    settle_reward_seen_with(address, account, delegation, dyn_props, reward_vi, in_flight_balance)
}

/// Read the Vi-accumulator value for `(cycle, witness)` and decode it
/// as a signed i128. Missing rows are treated as zero. Vi is stored as
/// Java `BigInteger.toByteArray()`: signed two's-complement big-endian,
/// variable length, smallest representation.
fn read_vi(delegation: &DelegationStore, cycle: i64, witness: &Address) -> i128 {
    let Some(bytes) = delegation.get_witness_vi_raw(cycle, witness) else {
        return 0;
    };
    decode_signed_be_i128(&bytes)
}

/// Decode a Java `BigInteger.toByteArray()` to `i128`. Pads/truncates as
/// needed; saturates on overflow.
pub fn decode_signed_be_i128(bytes: &[u8]) -> i128 {
    if bytes.is_empty() {
        return 0;
    }
    let is_negative = bytes[0] & 0x80 != 0;
    let mut buf = if is_negative { [0xffu8; 16] } else { [0u8; 16] };

    if bytes.len() > 16 {
        // Saturate. For positive values use i128::MAX; for negatives use MIN.
        return if is_negative { i128::MIN } else { i128::MAX };
    }

    // Copy bytes into the low end (right-align).
    let start = 16 - bytes.len();
    buf[start..].copy_from_slice(bytes);
    i128::from_be_bytes(buf)
}
