//! Witness-related actuators: WitnessCreate, WitnessUpdate, UpdateBrokerage,
//! WithdrawBalance.
//!
//! Sources: `WitnessCreateActuator`, `WitnessUpdateActuator`,
//! `UpdateBrokerageActuator`, `WithdrawBalanceActuator`.

use tron_chainbase::{AccountStore, DelegationStore, DynamicPropertiesStore, WitnessStore};
use tron_proto::{
    UpdateBrokerageContract, Witness, WitnessCreateContract, WitnessUpdateContract,
    WithdrawBalanceContract,
};

use crate::helpers::{check_sub, require_owner};
use crate::transfer::ExecutionResult;
use crate::ActuatorError;

/// 24h in **milliseconds** — the cooldown between SR reward withdrawals.
/// Sourced from `ChainConstant.WITNESS_ALLOWANCE_FROZEN_TIME` (24 hours).
pub const WITNESS_ALLOWANCE_FROZEN_TIME_MS: i64 = 24 * 60 * 60 * 1000;

/// Maximum URL length for a witness (256 bytes). Sourced from
/// `TransactionUtil.validUrl`.
pub const MAX_URL_BYTES: usize = 256;

/// URL validation: non-empty and ≤ [`MAX_URL_BYTES`]. java-tron is more
/// permissive than the docs suggest — it just checks `0 < len <= 256`.
pub fn url_valid(url: &[u8]) -> bool {
    !url.is_empty() && url.len() <= MAX_URL_BYTES
}

// =============================================================================
// WitnessCreateActuator
// =============================================================================

pub fn validate_witness_create(
    accounts: &AccountStore,
    witnesses: &WitnessStore,
    dyn_props: &DynamicPropertiesStore,
    contract: &WitnessCreateContract,
) -> Result<(), ActuatorError> {
    let owner = require_owner(&contract.owner_address)?;
    if !url_valid(&contract.url) {
        return Err(ActuatorError::InvalidUrl);
    }
    let owner_account = accounts
        .get(&owner)?
        .ok_or(ActuatorError::OwnerAccountMissing)?;
    if witnesses.contains(&owner)? {
        return Err(ActuatorError::WitnessAlreadyExists);
    }
    let fee = dyn_props
        .get_long(b"ACCOUNT_UPGRADE_COST")
        .unwrap_or(9_999_000_000); // 9999 TRX — mainnet default
    if owner_account.balance < fee {
        return Err(ActuatorError::InsufficientBalance {
            balance: owner_account.balance,
            needed: fee,
        });
    }
    Ok(())
}

pub fn execute_witness_create(
    accounts: &AccountStore,
    witnesses: &WitnessStore,
    dyn_props: &DynamicPropertiesStore,
    contract: &WitnessCreateContract,
) -> Result<ExecutionResult, ActuatorError> {
    let owner = require_owner(&contract.owner_address)?;
    let mut owner_account = accounts
        .get(&owner)?
        .ok_or(ActuatorError::OwnerAccountMissing)?;

    let fee = dyn_props
        .get_long(b"ACCOUNT_UPGRADE_COST")
        .unwrap_or(9_999_000_000);
    owner_account.balance = check_sub(owner_account.balance, fee)?;
    owner_account.is_witness = true;
    // java WitnessCreateActuator.createWitness: when ALLOW_MULTI_SIGN (#18) is on
    // it calls `setDefaultWitnessPermission`, attaching the default witness
    // (id=1) plus owner (id=0) / active (id=2) permission rows when absent.
    // Inert pre-activation; without it every post-activation WitnessCreate
    // serializes the witness account without its permission table and forks the
    // state root from java.
    tron_chainbase::set_default_witness_permission(&mut owner_account, dyn_props);
    accounts.put(&owner, &owner_account)?;

    // java WitnessCreateActuator.createWitness (:142-147): after debiting the
    // upgrade cost it routes `cost` to the blackhole — `burnTrx(cost)` once
    // `supportBlackHoleOptimization()` is on, otherwise crediting the blackhole
    // *account* via `adjustBalance`. `dispose_fee_to_blackhole` reproduces both
    // arms (pre-opt account credit on the from-genesis chain, burn after #49).
    tron_chainbase::dispose_fee_to_blackhole(accounts, dyn_props, fee)?;
    // …and then counts it: `dynamicStore.addTotalCreateWitnessCost(cost)`.
    dyn_props.add_total_create_witness_cost(fee);

    let witness = Witness {
        address: owner.as_bytes().to_vec(),
        vote_count: 0,
        pub_key: Vec::new(),
        url: String::from_utf8_lossy(&contract.url).into_owned(),
        total_produced: 0,
        total_missed: 0,
        latest_block_num: 0,
        latest_slot_num: 0,
        is_jobs: false,
    };
    witnesses.put(&owner, &witness)?;

    Ok(ExecutionResult {
        fee,
        created_recipient: false,
        ..Default::default()
    })
}

// =============================================================================
// WitnessUpdateActuator
// =============================================================================

pub fn validate_witness_update(
    accounts: &AccountStore,
    witnesses: &WitnessStore,
    contract: &WitnessUpdateContract,
) -> Result<(), ActuatorError> {
    let owner = require_owner(&contract.owner_address)?;
    // java WitnessUpdateActuator.validate orders address → account → url →
    // witness. (WitnessCreateActuator uses the opposite url/account order.)
    if accounts.get(&owner)?.is_none() {
        return Err(ActuatorError::OwnerAccountMissing);
    }
    if !url_valid(&contract.update_url) {
        return Err(ActuatorError::InvalidUrl);
    }
    if !witnesses.contains(&owner)? {
        return Err(ActuatorError::WitnessMissing);
    }
    Ok(())
}

pub fn execute_witness_update(
    witnesses: &WitnessStore,
    contract: &WitnessUpdateContract,
) -> Result<ExecutionResult, ActuatorError> {
    let owner = require_owner(&contract.owner_address)?;
    let mut witness = witnesses
        .get(&owner)?
        .ok_or(ActuatorError::WitnessMissing)?;
    witness.url = String::from_utf8_lossy(&contract.update_url).into_owned();
    witnesses.put(&owner, &witness)?;
    Ok(ExecutionResult::default())
}

// =============================================================================
// UpdateBrokerageActuator
// =============================================================================

pub fn validate_update_brokerage(
    accounts: &AccountStore,
    witnesses: &WitnessStore,
    dyn_props: &DynamicPropertiesStore,
    contract: &UpdateBrokerageContract,
) -> Result<(), ActuatorError> {
    // java UpdateBrokerageActuator.validate rejects when CHANGE_DELEGATION is
    // not activated, ahead of the address/brokerage/witness checks. Inert at
    // mainnet (the flag is on); without it a pre-fork UpdateBrokerage that java
    // FAILs would SUCCEED here.
    if !dyn_props.allow_change_delegation() {
        return Err(ActuatorError::ChangeDelegationNotActivated);
    }
    let owner = require_owner(&contract.owner_address)?;
    if contract.brokerage < 0 || contract.brokerage > 100 {
        return Err(ActuatorError::BrokerageOutOfRange);
    }
    // java UpdateBrokerageActuator.validate looks up the witness first, then
    // the account — an address that is neither reports the missing witness.
    if !witnesses.contains(&owner)? {
        return Err(ActuatorError::WitnessMissing);
    }
    if accounts.get(&owner)?.is_none() {
        return Err(ActuatorError::OwnerAccountMissing);
    }
    Ok(())
}

pub fn execute_update_brokerage(
    delegation: &DelegationStore,
    contract: &UpdateBrokerageContract,
) -> Result<ExecutionResult, ActuatorError> {
    let owner = require_owner(&contract.owner_address)?;
    delegation.set_brokerage_global(&owner, contract.brokerage);
    Ok(ExecutionResult::default())
}

// =============================================================================
// WithdrawBalanceActuator
// =============================================================================

pub fn validate_withdraw_balance(
    accounts: &AccountStore,
    dyn_props: &DynamicPropertiesStore,
    delegation: &DelegationStore,
    reward_vi: Option<&tron_chainbase::RewardViStore>,
    contract: &WithdrawBalanceContract,
) -> Result<(), ActuatorError> {
    let owner = require_owner(&contract.owner_address)?;
    let account = accounts
        .get(&owner)?
        .ok_or(ActuatorError::OwnerAccountMissing)?;

    // java WithdrawBalanceActuator.validate: a genesis guard representative
    // (any witness in the genesis block's witness list) is not allowed to
    // withdraw — the actuator throws, so the tx FAILs. Without this guard a
    // GR's WithdrawBalance SUCCEEDs (allowance → balance) and silently forks
    // from java's recorded FAILED result.
    if tron_types::genesis_witnesses()
        .iter()
        .any(|w| &w.address == owner.as_bytes())
    {
        return Err(ActuatorError::GuardRepresentativeWithdraw);
    }

    let now = dyn_props.latest_block_header_timestamp().unwrap_or(0);
    let ready_at = account.latest_withdraw_time + WITNESS_ALLOWANCE_FROZEN_TIME_MS;
    // java: `now - latestWithdrawTime < witnessAllowanceFrozenTime`, applied
    // unconditionally — an account that has never withdrawn is not exempt.
    // The distinction is invisible on any chain whose head timestamp exceeds
    // 24h since the epoch, but keeping the form identical avoids inventing an
    // exemption java does not have.
    if now < ready_at {
        return Err(ActuatorError::WithdrawTooSoon { ready_at, now });
    }
    // java rejects only when BOTH the settled allowance AND the not-yet-
    // settled voter reward are empty (`getAllowance() <= 0 &&
    // mortgageService.queryReward(owner) <= 0`). A voter whose rewards
    // haven't been folded into `allowance` yet must still be able to
    // withdraw — execute settles them first. Gating on allowance alone
    // failed txs that mainnet accepts.
    if account.allowance <= 0
        && tron_tvm::reward::query_reward_actuator(&owner, accounts, delegation, dyn_props, reward_vi)?
            <= 0
    {
        return Err(ActuatorError::NoAllowance);
    }
    // java closes validate with `LongMath.checkedAdd(balance, allowance)`, so a
    // withdrawal whose credit would overflow the owner's balance is rejected at
    // validate rather than failing mid-execute.
    account
        .balance
        .checked_add(account.allowance)
        .ok_or(ActuatorError::Overflow)?;
    Ok(())
}

pub fn execute_withdraw_balance(
    accounts: &AccountStore,
    dyn_props: &DynamicPropertiesStore,
    delegation: &DelegationStore,
    reward_vi: Option<&tron_chainbase::RewardViStore>,
    contract: &WithdrawBalanceContract,
) -> Result<ExecutionResult, ActuatorError> {
    let owner = require_owner(&contract.owner_address)?;

    // Settle pending voter rewards into `allowance` first — java-tron's
    // `mortgageService.withdrawReward(ownerAddress)` at the top of
    // `WithdrawBalanceActuator.execute`. Besides the allowance credit,
    // this advances the voter's begin/end-cycle markers and writes the
    // `account_vote` snapshot in DelegationStore — state java mutates on
    // every withdrawal.
    tron_tvm::reward::withdraw_reward_actuator(&owner, accounts, delegation, dyn_props, reward_vi)?;

    let mut account = accounts
        .get(&owner)?
        .ok_or(ActuatorError::OwnerAccountMissing)?;

    let allowance = account.allowance;
    account.balance = account
        .balance
        .checked_add(allowance)
        .ok_or(ActuatorError::Overflow)?;
    account.allowance = 0;
    account.latest_withdraw_time = dyn_props.latest_block_header_timestamp().unwrap_or(0);
    accounts.put(&owner, &account)?;

    // java `WithdrawBalanceActuator.execute` sets `ret.setWithdrawAmount(
    // allowance)` (WithdrawBalanceActuator.java:69) — the settled reward
    // allowance moved into balance. Surfaced as TransactionInfo.withdraw_amount.
    Ok(ExecutionResult {
        ret: crate::TransactionRetExtras {
            withdraw_amount: allowance,
            ..Default::default()
        },
        ..Default::default()
    })
}
