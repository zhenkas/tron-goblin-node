//! DynamicPropertiesStore — directory name `properties`.
//!
//! A heterogeneous KV store whose keys are short UTF-8 strings and whose
//! values are encoded with the bytes-per-type convention of
//! `org.tron.common.utils.ByteArray`:
//!
//! * `long` → 8-byte big-endian signed integer (`Longs.toByteArray`)
//! * `int`  → 4-byte big-endian signed integer
//! * `bytes`/`hash` → raw bytes, length defined per-key
//! * `bool` → 1 byte (`0` = false, anything else = true; java-tron writes
//!   `[1]` and `[0]`, but reads accept any non-empty byte slice)
//!
//! **Critical**: the key names are inconsistent (some uppercase, some
//! lowercase, one with a *leading space*). They are part of the consensus
//! contract — anything that "normalises" them on read or write produces a
//! divergent state root. We expose every consensus-touching key as an
//! explicit `pub const` so there is no opportunity to spell them
//! programmatically.
//!
//! Source: `org.tron.core.store.DynamicPropertiesStore` (3117 lines of
//! per-property accessors). Only the consensus-critical and most-read keys
//! are exposed as typed methods here; arbitrary keys can be reached via
//! [`DynamicPropertiesStore::get_long`] / [`get_bytes`] etc.
//!
//! ## Error handling
//!
//! The public API on this store deliberately keeps the **infallible**
//! shape (returning `Option<i64>` etc., not `Result<Option<i64>, _>`)
//! despite [`crate::KvBackend`] now being fallible. Reason: this store
//! is read on every block-apply by dozens of callers (executor, TVM,
//! actuator, consensus, RPC). Propagating `Result` through every one of
//! those would cascade across hundreds of call sites for a class of
//! errors that — in practice — only ever occur on disk failure.
//!
//! Instead, backend errors here **panic with rich context** naming the
//! store and the specific key. That keeps the IO-fault failure mode
//! visible (you see exactly which key on which store failed in the
//! stack trace) while not infecting every caller's signature.

use std::sync::Arc;

use crate::backend::KvBackend;
use crate::stores::StoreError;

pub const DB_NAME: &str = "properties";

/// Canonical key bytes. Constants are exposed so consumers can never
/// mis-spell them in code. Each constant's literal value is the *exact*
/// byte sequence java-tron writes to disk.
pub mod keys {
    // --- Latest chain head pointers (lowercase, set on every block) ---
    pub const LATEST_BLOCK_HEADER_TIMESTAMP: &[u8] = b"latest_block_header_timestamp";
    pub const LATEST_BLOCK_HEADER_NUMBER: &[u8] = b"latest_block_header_number";
    pub const LATEST_BLOCK_HEADER_HASH: &[u8] = b"latest_block_header_hash";
    pub const STATE_FLAG: &[u8] = b"state_flag";

    // --- Uppercase keys (set at genesis or by governance) -------------
    pub const LATEST_SOLIDIFIED_BLOCK_NUM: &[u8] = b"LATEST_SOLIDIFIED_BLOCK_NUM";
    pub const LATEST_PROPOSAL_NUM: &[u8] = b"LATEST_PROPOSAL_NUM";
    pub const LATEST_EXCHANGE_NUM: &[u8] = b"LATEST_EXCHANGE_NUM";
    pub const NEXT_MAINTENANCE_TIME: &[u8] = b"NEXT_MAINTENANCE_TIME";
    pub const MAINTENANCE_TIME_INTERVAL: &[u8] = b"MAINTENANCE_TIME_INTERVAL";
    pub const PROPOSAL_EXPIRE_TIME: &[u8] = b"PROPOSAL_EXPIRE_TIME";
    pub const EXCHANGE_BALANCE_LIMIT: &[u8] = b"EXCHANGE_BALANCE_LIMIT";
    pub const WITNESS_PAY_PER_BLOCK: &[u8] = b"WITNESS_PAY_PER_BLOCK";
    pub const WITNESS_127_PAY_PER_BLOCK: &[u8] = b"WITNESS_127_PAY_PER_BLOCK";
    pub const WITNESS_STANDBY_ALLOWANCE: &[u8] = b"WITNESS_STANDBY_ALLOWANCE";
    pub const CURRENT_CYCLE_NUMBER: &[u8] = b"CURRENT_CYCLE_NUMBER";
    /// **Quirk**: java-tron's on-disk key for the change-delegation flag
    /// is `CHANGE_DELEGATION` — no `ALLOW_` prefix, unlike every sibling
    /// flag (`DynamicPropertiesStore.CHANGE_DELEGATION`). Reading
    /// `ALLOW_CHANGE_DELEGATION` (the previous value here) found NOTHING
    /// in a java-imported DB, so `allow_change_delegation()` was false on
    /// live mainnet state — silently routing maintenance into the legacy
    /// pre-Vi reward path: no Vi accumulation, no cycle advance, no
    /// brokerage/vote snapshots, and `withdraw_reward`/`query_reward`
    /// no-oping. The Rust-side name keeps the `ALLOW_` prefix for
    /// consistency with the accessor; only the BYTES follow java.
    pub const ALLOW_CHANGE_DELEGATION: &[u8] = b"CHANGE_DELEGATION";
    pub const TOTAL_SHIELDED_POOL_VALUE: &[u8] = b"TOTAL_SHIELDED_POOL_VALUE";
    /// Genesis block timestamp (millis). Saved once at genesis init so
    /// runtime slot-attribution (`total_missed`) can compute absolute
    /// slot indices without re-reading block 0 from disk on every
    /// block. Mainnet's genesis is at timestamp 0 — testnets vary.
    pub const GENESIS_BLOCK_TIMESTAMP: &[u8] = b"GENESIS_BLOCK_TIMESTAMP";

    // --- Fork-gate flags (set by SR proposals) -------------------------
    pub const ALLOW_DELEGATE_RESOURCE: &[u8] = b"ALLOW_DELEGATE_RESOURCE";
    pub const ALLOW_ADAPTIVE_ENERGY: &[u8] = b"ALLOW_ADAPTIVE_ENERGY";
    pub const ALLOW_CREATION_OF_CONTRACTS: &[u8] = b"ALLOW_CREATION_OF_CONTRACTS";
    pub const ALLOW_UPDATE_ACCOUNT_NAME: &[u8] = b"ALLOW_UPDATE_ACCOUNT_NAME";
    pub const ALLOW_NEW_REWARD: &[u8] = b"ALLOW_NEW_REWARD";
    pub const ALLOW_HARDEN_RESOURCE_CALCULATION: &[u8] = b"ALLOW_HARDEN_RESOURCE_CALCULATION";
    pub const ALLOW_HARDEN_EXCHANGE_CALCULATION: &[u8] = b"ALLOW_HARDEN_EXCHANGE_CALCULATION";
    pub const ALLOW_TVM_PRAGUE: &[u8] = b"ALLOW_TVM_PRAGUE";
    pub const ALLOW_TVM_OSAKA: &[u8] = b"ALLOW_TVM_OSAKA";
    /// Proposal 99: the 48-byte storage-row key scheme (`Storage.getNewRowKey`).
    pub const ALLOW_OPTIMIZE_TVM_STORAGE: &[u8] = b"ALLOW_OPTIMIZE_TVM_STORAGE";
    /// Proposal 102: optimized keys with protected legacy reads.
    pub const ALLOW_OPTIMIZE_TVM_STORAGE_KEY: &[u8] = b"ALLOW_OPTIMIZE_TVM_STORAGE_KEY";
    /// TIP-2935 install marker, set once `BlockHashHistory` is deployed.
    pub const BLOCK_HASH_HISTORY_INSTALLED: &[u8] = b"BLOCK_HASH_HISTORY_INSTALLED";
    pub const ALLOW_TVM_FREEZE: &[u8] = b"ALLOW_TVM_FREEZE";
    pub const ALLOW_BLACKHOLE_OPTIMIZATION: &[u8] = b"ALLOW_BLACKHOLE_OPTIMIZATION";
    /// Proposal #87. When `1`, `Maths.pow` selects `StrictMath.pow` (fdlibm)
    /// over `Math.pow` for the Bancor exchange curve and dynamic-energy decay.
    pub const ALLOW_STRICT_MATH: &[u8] = b"ALLOW_STRICT_MATH";
    /// `getUnfreezeDelayDays() > 0` ⇒ `supportUnfreezeDelay()`.
    pub const UNFREEZE_DELAY_DAYS: &[u8] = b"UNFREEZE_DELAY_DAYS";
    /// `getAllowCancelAllUnfreezeV2() == 1 && supportUnfreezeDelay()` ⇒
    /// `supportAllowCancelAllUnfreezeV2()` — selects the precision-scaled
    /// (V2) per-account window math in `ResourceProcessor`.
    pub const ALLOW_CANCEL_ALL_UNFREEZE_V2: &[u8] = b"ALLOW_CANCEL_ALL_UNFREEZE_V2";

    // --- Resource quota / pricing -------------------------------------
    pub const ENERGY_FEE: &[u8] = b"ENERGY_FEE";
    pub const TRANSACTION_FEE: &[u8] = b"TRANSACTION_FEE";
    pub const FREE_NET_LIMIT: &[u8] = b"FREE_NET_LIMIT";
    pub const CREATE_ACCOUNT_FEE: &[u8] = b"CREATE_ACCOUNT_FEE";
    pub const CREATE_NEW_ACCOUNT_BANDWIDTH_RATE: &[u8] = b"CREATE_NEW_ACCOUNT_BANDWIDTH_RATE";

    // --- Bandwidth global state ---------------------------------------
    pub const TOTAL_NET_WEIGHT: &[u8] = b"TOTAL_NET_WEIGHT";
    pub const TOTAL_NET_LIMIT: &[u8] = b"TOTAL_NET_LIMIT";
    pub const PUBLIC_NET_USAGE: &[u8] = b"PUBLIC_NET_USAGE";
    pub const PUBLIC_NET_LIMIT: &[u8] = b"PUBLIC_NET_LIMIT";
    pub const PUBLIC_NET_TIME: &[u8] = b"PUBLIC_NET_TIME";

    // --- Energy global / adaptive state --------------------------------
    pub const TOTAL_ENERGY_LIMIT: &[u8] = b"TOTAL_ENERGY_LIMIT";
    pub const TOTAL_ENERGY_CURRENT_LIMIT: &[u8] = b"TOTAL_ENERGY_CURRENT_LIMIT";
    pub const TOTAL_ENERGY_TARGET_LIMIT: &[u8] = b"TOTAL_ENERGY_TARGET_LIMIT";
    pub const TOTAL_ENERGY_AVERAGE_USAGE: &[u8] = b"TOTAL_ENERGY_AVERAGE_USAGE";
    pub const TOTAL_ENERGY_AVERAGE_TIME: &[u8] = b"TOTAL_ENERGY_AVERAGE_TIME";
    pub const TOTAL_ENERGY_WEIGHT: &[u8] = b"TOTAL_ENERGY_WEIGHT";
    /// Chain-wide TRON_POWER (voting) frozen weight, in TRX units. Updated
    /// by FreezeBalanceV2/UnfreezeBalanceV2 for `resource = TRON_POWER`.
    pub const TOTAL_TRON_POWER_WEIGHT: &[u8] = b"TOTAL_TRON_POWER_WEIGHT";
    pub const BLOCK_ENERGY_USAGE: &[u8] = b"BLOCK_ENERGY_USAGE";
    pub const ADAPTIVE_RESOURCE_LIMIT_MULTIPLIER: &[u8] = b"ADAPTIVE_RESOURCE_LIMIT_MULTIPLIER";
    pub const ADAPTIVE_RESOURCE_LIMIT_TARGET_RATIO: &[u8] = b"ADAPTIVE_RESOURCE_LIMIT_TARGET_RATIO";

    /// Flat fee charged when a transaction carries more than one
    /// signature (java-tron `Manager.consumeMultiSignFee`).
    pub const MULTI_SIGN_FEE: &[u8] = b"MULTI_SIGN_FEE";
    /// Flat fee charged when `raw_data.data` (the memo) is non-empty
    /// (java-tron `Manager.consumeMemoFee`; 0 until the SR proposal
    /// sets it).
    pub const MEMO_FEE: &[u8] = b"MEMO_FEE";
    /// Comma-joined `unix_ms:fee` schedule of every historic `MEMO_FEE`
    /// value (java-tron `MEMO_FEE_HISTORY`), e.g. `0:0,1660000000000:1000000`.
    /// Appended by the MEMO_FEE proposal (#68) keyed on its expiration time —
    /// served verbatim by the `getMemoFeePrices` RPC. The live fee is read
    /// from `MEMO_FEE`, so this string has no state-root / consensus effect.
    pub const MEMO_FEE_HISTORY: &[u8] = b"MEMO_FEE_HISTORY";
    /// java-tron `CONSENSUS_LOGIC_OPTIMIZATION` — gates several "v2"
    /// consensus behaviors (strict-math, witness sort, the in-block
    /// max-create-account-tx-size check).
    pub const CONSENSUS_LOGIC_OPTIMIZATION: &[u8] = b"CONSENSUS_LOGIC_OPTIMIZATION";

    // --- Fee accounting -----------------------------------------------
    pub const TOTAL_TRANSACTION_COST: &[u8] = b"TOTAL_TRANSACTION_COST";
    pub const TOTAL_CREATE_ACCOUNT_COST: &[u8] = b"TOTAL_CREATE_ACCOUNT_COST";
    /// java names the constant `TOTAL_CREATE_WITNESS_COST`; the stored key
    /// ends in `FEE`.
    pub const TOTAL_CREATE_WITNESS_FEE: &[u8] = b"TOTAL_CREATE_WITNESS_FEE";
    pub const BURN_TRX_AMOUNT: &[u8] = b"BURN_TRX_AMOUNT";
    pub const TRANSACTION_FEE_POOL: &[u8] = b"TRANSACTION_FEE_POOL";
    pub const ALLOW_TRANSACTION_FEE_POOL: &[u8] = b"ALLOW_TRANSACTION_FEE_POOL";
    /// Comma-joined `unix_ms:price` schedule of every historic price, e.g.
    /// `0:100,1542607200000:20,…`. Appended by price-change proposals.
    pub const ENERGY_PRICE_HISTORY: &[u8] = b"ENERGY_PRICE_HISTORY";
    pub const BANDWIDTH_PRICE_HISTORY: &[u8] = b"BANDWIDTH_PRICE_HISTORY";
    pub const MAX_CREATE_ACCOUNT_TX_SIZE: &[u8] = b"MAX_CREATE_ACCOUNT_TX_SIZE";

    /// **Quirk**: java-tron stores this key with a single leading space —
    /// almost certainly a typo that became canonical because changing it
    /// would break every existing chain database. The leading byte
    /// `0x20` is now part of the wire/disk format forever.
    ///
    /// Source: `DynamicPropertiesStore.java:120`:
    /// `byte[] ALLOW_SAME_TOKEN_NAME = " ALLOW_SAME_TOKEN_NAME".getBytes();`
    pub const ALLOW_SAME_TOKEN_NAME: &[u8] = b" ALLOW_SAME_TOKEN_NAME";

    pub const TOTAL_SIGN_NUM: &[u8] = b"TOTAL_SIGN_NUM";
    /// java-tron's own database/protocol version (e.g. `34` on current
    /// mainnet). Reserved for parity — **not** our schema stamp.
    pub const VERSION_NUMBER: &[u8] = b"VERSION_NUMBER";
    /// Goblin-private chainbase schema version (M-14). A distinct key so
    /// it never collides with java-tron's `VERSION_NUMBER` above: a real
    /// snapshot already stores its protocol version (34) there, which must
    /// not be read as — or overwritten by — our schema version.
    pub const GOBLIN_SCHEMA_VERSION: &[u8] = b"GOBLIN_SCHEMA_VERSION";
}

pub struct DynamicPropertiesStore {
    backend: Arc<dyn KvBackend>,
}

impl DynamicPropertiesStore {
    pub const DB_NAME: &'static str = DB_NAME;

    pub fn new(backend: Arc<dyn KvBackend>) -> Self {
        Self { backend }
    }

    // -------------------- Generic accessors ---------------------------

    /// Internal helper — perform a backend read, panicking with rich
    /// context if the backend fails. See the module-level "Error
    /// handling" doc for the rationale.
    fn read_or_panic(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.backend.get(key).unwrap_or_else(|e| {
            let name = String::from_utf8_lossy(key);
            panic!("dyn_props store: failed to read {name}: {e}")
        })
    }

    /// Internal helper — perform a backend write, panicking with rich
    /// context if the backend fails.
    fn write_or_panic(&self, key: &[u8], value: &[u8]) {
        self.backend.put(key, value).unwrap_or_else(|e| {
            let name = String::from_utf8_lossy(key);
            panic!("dyn_props store: failed to write {name}: {e}")
        });
    }

    /// Read a key as 8-byte big-endian signed long.
    ///
    /// java-tron's `ByteArray.toLong` is *permissive*: it accepts any
    /// non-empty byte slice and parses it as an unsigned BigInteger
    /// truncated to 64 bits. We match that to avoid silent disagreement
    /// on edge cases (which in practice never happen — every write is
    /// canonical 8 bytes — but a hand-crafted DB entry could trip us).
    pub fn get_long(&self, key: &[u8]) -> Option<i64> {
        let bytes = self.read_or_panic(key)?;
        Some(parse_long_permissive(&bytes))
    }

    /// [`Self::get_long`] for a reader that answers a failed read as an
    /// error of its own instead of panicking (the node's RPC): the backend's
    /// failure is returned; an absent key is `None`, which proves no value.
    pub fn try_get_long(&self, key: &[u8]) -> Result<Option<i64>, StoreError> {
        Ok(self.backend.get(key)?.map(|bytes| parse_long_permissive(&bytes)))
    }
    /// The applied head's number, a failed read returned (see [`Self::try_get_long`]).
    pub fn try_latest_block_header_number(&self) -> Result<Option<i64>, StoreError> {
        self.try_get_long(keys::LATEST_BLOCK_HEADER_NUMBER)
    }
    /// The final block's number, a failed read returned (see [`Self::try_get_long`]).
    pub fn try_latest_solidified_block_num(&self) -> Result<Option<i64>, StoreError> {
        self.try_get_long(keys::LATEST_SOLIDIFIED_BLOCK_NUM)
    }

    /// Write a key as 8-byte big-endian signed long.
    pub fn put_long(&self, key: &[u8], value: i64) {
        self.write_or_panic(key, &value.to_be_bytes());
    }

    /// Read raw bytes for a key (no length validation).
    pub fn get_bytes(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.read_or_panic(key)
    }

    pub fn put_bytes(&self, key: &[u8], value: &[u8]) {
        self.write_or_panic(key, value);
    }

    // -------------------- Schema version (M-14) -----------------------

    /// Current chainbase schema version. Bump whenever a wire/disk format
    /// change makes a DB written by an older binary undecodable, so
    /// [`Self::check_or_stamp_schema_version`] refuses to open it instead
    /// of silently mis-decoding.
    pub const CURRENT_SCHEMA_VERSION: i64 = 1;

    /// The schema version stamped on this DB, or `None` if it predates
    /// schema-stamping.
    pub fn schema_version(&self) -> Option<i64> {
        self.get_long(keys::GOBLIN_SCHEMA_VERSION)
    }

    /// Stamp `version` (overwrites any existing).
    pub fn save_schema_version(&self, version: i64) {
        self.put_long(keys::GOBLIN_SCHEMA_VERSION, version);
    }

    /// Stamp [`Self::CURRENT_SCHEMA_VERSION`] on a DB with no version
    /// (fresh, or pre-versioning — grandfathered as current), or verify a
    /// stamped DB matches. `Err(found)` means the DB was written by an
    /// incompatible schema; the caller should refuse to open it rather
    /// than mis-decode. (M-14)
    pub fn check_or_stamp_schema_version(&self) -> Result<(), i64> {
        match self.schema_version() {
            None => {
                self.save_schema_version(Self::CURRENT_SCHEMA_VERSION);
                Ok(())
            }
            Some(v) if v == Self::CURRENT_SCHEMA_VERSION => Ok(()),
            Some(v) => Err(v),
        }
    }

    /// Read a key as a 32-byte hash.
    pub fn get_hash(&self, key: &[u8]) -> Result<Option<[u8; 32]>, StoreError> {
        let Some(bytes) = self.backend.get(key)? else {
            return Ok(None);
        };
        if bytes.len() != 32 {
            return Err(StoreError::InvalidValueLength {
                got: bytes.len(),
                expected: 32,
            });
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(Some(out))
    }

    pub fn put_hash(&self, key: &[u8], hash: &[u8; 32]) {
        self.write_or_panic(key, hash);
    }

    /// Read a boolean. java-tron writes `[1]` for true and `[0]` for false
    /// but reads via `ByteArray.toLong` and treats `!= 0` as true.
    pub fn get_bool(&self, key: &[u8]) -> Option<bool> {
        Some(self.get_long(key)? != 0)
    }

    pub fn put_bool(&self, key: &[u8], value: bool) {
        self.put_long(key, if value { 1 } else { 0 });
    }

    // -------------------- Typed accessors for hot keys ----------------
    //
    // These wrap the most-read keys in their canonical types. New keys
    // can be added as needed; the generic accessors above are always
    // available for one-off use.

    pub fn latest_block_header_number(&self) -> Option<i64> {
        self.get_long(keys::LATEST_BLOCK_HEADER_NUMBER)
    }
    pub fn save_latest_block_header_number(&self, n: i64) {
        self.put_long(keys::LATEST_BLOCK_HEADER_NUMBER, n);
    }

    pub fn latest_block_header_timestamp(&self) -> Option<i64> {
        self.get_long(keys::LATEST_BLOCK_HEADER_TIMESTAMP)
    }
    pub fn save_latest_block_header_timestamp(&self, t: i64) {
        self.put_long(keys::LATEST_BLOCK_HEADER_TIMESTAMP, t);
    }

    /// Genesis block's timestamp in millis. Saved once at genesis init;
    /// callers that read it from a fresh state get `None` and should
    /// fall back to 0 (mainnet convention). Used by per-block
    /// slot-attribution (`total_missed`).
    pub fn genesis_block_timestamp(&self) -> Option<i64> {
        self.get_long(keys::GENESIS_BLOCK_TIMESTAMP)
    }
    pub fn save_genesis_block_timestamp(&self, t: i64) {
        self.put_long(keys::GENESIS_BLOCK_TIMESTAMP, t);
    }

    /// java `DynamicPropertiesStore.applyBlock(fillBlock)`: record one
    /// production slot in the 128-slot ring `BLOCK_FILLED_SLOTS` (ASCII
    /// digits, one per slot) and advance `BLOCK_FILLED_SLOTS_INDEX`
    /// (4-byte big-endian). `missed` empty slots precede the filled one,
    /// exactly as `StatisticManager.applyBlock` walks them. A store without
    /// the two rows (java writes them at genesis) is left alone.
    pub fn apply_block_filled_slots(&self, missed: u64) {
        let (Some(mut slots), Some(index)) =
            (self.get_bytes(b"BLOCK_FILLED_SLOTS"), self.get_bytes(b"BLOCK_FILLED_SLOTS_INDEX"))
        else {
            return;
        };
        let Ok(index) = <[u8; 4]>::try_from(index.as_slice()) else {
            return;
        };
        let len = slots.len();
        if len == 0 {
            return;
        }
        let mut at = (i32::from_be_bytes(index).max(0) as usize) % len;
        // More than a full ring of misses overwrites every slot once.
        for _ in 0..missed.min(len as u64) {
            slots[at] = b'0';
            at = (at + 1) % len;
        }
        at = (at + (missed.saturating_sub(len as u64) % len as u64) as usize) % len;
        slots[at] = b'1';
        at = (at + 1) % len;
        self.put_bytes(b"BLOCK_FILLED_SLOTS", &slots);
        self.put_bytes(b"BLOCK_FILLED_SLOTS_INDEX", &(at as i32).to_be_bytes());
    }

    /// `state_flag`: `1` iff the LATEST applied block crossed a
    /// maintenance boundary (java's `saveStateFlag`, written by
    /// `MaintenanceManager.applyBlock` on every block). Read by the
    /// next block's slot math — `DposSlot.getTime` adds
    /// `MAINTENANCE_SKIP_SLOTS` (2) to the expected slot when the head
    /// block was a maintenance block, so the production pause around
    /// maintenance is not attributed to SRs as missed slots.
    pub fn state_flag(&self) -> i64 {
        self.get_long(keys::STATE_FLAG).unwrap_or(0)
    }
    pub fn save_state_flag(&self, flag: i64) {
        // java writes this key as a 4-byte big-endian int
        // (`ByteArray.fromInt`); match the on-disk byte format so
        // state-diff tooling sees identical bytes. Our permissive
        // reader handles either width.
        self.write_or_panic(keys::STATE_FLAG, &(flag as i32).to_be_bytes());
    }

    pub fn latest_block_header_hash(&self) -> Result<Option<[u8; 32]>, StoreError> {
        self.get_hash(keys::LATEST_BLOCK_HEADER_HASH)
    }
    pub fn save_latest_block_header_hash(&self, hash: &[u8; 32]) {
        self.put_hash(keys::LATEST_BLOCK_HEADER_HASH, hash);
    }

    pub fn latest_solidified_block_num(&self) -> Option<i64> {
        self.get_long(keys::LATEST_SOLIDIFIED_BLOCK_NUM)
    }
    pub fn save_latest_solidified_block_num(&self, n: i64) {
        self.put_long(keys::LATEST_SOLIDIFIED_BLOCK_NUM, n);
    }

    pub fn next_maintenance_time(&self) -> Option<i64> {
        self.get_long(keys::NEXT_MAINTENANCE_TIME)
    }
    pub fn save_next_maintenance_time(&self, t: i64) {
        self.put_long(keys::NEXT_MAINTENANCE_TIME, t);
    }

    pub fn maintenance_time_interval(&self) -> Option<i64> {
        self.get_long(keys::MAINTENANCE_TIME_INTERVAL)
    }
    pub fn save_maintenance_time_interval(&self, v: i64) {
        self.put_long(keys::MAINTENANCE_TIME_INTERVAL, v);
    }

    /// java `DynamicPropertiesStore.getProposalExpireTime()`: the stored
    /// `PROPOSAL_EXPIRE_TIME` (proposal #92, post-4.8.1) is honored only when it
    /// is strictly within `(MIN_PROPOSAL_EXPIRE_TIME, MAX_PROPOSAL_EXPIRE_TIME)`
    /// = `(0, 31_536_003_000)`; otherwise the node-config default
    /// `DEFAULT_PROPOSAL_EXPIRE_TIME` = 259_200_000 ms (3 days) is returned.
    pub fn proposal_expire_time(&self) -> i64 {
        const DEFAULT_PROPOSAL_EXPIRE_TIME: i64 = 259_200_000; // 3 days
        const MIN_PROPOSAL_EXPIRE_TIME: i64 = 0;
        const MAX_PROPOSAL_EXPIRE_TIME: i64 = 31_536_003_000; // 365 days + 3000 ms
        match self.get_long(keys::PROPOSAL_EXPIRE_TIME) {
            Some(t) if t > MIN_PROPOSAL_EXPIRE_TIME && t < MAX_PROPOSAL_EXPIRE_TIME => t,
            _ => DEFAULT_PROPOSAL_EXPIRE_TIME,
        }
    }

    /// java `DynamicPropertiesStore.getExchangeBalanceLimit()` — the per-side
    /// cap an exchange may hold. Saved to `1_000_000_000_000_000` (1e15) at
    /// genesis; every imported mainnet DB has it. The default mirrors that
    /// genesis value for fresh/test state (java throws when the key is absent,
    /// which only happens before genesis init).
    pub fn exchange_balance_limit(&self) -> i64 {
        self.get_long(keys::EXCHANGE_BALANCE_LIMIT)
            .unwrap_or(1_000_000_000_000_000)
    }

    // -------------------- Reward parameters ----------------------------
    //
    // Default values mirror java-tron `DynamicPropertiesStore`:
    //  * WITNESS_PAY_PER_BLOCK        = 32_000_000 sun (32 TRX)
    //  * WITNESS_127_PAY_PER_BLOCK    = 16_000_000 sun (16 TRX)
    //  * WITNESS_STANDBY_ALLOWANCE    = 115_200_000_000 sun (legacy)
    //
    // The getter returns the stored value if present, else the java-tron
    // default; the setter writes the value. Java-tron initializes these
    // at genesis, but we treat them as soft defaults so unit tests can
    // run without seeding every governance row.

    pub fn witness_pay_per_block(&self) -> i64 {
        self.get_long(keys::WITNESS_PAY_PER_BLOCK).unwrap_or(32_000_000)
    }
    pub fn save_witness_pay_per_block(&self, v: i64) {
        self.put_long(keys::WITNESS_PAY_PER_BLOCK, v);
    }

    pub fn witness_127_pay_per_block(&self) -> i64 {
        self.get_long(keys::WITNESS_127_PAY_PER_BLOCK).unwrap_or(16_000_000)
    }
    pub fn save_witness_127_pay_per_block(&self, v: i64) {
        self.put_long(keys::WITNESS_127_PAY_PER_BLOCK, v);
    }

    pub fn witness_standby_allowance(&self) -> i64 {
        self.get_long(keys::WITNESS_STANDBY_ALLOWANCE).unwrap_or(115_200_000_000)
    }
    pub fn save_witness_standby_allowance(&self, v: i64) {
        self.put_long(keys::WITNESS_STANDBY_ALLOWANCE, v);
    }

    pub fn current_cycle_number(&self) -> i64 {
        self.get_long(keys::CURRENT_CYCLE_NUMBER).unwrap_or(0)
    }
    pub fn save_current_cycle_number(&self, v: i64) {
        self.put_long(keys::CURRENT_CYCLE_NUMBER, v);
    }

    pub fn allow_change_delegation(&self) -> bool {
        self.get_long(keys::ALLOW_CHANGE_DELEGATION).unwrap_or(0) == 1
    }
    pub fn save_allow_change_delegation(&self, v: i64) {
        self.put_long(keys::ALLOW_CHANGE_DELEGATION, v);
    }

    /// See [`keys::ALLOW_SAME_TOKEN_NAME`] for the leading-space quirk.
    pub fn allow_same_token_name(&self) -> Option<i64> {
        self.get_long(keys::ALLOW_SAME_TOKEN_NAME)
    }
    pub fn save_allow_same_token_name(&self, v: i64) {
        self.put_long(keys::ALLOW_SAME_TOKEN_NAME, v);
    }

    // -------------------- Resource defaults ---------------------------
    //
    // Mirrors of java-tron's `DynamicPropertiesStore.DEFAULT_*` constants
    // and `init()` seeds. Values here are what `getX()` returns when the
    // proposal hasn't customised the key — important for unit tests that
    // build a node with an empty `properties` directory.

    /// java-tron `DEFAULT_ENERGY_FEE = 100L` (sun per energy).
    pub const DEFAULT_ENERGY_FEE: i64 = 100;
    /// `DynamicPropertiesStore.init()` seeds `TOTAL_NET_LIMIT = 43_200_000_000`.
    pub const DEFAULT_TOTAL_NET_LIMIT: i64 = 43_200_000_000;
    /// java-tron `FREE_NET_LIMIT` default is 5000 bytes/account/day.
    pub const DEFAULT_FREE_NET_LIMIT: i64 = 5_000;
    /// java-tron `PUBLIC_NET_LIMIT` default (per `DynamicPropertiesStore.init()`).
    pub const DEFAULT_PUBLIC_NET_LIMIT: i64 = 14_400_000_000;
    /// java-tron `TRANSACTION_FEE` default (sun per byte) — note this is
    /// distinct from `ChainConstant.TRANSFER_FEE` (which is 0).
    pub const DEFAULT_TRANSACTION_FEE: i64 = 10;
    /// java-tron `CREATE_NEW_ACCOUNT_BANDWIDTH_RATE` default.
    pub const DEFAULT_CREATE_NEW_ACCOUNT_BANDWIDTH_RATE: i64 = 1;
    /// java-tron `CREATE_ACCOUNT_FEE` default (sun).
    pub const DEFAULT_CREATE_ACCOUNT_FEE: i64 = 100_000;
    /// java-tron `MAX_CREATE_ACCOUNT_TX_SIZE` default (bytes).
    pub const DEFAULT_MAX_CREATE_ACCOUNT_TX_SIZE: i64 = 1_000;
    /// java-tron `ADAPTIVE_RESOURCE_LIMIT_MULTIPLIER` default.
    pub const DEFAULT_ADAPTIVE_RESOURCE_LIMIT_MULTIPLIER: i64 = 1_000;
    /// java-tron `ADAPTIVE_RESOURCE_LIMIT_TARGET_RATIO` init seed —
    /// `DynamicPropertiesStore.init()` seeds `14400` (`24 * 60 * 10`, i.e.
    /// one minute = 1/10 of the daily energy target). Every real database
    /// carries this value (the java getter `orElseThrow`s when absent), so
    /// this default is reached only on a fresh/empty properties directory.
    pub const DEFAULT_ADAPTIVE_RESOURCE_LIMIT_TARGET_RATIO: i64 = 14_400;

    // -------------------- Resource pricing accessors -------------------

    /// `ENERGY_FEE` — sun-per-unit-energy. Java-tron sets this at genesis
    /// to `DEFAULT_ENERGY_FEE`; we fall back to the same default if the
    /// key is missing so a freshly-bootstrapped node behaves consistently.
    pub fn energy_fee(&self) -> i64 {
        self.get_long(keys::ENERGY_FEE).unwrap_or(Self::DEFAULT_ENERGY_FEE)
    }
    pub fn save_energy_fee(&self, v: i64) {
        self.put_long(keys::ENERGY_FEE, v);
    }

    /// `MAX_FEE_LIMIT` — the ceiling a VM transaction's `fee_limit` may not
    /// exceed (java-tron `getMaxFeeLimit`, initialized to `1_000_000_000` sun
    /// at genesis and adjustable by proposal within `[0, 10_000_000_000]`).
    /// java's `VMActuator.validate` rejects `feeLimit < 0 || feeLimit >
    /// getMaxFeeLimit()`. We fall back to the genesis default if the key is
    /// somehow absent.
    pub fn max_fee_limit(&self) -> i64 {
        self.get_long(b"MAX_FEE_LIMIT").unwrap_or(1_000_000_000)
    }

    pub fn transaction_fee(&self) -> i64 {
        self.get_long(keys::TRANSACTION_FEE).unwrap_or(Self::DEFAULT_TRANSACTION_FEE)
    }
    pub fn save_transaction_fee(&self, v: i64) {
        self.put_long(keys::TRANSACTION_FEE, v);
    }

    pub fn free_net_limit(&self) -> i64 {
        self.get_long(keys::FREE_NET_LIMIT).unwrap_or(Self::DEFAULT_FREE_NET_LIMIT)
    }
    pub fn save_free_net_limit(&self, v: i64) {
        self.put_long(keys::FREE_NET_LIMIT, v);
    }

    pub fn create_account_fee(&self) -> i64 {
        self.get_long(keys::CREATE_ACCOUNT_FEE).unwrap_or(Self::DEFAULT_CREATE_ACCOUNT_FEE)
    }
    pub fn create_new_account_bandwidth_rate(&self) -> i64 {
        self.get_long(keys::CREATE_NEW_ACCOUNT_BANDWIDTH_RATE)
            .unwrap_or(Self::DEFAULT_CREATE_NEW_ACCOUNT_BANDWIDTH_RATE)
    }
    pub fn max_create_account_tx_size(&self) -> i64 {
        self.get_long(keys::MAX_CREATE_ACCOUNT_TX_SIZE)
            .unwrap_or(Self::DEFAULT_MAX_CREATE_ACCOUNT_TX_SIZE)
    }

    // -------------------- Bandwidth global state -----------------------

    pub fn total_net_weight(&self) -> i64 {
        self.get_long(keys::TOTAL_NET_WEIGHT).unwrap_or(0)
    }
    pub fn save_total_net_weight(&self, v: i64) {
        self.put_long(keys::TOTAL_NET_WEIGHT, v);
    }
    /// Bump (or shrink) the chain-wide net weight by `delta`. Called
    /// from the freeze/unfreeze actuators. Mirrors java-tron's
    /// `DynamicPropertiesStore.addTotalNetWeight(long amount)`: a zero delta
    /// is a no-op, the sum uses `wrapping_add` to match java's plain `long +=`
    /// (which wraps on i64 overflow rather than throwing — exact parity at the
    /// in-practice-impossible overflow boundary, where saturating would have
    /// diverged to `i64::MAX` while java wraps negative, M-9), and under
    /// `allowNewReward` the result is floored at 0. The other clamped
    /// `add_total_*` accumulators below do the same. The VM staking path uses
    /// the `*_unclamped` variants, which omit the floor (see those methods).
    pub fn add_total_net_weight(&self, delta: i64) {
        if delta == 0 {
            return;
        }
        let mut next = self.total_net_weight().wrapping_add(delta);
        if self.allow_new_reward() {
            next = next.max(0);
        }
        self.save_total_net_weight(next);
    }

    /// Unclamped net-weight bump for the in-VM staking opcodes and their
    /// revert-unwind. java's VM `RepositoryImpl.addTotalNetWeight` does NOT
    /// apply the actuator-side `allowNewReward` `max(0, ..)` floor, so the
    /// opcode write and the journal entry that undoes it must use this plain
    /// wrapping form to net to exactly zero on revert.
    pub fn add_total_net_weight_unclamped(&self, delta: i64) {
        let cur = self.total_net_weight();
        self.save_total_net_weight(cur.wrapping_add(delta));
    }

    /// Chain-wide TRON_POWER (voting) frozen weight. Mirrors java-tron's
    /// `addTotalTronPowerWeight` — bumped by FreezeBalanceV2/UnfreezeBalanceV2
    /// for `resource = TRON_POWER`. (TRON_POWER can't be delegated, so the
    /// basis is just the account's TRON_POWER frozen-V2 sum.)
    pub fn total_tron_power_weight(&self) -> i64 {
        self.get_long(keys::TOTAL_TRON_POWER_WEIGHT).unwrap_or(0)
    }
    pub fn save_total_tron_power_weight(&self, v: i64) {
        self.put_long(keys::TOTAL_TRON_POWER_WEIGHT, v);
    }
    pub fn add_total_tron_power_weight(&self, delta: i64) {
        if delta == 0 {
            return;
        }
        let mut next = self.total_tron_power_weight().wrapping_add(delta);
        if self.allow_new_reward() {
            next = next.max(0);
        }
        self.save_total_tron_power_weight(next);
    }

    /// Unclamped TRON_POWER-weight bump for the in-VM staking path (see
    /// [`Self::add_total_net_weight_unclamped`]).
    pub fn add_total_tron_power_weight_unclamped(&self, delta: i64) {
        let cur = self.total_tron_power_weight();
        self.save_total_tron_power_weight(cur.wrapping_add(delta));
    }

    /// `TOTAL_NET_LIMIT` — global per-block byte cap distributed across
    /// frozen-bandwidth holders. Defaults to `43_200_000_000`
    /// (java-tron's `init()` seed).
    pub fn total_net_limit(&self) -> i64 {
        self.get_long(keys::TOTAL_NET_LIMIT).unwrap_or(Self::DEFAULT_TOTAL_NET_LIMIT)
    }
    pub fn save_total_net_limit(&self, v: i64) {
        self.put_long(keys::TOTAL_NET_LIMIT, v);
    }

    pub fn public_net_usage(&self) -> i64 {
        self.get_long(keys::PUBLIC_NET_USAGE).unwrap_or(0)
    }
    pub fn save_public_net_usage(&self, v: i64) {
        self.put_long(keys::PUBLIC_NET_USAGE, v);
    }

    pub fn public_net_limit(&self) -> i64 {
        self.get_long(keys::PUBLIC_NET_LIMIT).unwrap_or(Self::DEFAULT_PUBLIC_NET_LIMIT)
    }
    pub fn save_public_net_limit(&self, v: i64) {
        self.put_long(keys::PUBLIC_NET_LIMIT, v);
    }

    pub fn public_net_time(&self) -> i64 {
        self.get_long(keys::PUBLIC_NET_TIME).unwrap_or(0)
    }
    pub fn save_public_net_time(&self, v: i64) {
        self.put_long(keys::PUBLIC_NET_TIME, v);
    }

    // -------------------- Energy global / adaptive state ---------------

    pub fn total_energy_limit(&self) -> i64 {
        self.get_long(keys::TOTAL_ENERGY_LIMIT).unwrap_or(0)
    }
    pub fn save_total_energy_limit(&self, v: i64) {
        self.put_long(keys::TOTAL_ENERGY_LIMIT, v);
    }

    /// `TOTAL_ENERGY_CURRENT_LIMIT` — the *adaptive* cap. Falls back to
    /// `TOTAL_ENERGY_LIMIT` when the key is unset (matches java-tron's
    /// `init()`: `saveTotalEnergyCurrentLimit(getTotalEnergyLimit())`).
    pub fn total_energy_current_limit(&self) -> i64 {
        self.get_long(keys::TOTAL_ENERGY_CURRENT_LIMIT)
            .unwrap_or_else(|| self.total_energy_limit())
    }
    pub fn save_total_energy_current_limit(&self, v: i64) {
        self.put_long(keys::TOTAL_ENERGY_CURRENT_LIMIT, v);
    }

    pub fn total_energy_target_limit(&self) -> i64 {
        self.get_long(keys::TOTAL_ENERGY_TARGET_LIMIT)
            .unwrap_or_else(|| self.total_energy_limit() / 14_400)
    }
    pub fn save_total_energy_target_limit(&self, v: i64) {
        self.put_long(keys::TOTAL_ENERGY_TARGET_LIMIT, v);
    }

    pub fn total_energy_average_usage(&self) -> i64 {
        self.get_long(keys::TOTAL_ENERGY_AVERAGE_USAGE).unwrap_or(0)
    }
    pub fn save_total_energy_average_usage(&self, v: i64) {
        self.put_long(keys::TOTAL_ENERGY_AVERAGE_USAGE, v);
    }

    pub fn total_energy_average_time(&self) -> i64 {
        self.get_long(keys::TOTAL_ENERGY_AVERAGE_TIME).unwrap_or(0)
    }
    pub fn save_total_energy_average_time(&self, v: i64) {
        self.put_long(keys::TOTAL_ENERGY_AVERAGE_TIME, v);
    }

    pub fn total_energy_weight(&self) -> i64 {
        self.get_long(keys::TOTAL_ENERGY_WEIGHT).unwrap_or(0)
    }
    pub fn save_total_energy_weight(&self, v: i64) {
        self.put_long(keys::TOTAL_ENERGY_WEIGHT, v);
    }
    /// Bump (or shrink) the chain-wide energy weight by `delta`.
    /// Mirrors `DynamicPropertiesStore.addTotalEnergyWeight`: zero-delta no-op,
    /// `wrapping_add`, and an `allowNewReward` floor at 0.
    pub fn add_total_energy_weight(&self, delta: i64) {
        let cur = self.total_energy_weight();
        if delta != 0 && std::env::var("TRON_WTRACE").is_ok() {
            eprintln!("WTRACE_STORE add_total_energy_weight delta={} old={} new={}", delta, cur, cur.wrapping_add(delta));
        }
        if delta == 0 {
            return;
        }
        let mut next = cur.wrapping_add(delta);
        if self.allow_new_reward() {
            next = next.max(0);
        }
        self.save_total_energy_weight(next);
    }

    /// Unclamped energy-weight bump for the in-VM staking path (see
    /// [`Self::add_total_net_weight_unclamped`]).
    pub fn add_total_energy_weight_unclamped(&self, delta: i64) {
        let cur = self.total_energy_weight();
        self.save_total_energy_weight(cur.wrapping_add(delta));
    }

    pub fn block_energy_usage(&self) -> i64 {
        self.get_long(keys::BLOCK_ENERGY_USAGE).unwrap_or(0)
    }
    pub fn save_block_energy_usage(&self, v: i64) {
        self.put_long(keys::BLOCK_ENERGY_USAGE, v);
    }

    pub fn adaptive_resource_limit_multiplier(&self) -> i64 {
        self.get_long(keys::ADAPTIVE_RESOURCE_LIMIT_MULTIPLIER)
            .unwrap_or(Self::DEFAULT_ADAPTIVE_RESOURCE_LIMIT_MULTIPLIER)
    }
    pub fn save_adaptive_resource_limit_multiplier(&self, v: i64) {
        self.put_long(keys::ADAPTIVE_RESOURCE_LIMIT_MULTIPLIER, v);
    }

    pub fn adaptive_resource_limit_target_ratio(&self) -> i64 {
        self.get_long(keys::ADAPTIVE_RESOURCE_LIMIT_TARGET_RATIO)
            .unwrap_or(Self::DEFAULT_ADAPTIVE_RESOURCE_LIMIT_TARGET_RATIO)
    }

    // -------------------- Fork-gate readers ----------------------------

    /// `ALLOW_ADAPTIVE_ENERGY` is `0` or `1` (java-tron treats `1` as on).
    pub fn allow_adaptive_energy(&self) -> i64 {
        self.get_long(keys::ALLOW_ADAPTIVE_ENERGY).unwrap_or(0)
    }

    pub fn allow_new_reward(&self) -> bool {
        self.get_long(keys::ALLOW_NEW_REWARD).unwrap_or(0) != 0
    }

    pub fn allow_harden_resource_calculation(&self) -> bool {
        self.get_long(keys::ALLOW_HARDEN_RESOURCE_CALCULATION).unwrap_or(0) != 0
    }

    pub fn allow_harden_exchange_calculation(&self) -> bool {
        self.get_long(keys::ALLOW_HARDEN_EXCHANGE_CALCULATION).unwrap_or(0) == 1
    }

    pub fn allow_tvm_prague(&self) -> bool {
        self.get_long(keys::ALLOW_TVM_PRAGUE).unwrap_or(0) == 1
    }

    pub fn allow_tvm_osaka(&self) -> bool {
        self.get_long(keys::ALLOW_TVM_OSAKA).unwrap_or(0) == 1
    }

    pub fn allow_optimize_tvm_storage(&self) -> bool {
        self.get_long(keys::ALLOW_OPTIMIZE_TVM_STORAGE).unwrap_or(0) == 1
    }

    pub fn allow_optimize_tvm_storage_key(&self) -> bool {
        self.get_long(keys::ALLOW_OPTIMIZE_TVM_STORAGE_KEY).unwrap_or(0) == 1
    }

    /// java DynamicPropertiesStore.allowTvmStorageOptimization().
    pub fn allow_tvm_storage_optimization(&self) -> bool {
        self.allow_optimize_tvm_storage() || self.allow_optimize_tvm_storage_key()
    }

    pub fn is_block_hash_history_installed(&self) -> bool {
        self.get_long(keys::BLOCK_HASH_HISTORY_INSTALLED).unwrap_or(0) == 1
    }

    pub fn save_block_hash_history_installed(&self, value: i64) {
        self.put_long(keys::BLOCK_HASH_HISTORY_INSTALLED, value);
    }

    pub fn allow_tvm_freeze(&self) -> i64 {
        self.get_long(keys::ALLOW_TVM_FREEZE).unwrap_or(0)
    }

    pub fn allow_blackhole_optimization(&self) -> i64 {
        self.get_long(keys::ALLOW_BLACKHOLE_OPTIMIZATION).unwrap_or(0)
    }

    /// java-tron `allowStrictMath()` = `getAllowStrictMath() == 1` (proposal
    /// #87). Selects the fdlibm `StrictMath.pow` port over `f64::powf` in the
    /// Bancor exchange curve and the dynamic-energy decay.
    pub fn allow_strict_math(&self) -> bool {
        self.get_long(keys::ALLOW_STRICT_MATH).unwrap_or(0) == 1
    }

    pub fn support_blackhole_optimization(&self) -> bool {
        self.allow_blackhole_optimization() == 1
    }

    /// java-tron `supportVM()` = `getAllowCreationOfContracts() == 1`.
    /// Gates the VM byte-accounting branch in the bandwidth processor
    /// (clear-ret size + `MAX_RESULT_SIZE_IN_TX` padding).
    pub fn support_vm(&self) -> bool {
        self.get_long(keys::ALLOW_CREATION_OF_CONTRACTS) == Some(1)
    }

    /// java-tron `getMultiSignFee()` — initialized to 1 TRX at genesis.
    pub fn multi_sign_fee(&self) -> i64 {
        self.get_long(keys::MULTI_SIGN_FEE).unwrap_or(1_000_000)
    }

    /// java-tron `getMemoFee()` — initialized from node config (0 by
    /// default); set on mainnet by SR proposal #68.
    pub fn memo_fee(&self) -> i64 {
        self.get_long(keys::MEMO_FEE).unwrap_or(0)
    }

    /// Historic `MEMO_FEE` schedule (`unix_ms:fee` pairs, comma-joined).
    /// java's `getMemoFeeHistory` — `init()` seeds `"0:" + memoFee`
    /// (`memoFee` defaults to 0), so an absent key falls back to `"0:0"`.
    pub fn memo_fee_history(&self) -> String {
        self.get_bytes(keys::MEMO_FEE_HISTORY)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| "0:0".to_string())
    }
    /// java's `saveMemoFeeHistory`.
    pub fn save_memo_fee_history(&self, history: &str) {
        self.write_or_panic(keys::MEMO_FEE_HISTORY, history.as_bytes());
    }

    /// java-tron `allowConsensusLogicOptimization()`.
    pub fn allow_consensus_logic_optimization(&self) -> bool {
        self.get_long(keys::CONSENSUS_LOGIC_OPTIMIZATION) == Some(1)
    }

    /// `getUnfreezeDelayDays()` — java-tron returns 0 when unset; the
    /// fork-gate is `> 0`.
    pub fn unfreeze_delay_days(&self) -> i64 {
        self.get_long(keys::UNFREEZE_DELAY_DAYS).unwrap_or(0)
    }
    pub fn save_unfreeze_delay_days(&self, v: i64) {
        self.put_long(keys::UNFREEZE_DELAY_DAYS, v);
    }
    pub fn support_unfreeze_delay(&self) -> bool {
        self.unfreeze_delay_days() > 0
    }

    /// `getAllowCancelAllUnfreezeV2()` — 0 when unset.
    pub fn allow_cancel_all_unfreeze_v2(&self) -> i64 {
        self.get_long(keys::ALLOW_CANCEL_ALL_UNFREEZE_V2).unwrap_or(0)
    }
    pub fn save_allow_cancel_all_unfreeze_v2(&self, v: i64) {
        self.put_long(keys::ALLOW_CANCEL_ALL_UNFREEZE_V2, v);
    }
    /// java-tron `supportAllowCancelAllUnfreezeV2()` — gates the
    /// precision-scaled (V2) per-account usage-window math.
    pub fn support_allow_cancel_all_unfreeze_v2(&self) -> bool {
        self.allow_cancel_all_unfreeze_v2() == 1 && self.unfreeze_delay_days() > 0
    }

    /// java-tron `getHeadSlot()` =
    /// `(latestBlockHeaderTimestamp - genesisBlockTimestamp) /
    /// BLOCK_PRODUCED_INTERVAL`. The slot unit used by the windowed-average
    /// resource math (`latest_consume_time(_for_energy)` are stored in it).
    /// Note this is **not** the block height (genesis ts is 0 on mainnet, so
    /// the slot counts from the unix epoch and far exceeds the height).
    pub fn head_slot(&self) -> i64 {
        const BLOCK_PRODUCED_INTERVAL_MS: i64 = 3_000;
        let ts = self.latest_block_header_timestamp().unwrap_or(0);
        let genesis = self.genesis_block_timestamp().unwrap_or(0);
        (ts - genesis) / BLOCK_PRODUCED_INTERVAL_MS
    }

    /// java's `supportTransactionFeePool()`: the `ALLOW_TRANSACTION_FEE_POOL`
    /// proposal flag is `1`. When on, tx fees flow into the
    /// `TRANSACTION_FEE_POOL` accumulator instead of being burned.
    ///
    /// Mainnet has NEVER activated this flag (it is 0), but every mainnet
    /// database contains the `TRANSACTION_FEE_POOL` balance key — so the
    /// previous check (`key exists`) was always-true on imported state and
    /// silently routed EVERY bandwidth/energy fee into the pool key while
    /// java burned them: `BURN_TRX_AMOUNT` froze at its snapshot value
    /// (~4.6M TRX/day of missed burn accounting) and the pool key grew a
    /// value java doesn't have. Balances were unaffected (the fee left the
    /// payer either way).
    pub fn support_transaction_fee_pool(&self) -> bool {
        self.get_long(keys::ALLOW_TRANSACTION_FEE_POOL).unwrap_or(0) == 1
    }

    pub fn add_transaction_fee_pool(&self, amount: i64) {
        let cur = self.get_long(keys::TRANSACTION_FEE_POOL).unwrap_or(0);
        self.put_long(keys::TRANSACTION_FEE_POOL, cur.wrapping_add(amount));
    }

    /// Historic energy-price schedule (`unix_ms:price` pairs, comma-joined).
    /// java's `getEnergyPriceHistory` — falls back to the
    /// `DEFAULT_ENERGY_PRICE_HISTORY` ("0:100") when the key is absent.
    pub fn energy_price_history(&self) -> String {
        self.get_bytes(keys::ENERGY_PRICE_HISTORY)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| "0:100".to_string())
    }
    pub fn save_energy_price_history(&self, history: &str) {
        self.write_or_panic(keys::ENERGY_PRICE_HISTORY, history.as_bytes());
    }

    /// Historic bandwidth-price schedule. java's
    /// `getBandwidthPriceHistory` — default "0:10"
    /// (`DEFAULT_TRANSACTION_FEE`).
    pub fn bandwidth_price_history(&self) -> String {
        self.get_bytes(keys::BANDWIDTH_PRICE_HISTORY)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_else(|| "0:10".to_string())
    }
    pub fn save_bandwidth_price_history(&self, history: &str) {
        self.write_or_panic(keys::BANDWIDTH_PRICE_HISTORY, history.as_bytes());
    }

    /// Current `TRANSACTION_FEE_POOL` balance (0 when the key is absent).
    pub fn transaction_fee_pool(&self) -> i64 {
        self.get_long(keys::TRANSACTION_FEE_POOL).unwrap_or(0)
    }

    /// Overwrite the `TRANSACTION_FEE_POOL` balance — mirrors
    /// `DynamicPropertiesStore.saveTransactionFeePool`. Used by the
    /// per-block payout to drain the pool after rewarding the producer.
    pub fn save_transaction_fee_pool(&self, amount: i64) {
        self.put_long(keys::TRANSACTION_FEE_POOL, amount);
    }

    // -------------------- Fee accumulators -----------------------------

    pub fn total_transaction_cost(&self) -> i64 {
        self.get_long(keys::TOTAL_TRANSACTION_COST).unwrap_or(0)
    }
    pub fn add_total_transaction_cost(&self, amount: i64) {
        let cur = self.total_transaction_cost();
        self.put_long(keys::TOTAL_TRANSACTION_COST, cur.wrapping_add(amount));
    }

    pub fn burn_trx_amount(&self) -> i64 {
        self.get_long(keys::BURN_TRX_AMOUNT).unwrap_or(0)
    }
    /// Mirrors `DynamicPropertiesStore.burnTrx(amount)`.
    pub fn burn_trx(&self, amount: i64) {
        let cur = self.burn_trx_amount();
        self.put_long(keys::BURN_TRX_AMOUNT, cur.wrapping_add(amount));
    }

    pub fn total_create_account_cost(&self) -> i64 {
        self.get_long(keys::TOTAL_CREATE_ACCOUNT_COST).unwrap_or(0)
    }
    pub fn add_total_create_account_cost(&self, amount: i64) {
        let cur = self.total_create_account_cost();
        self.put_long(keys::TOTAL_CREATE_ACCOUNT_COST, cur.wrapping_add(amount));
    }

    pub fn total_create_witness_cost(&self) -> i64 {
        self.get_long(keys::TOTAL_CREATE_WITNESS_FEE).unwrap_or(0)
    }
    /// Mirrors `DynamicPropertiesStore.addTotalCreateWitnessCost(fee)`.
    pub fn add_total_create_witness_cost(&self, amount: i64) {
        let cur = self.total_create_witness_cost();
        self.put_long(keys::TOTAL_CREATE_WITNESS_FEE, cur.wrapping_add(amount));
    }
}

/// Permissive long parser matching java-tron's `ByteArray.toLong`:
/// interprets any non-empty byte slice as a big-endian unsigned integer,
/// then truncates to the low 64 bits. Empty input returns 0.
fn parse_long_permissive(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    // Take the trailing up-to-8 bytes (big-endian). For shorter inputs,
    // left-pad with zero. This is what
    //   new BigInteger(1, bytes).longValue()
    // does: parses as unsigned, then returns the low 64 bits as a signed
    // long (which is identical to a zero-padded big-endian u64 view for
    // any input <= 8 bytes long, and silently drops the high bits for
    // longer inputs).
    let len = bytes.len();
    let mut buf = [0u8; 8];
    if len >= 8 {
        buf.copy_from_slice(&bytes[len - 8..]);
    } else {
        buf[8 - len..].copy_from_slice(bytes);
    }
    i64::from_be_bytes(buf)
}

#[cfg(test)]
mod schema_version_tests {
    use super::*;
    use crate::MemBackend;
    use std::sync::Arc;

    #[test]
    fn java_tron_version_number_does_not_collide_with_schema_stamp() {
        // Regression: a real java-tron snapshot stores its protocol version
        // (e.g. 34) under VERSION_NUMBER. Our schema stamp uses a DISTINCT
        // key, so the gate must NOT read 34 as our version — it stamps its
        // own and opens cleanly, leaving java-tron's value untouched.
        let dp = DynamicPropertiesStore::new(Arc::new(MemBackend::new()) as Arc<dyn KvBackend>);
        dp.put_long(keys::VERSION_NUMBER, 34); // java-tron's value

        assert!(
            dp.check_or_stamp_schema_version().is_ok(),
            "must not read java-tron's VERSION_NUMBER as our schema version"
        );
        assert_eq!(
            dp.schema_version(),
            Some(DynamicPropertiesStore::CURRENT_SCHEMA_VERSION)
        );
        // java-tron's VERSION_NUMBER is left exactly as it was.
        assert_eq!(dp.get_long(keys::VERSION_NUMBER), Some(34));
    }

    #[test]
    fn stamps_fresh_db_then_accepts_match_and_rejects_mismatch() {
        // M-14: schema-version stamp + open-time compatibility gate.
        let dp = DynamicPropertiesStore::new(Arc::new(MemBackend::new()) as Arc<dyn KvBackend>);
        // Fresh DB has no stamp; the check stamps CURRENT and succeeds.
        assert_eq!(dp.schema_version(), None);
        assert!(dp.check_or_stamp_schema_version().is_ok());
        assert_eq!(
            dp.schema_version(),
            Some(DynamicPropertiesStore::CURRENT_SCHEMA_VERSION)
        );
        // Re-opening a DB stamped with the matching version: ok.
        assert!(dp.check_or_stamp_schema_version().is_ok());
        // A DB stamped by an incompatible (future) schema is rejected.
        dp.save_schema_version(DynamicPropertiesStore::CURRENT_SCHEMA_VERSION + 1);
        assert_eq!(
            dp.check_or_stamp_schema_version(),
            Err(DynamicPropertiesStore::CURRENT_SCHEMA_VERSION + 1)
        );
    }
}

#[cfg(test)]
mod head_slot_tests {
    use super::*;
    use crate::MemBackend;
    use std::sync::Arc;

    fn dp() -> DynamicPropertiesStore {
        DynamicPropertiesStore::new(Arc::new(MemBackend::new()) as Arc<dyn KvBackend>)
    }

    /// `head_slot()` is the slot unit fed to every windowed-average resource
    /// decay (`latest_consume_time(_for_energy)` is stored in it). It must equal
    /// java-tron's `ChainBaseManager.getHeadSlot()` /
    /// `EnergyProcessor.getHeadSlot()`:
    /// `(latestBlockHeaderTimestamp - genesisTimestamp) / BLOCK_PRODUCED_INTERVAL`
    /// with `BLOCK_PRODUCED_INTERVAL == 3000` ms.
    #[test]
    fn head_slot_matches_java_formula() {
        let d = dp();
        // Mainnet genesis timestamp is "0" (config.conf `genesis.block.timestamp
        // = "0"`), so the slot counts from the unix epoch.
        d.save_latest_block_header_timestamp(1_700_000_001_999);
        // (1_700_000_001_999 - 0) / 3000, truncating integer division.
        assert_eq!(d.head_slot(), 1_700_000_001_999 / 3_000);
        assert_eq!(d.head_slot(), 566_666_667);
    }

    /// A java mainnet RocksDB snapshot carries NO `GENESIS_BLOCK_TIMESTAMP` key
    /// (that key is tron-goblin-node-internal; java derives genesis from config).
    /// On the snapshot-import path `initialize_genesis` is skipped (the head
    /// pointer already exists), so the key stays absent. `head_slot()` must then
    /// default the genesis to 0 — matching java's mainnet config "0" — NOT to the
    /// head timestamp. A non-zero default here would shrink `(now - lct)` and
    /// under-decay energy usage (drift HIGH) on every account.
    #[test]
    fn head_slot_defaults_genesis_to_zero_when_absent() {
        let d = dp();
        d.save_latest_block_header_timestamp(1_700_000_000_000);
        assert!(d.genesis_block_timestamp().is_none());
        assert_eq!(d.head_slot(), 1_700_000_000_000 / 3_000);
    }

    /// When `GENESIS_BLOCK_TIMESTAMP` IS pinned (fresh genesis init), it is
    /// subtracted before the slot division, exactly like java's
    /// `getGenesisBlock().getTimeStamp()`. Mainnet pins it to 0 (no-op), but the
    /// subtraction itself must be exact for non-zero test genesis chains.
    #[test]
    fn head_slot_subtracts_pinned_genesis() {
        let d = dp();
        d.save_genesis_block_timestamp(3_000);
        d.save_latest_block_header_timestamp(3_000 + 9_000);
        // (12_000 - 3_000) / 3_000 == 3.
        assert_eq!(d.head_slot(), 3);
    }

    /// Truncation must floor toward zero (java `long` division), so the slot does
    /// NOT advance until a full 3000 ms interval has elapsed — a sub-interval
    /// head-time bump leaves the slot (and thus the decay) unchanged.
    #[test]
    fn head_slot_truncates_sub_interval() {
        let d = dp();
        d.save_latest_block_header_timestamp(9_000);
        assert_eq!(d.head_slot(), 3);
        d.save_latest_block_header_timestamp(9_000 + 2_999);
        assert_eq!(d.head_slot(), 3, "sub-interval bump must not advance the slot");
        d.save_latest_block_header_timestamp(9_000 + 3_000);
        assert_eq!(d.head_slot(), 4);
    }
}

#[cfg(test)]
mod weight_accumulator_tests {
    use super::*;
    use crate::MemBackend;
    use std::sync::Arc;

    fn dp() -> DynamicPropertiesStore {
        DynamicPropertiesStore::new(Arc::new(MemBackend::new()) as Arc<dyn KvBackend>)
    }

    /// The actuator-side `add_total_energy_weight` mirrors java's
    /// `DynamicPropertiesStore.addTotalEnergyWeight`: a zero delta is a no-op,
    /// and under `allowNewReward` the running total is floored at 0 so an
    /// over-large unfreeze can never drive the chain-wide weight negative.
    #[test]
    fn actuator_weight_add_floors_at_zero_under_new_reward() {
        let d = dp();
        d.put_long(keys::ALLOW_NEW_REWARD, 1);
        d.save_total_energy_weight(100);
        // A debit larger than the stored weight clamps to 0, not negative.
        d.add_total_energy_weight(-250);
        assert_eq!(d.total_energy_weight(), 0);
        // A zero delta is a no-op.
        d.save_total_energy_weight(42);
        d.add_total_energy_weight(0);
        assert_eq!(d.total_energy_weight(), 42);
        // A normal credit accumulates.
        d.add_total_energy_weight(8);
        assert_eq!(d.total_energy_weight(), 50);
    }

    /// With `allowNewReward` off the floor is not applied — java added the
    /// `max(0, ..)` clamp alongside the new-reward algorithm, not before it.
    #[test]
    fn actuator_weight_add_unclamped_before_new_reward() {
        let d = dp();
        // ALLOW_NEW_REWARD unset (0).
        d.save_total_net_weight(100);
        d.add_total_net_weight(-250);
        assert_eq!(d.total_net_weight(), -150);
    }

    /// The VM-path `*_unclamped` variants mirror java's
    /// `RepositoryImpl.addTotal*Weight`: a plain wrapping add with no
    /// `allowNewReward` floor, so an in-frame opcode write and the journal
    /// entry that reverses it net to exactly zero even when the floor is on.
    #[test]
    fn vm_weight_add_unclamped_even_under_new_reward() {
        let d = dp();
        d.put_long(keys::ALLOW_NEW_REWARD, 1);
        d.save_total_energy_weight(100);
        // Unclamped path goes negative (no floor) ...
        d.add_total_energy_weight_unclamped(-250);
        assert_eq!(d.total_energy_weight(), -150);
        // ... and a reverting +250 restores the exact original value.
        d.add_total_energy_weight_unclamped(250);
        assert_eq!(d.total_energy_weight(), 100);
    }
}

#[cfg(test)]
mod adaptive_default_tests {
    use super::*;
    use crate::MemBackend;
    use std::sync::Arc;

    fn dp() -> DynamicPropertiesStore {
        DynamicPropertiesStore::new(Arc::new(MemBackend::new()) as Arc<dyn KvBackend>)
    }

    /// On an empty properties directory the adaptive target ratio falls back to
    /// java-tron's `init()` seed `14400` (`DynamicPropertiesStore.init` line
    /// 449, `24 * 60 * 10`), not the prior literal `10`. Every real database
    /// carries an explicit value, so this default is reached only on a fresh
    /// node — but it must match java's seed for fresh-genesis fidelity.
    #[test]
    fn adaptive_target_ratio_default_matches_java_init_seed() {
        let d = dp();
        assert!(
            d.get_long(keys::ADAPTIVE_RESOURCE_LIMIT_TARGET_RATIO).is_none(),
            "fresh DB has no explicit ratio"
        );
        assert_eq!(d.adaptive_resource_limit_target_ratio(), 14_400);
        // An explicit value still overrides the default.
        d.put_long(keys::ADAPTIVE_RESOURCE_LIMIT_TARGET_RATIO, 2_880);
        assert_eq!(d.adaptive_resource_limit_target_ratio(), 2_880);
    }

    /// The MEMO_FEE history defaults to java's init seed `"0:0"`
    /// (`init()` line 927, `"0:" + memoFee` with `memoFee == 0`).
    #[test]
    fn memo_fee_history_default_matches_java_init_seed() {
        let d = dp();
        assert_eq!(d.memo_fee_history(), "0:0");
        d.save_memo_fee_history("0:0,1700000000000:1000000");
        assert_eq!(d.memo_fee_history(), "0:0,1700000000000:1000000");
    }
}

#[cfg(test)]
mod filled_slots_tests {
    use super::*;
    use crate::MemBackend;
    use std::sync::Arc;

    fn dp() -> DynamicPropertiesStore {
        DynamicPropertiesStore::new(Arc::new(MemBackend::new()) as Arc<dyn KvBackend>)
    }

    /// The ring as java-tron keeps it: one ASCII digit per slot, the index
    /// as a 4-byte big-endian int, empty slots written before the block's.
    #[test]
    fn ring_records_missed_slots_then_the_block_and_wraps() {
        let dp = dp();
        dp.put_bytes(b"BLOCK_FILLED_SLOTS", &[b'1'; 128]);
        dp.put_bytes(b"BLOCK_FILLED_SLOTS_INDEX", &126i32.to_be_bytes());

        dp.apply_block_filled_slots(0);
        assert_eq!(dp.get_bytes(b"BLOCK_FILLED_SLOTS").unwrap(), vec![b'1'; 128]);
        assert_eq!(dp.get_bytes(b"BLOCK_FILLED_SLOTS_INDEX").unwrap(), 127i32.to_be_bytes());

        // Two missed slots (127 and, after the wrap, 0), then the block at 1.
        dp.apply_block_filled_slots(2);
        let slots = dp.get_bytes(b"BLOCK_FILLED_SLOTS").unwrap();
        assert_eq!((slots[127], slots[0], slots[1], slots[2]), (b'0', b'0', b'1', b'1'));
        assert_eq!(dp.get_bytes(b"BLOCK_FILLED_SLOTS_INDEX").unwrap(), 2i32.to_be_bytes());

        // A gap longer than the ring empties it and lands where java's
        // slot-by-slot walk would.
        dp.apply_block_filled_slots(128 + 5);
        let slots = dp.get_bytes(b"BLOCK_FILLED_SLOTS").unwrap();
        assert_eq!(slots.iter().filter(|s| **s == b'1').count(), 1);
        assert_eq!(slots[7], b'1');
        assert_eq!(dp.get_bytes(b"BLOCK_FILLED_SLOTS_INDEX").unwrap(), 8i32.to_be_bytes());
    }

    #[test]
    fn store_without_the_ring_is_left_alone() {
        let dp = dp();
        dp.apply_block_filled_slots(3);
        assert!(dp.get_bytes(b"BLOCK_FILLED_SLOTS").is_none());
        assert!(dp.get_bytes(b"BLOCK_FILLED_SLOTS_INDEX").is_none());
    }
}
