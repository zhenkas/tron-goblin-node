//! End-to-end test for `execute_create` — deploying a smart contract
//! through the CreateSmartContract path.

use std::sync::Arc;

use tron_chainbase::{
    AccountStore, CodeStore, ContractStateStore, DelegatedResourceStore, DelegationStore,
    DynamicPropertiesStore, KvBackend, MemBackend, StorageRowStore, WitnessStore,
};
use tron_crypto::address::Address;
use tron_proto::{smart_contract::Abi, Account, CreateSmartContract, SmartContract};
use tron_tvm::execute::{execute_create, VmBlockEnv, VmOutcome, VmStores};

fn mem() -> Arc<dyn KvBackend> {
    Arc::new(MemBackend::new())
}

fn fresh_stores() -> VmStores {
    let dynamic_properties = Arc::new(DynamicPropertiesStore::new(mem()));
    // Default to the post-ALLOW_TVM_CONSTANTINOPLE (#26) mainnet era so a deploy
    // stores the init-code RETURN value as its code. Pre-#26, java derives the
    // stored code via the `ProgramPrecompile.getCode` heuristic instead (a
    // 32-byte zero word for a typical constructor) — that path is exercised by
    // the dedicated pre-Constantinople deploy test.
    dynamic_properties.put_long(b"ALLOW_TVM_CONSTANTINOPLE", 1);
    VmStores {
        accounts: Arc::new(AccountStore::new(mem())),
        code: Arc::new(CodeStore::new(mem())),
        storage: Arc::new(StorageRowStore::new(mem())),
        witnesses: Arc::new(WitnessStore::new(mem())),
        contract_state: Arc::new(ContractStateStore::new(mem())),
        dynamic_properties,
        delegated_resources: Arc::new(DelegatedResourceStore::new(mem())),
        delegated_resource_account_index: None,
        delegation: Arc::new(DelegationStore::new(mem())),
        block_index: None,
        contracts: None,
        votes: None,
        reward_vi: None,
        abi: None,
    }
}

/// Like [`fresh_stores`] but with the `ContractStore` + `AbiStore` attached, so
/// deploy paths persist `SmartContract` rows.
fn fresh_stores_with_contracts() -> VmStores {
    let mut s = fresh_stores();
    s.contracts = Some(Arc::new(tron_chainbase::ContractStore::new(mem())));
    s.abi = Some(Arc::new(tron_chainbase::AbiStore::new(mem())));
    s
}

/// java-tron CREATE2 address: `0x41 || sha3omit12(0x41 ++ caller20 ++ salt32 ++ keccak(init))`.
fn tron_create2(caller21: &[u8; 21], salt: [u8; 32], init_code: &[u8]) -> [u8; 21] {
    let mut buf = Vec::new();
    buf.push(0x41u8);
    buf.extend_from_slice(&caller21[1..]); // 20-byte EVM half
    buf.extend_from_slice(&salt);
    buf.extend_from_slice(&tron_crypto::hash::keccak256(init_code));
    let h = tron_crypto::hash::keccak256(&buf);
    let mut out = [0u8; 21];
    out[0] = 0x41;
    out[1..].copy_from_slice(&h[12..]);
    out
}

#[test]
fn execute_create_deploys_contract_at_tron_derived_address() {
    let stores = fresh_stores();

    // Owner: a known address with TRX balance.
    let mut owner_bytes = [0u8; 21];
    owner_bytes[0] = 0x41;
    owner_bytes[1..].fill(0xa0);
    let owner = Address::from_raw(owner_bytes);
    stores.accounts.put(
        &owner,
        &Account {
            address: owner.as_bytes().to_vec(),
            balance: 1_000_000_000,
            ..Default::default()
        },
    ).unwrap();

    // Init code returns a runtime code of `[0x60, 0x00, 0x60, 0x00, 0xf3]`
    // (PUSH1 0, PUSH1 0, RETURN — a trivial valid runtime).
    //
    // Init code (puts runtime in memory then RETURNs it):
    //   PUSH5 0x6000600060f3  (placeholder for 5-byte target -- can't push 5 directly so use 32-byte right-padded)
    //
    // Simpler approach: have init code MSTORE the 5-byte runtime and RETURN
    // those 5 bytes.
    //
    // Bytecode:
    //   PUSH5 0x6000600060f3 — actually opcode 0x64 is PUSH5
    //   PUSH1 0x1b   - shift left 27 bytes (=216 bit) — actually we'll just
    //                  use MSTORE with the value right-aligned
    //
    // Cleanest path: load the 5 bytes via PUSH32, MSTORE at offset 0, then
    // RETURN (offset=27, len=5).
    //
    //   PUSH32 0x000...006000600060f3 (the 5 runtime bytes in the low 5 of a word)
    //   PUSH1 0x00         <- memory offset
    //   MSTORE             <- mem[0..32] = the padded value
    //   PUSH1 0x05         <- length 5
    //   PUSH1 0x1b         <- offset 27 (= 32 - 5; runtime is right-aligned)
    //   RETURN
    let runtime = vec![0x60u8, 0x00, 0x60, 0x00, 0xf3];

    let mut padded = [0u8; 32];
    padded[27..].copy_from_slice(&runtime);
    let mut init_code = vec![0x7fu8]; // PUSH32
    init_code.extend_from_slice(&padded);
    init_code.extend_from_slice(&[
        0x60, 0x00, // PUSH1 0
        0x52, // MSTORE
        0x60, 0x05, // PUSH1 5
        0x60, 0x1b, // PUSH1 27
        0xf3, // RETURN
    ]);

    let create = CreateSmartContract {
        owner_address: owner_bytes.to_vec(),
        new_contract: Some(SmartContract {
            origin_address: owner_bytes.to_vec(),
            contract_address: vec![],
            abi: Some(Abi::default()),
            bytecode: init_code.clone(),
            call_value: 0,
            consume_user_resource_percent: 100,
            name: "Trivial".into(),
            origin_energy_limit: 1_000_000,
            code_hash: vec![],
            trx_hash: vec![],
            version: 1,
        }),
        call_token_value: 0,
        token_id: 0,
    };

    let tx_id = [0xab; 32];
    let outcome = execute_create(
        &stores,
        VmBlockEnv {
            block_number: 1,
            block_timestamp_ms: 1_700_000_000_000, ..Default::default()
        },
        &create,
        &tx_id,
        500_000,
    );

    let (contract_addr_bytes, _energy_used) = match outcome {
        VmOutcome::Success {
            return_data,
            energy_used,
            ..
        } => (return_data, energy_used),
        other => panic!("expected Success, got {other:?}"),
    };
    assert_eq!(contract_addr_bytes.len(), 21);
    assert_eq!(contract_addr_bytes[0], 0x41);

    // Verify the derived address matches the TRON formula:
    // 0x41 || sha3omit12(tx_id || owner)[12..] (java-tron
    // WalletUtil.generateContractAddress: tx id FIRST, then the 21-byte owner).
    let mut hash_input = Vec::new();
    hash_input.extend_from_slice(&tx_id);
    hash_input.extend_from_slice(&owner_bytes);
    let h = tron_crypto::hash::keccak256(&hash_input);
    let mut expected_addr = [0u8; 21];
    expected_addr[0] = 0x41;
    expected_addr[1..].copy_from_slice(&h[12..]);
    assert_eq!(contract_addr_bytes, expected_addr.to_vec());
    // And it must match the shared derivation helper.
    assert_eq!(
        contract_addr_bytes,
        tron_tvm::execute::derive_top_level_contract_address(&tx_id, &owner_bytes).to_vec()
    );

    // Verify the deployed runtime code is stored on the Account.
    let contract_addr = Address::from_raw(expected_addr);
    let acct = stores
        .accounts
        .get(&contract_addr)
        .unwrap()
        .expect("contract account missing after deploy");
    // The account row carries neither the code nor its hash (java keeps the
    // code in the code store and the hash on the contract row).
    assert!(acct.code.is_empty() && acct.code_hash.is_empty());

    // CodeStore must contain the runtime code keyed by ADDRESS (java-tron's
    // `saveCode(address, ...)` layout), not by code_hash.
    let stored_code = stores.code.get(contract_addr.as_bytes()).unwrap().unwrap();
    assert_eq!(
        stored_code, runtime,
        "deployed runtime bytecode mismatch (expected the 5-byte PUSH1 0 PUSH1 0 RETURN)"
    );
}

#[test]
fn execute_create_contract_row_carries_keccak_code_hash() {
    // java `RepositoryImpl.saveCode` (RepositoryImpl.java:625-633, reached from
    // VMActuator after init code returns; ALLOW_TVM_CONSTANTINOPLE ON on
    // mainnet) eagerly sets the contract row's
    // `code_hash = Hash.sha3(code)` = keccak256(runtime_code).
    let stores = fresh_stores_with_contracts();

    let mut owner_bytes = [0u8; 21];
    owner_bytes[0] = 0x41;
    owner_bytes[1..].fill(0xa0);
    let owner = Address::from_raw(owner_bytes);
    stores
        .accounts
        .put(
            &owner,
            &Account {
                address: owner.as_bytes().to_vec(),
                balance: 1_000_000_000,
                ..Default::default()
            },
        )
        .unwrap();

    // Init code that returns the 5-byte runtime `PUSH1 0 PUSH1 0 RETURN`.
    let runtime = vec![0x60u8, 0x00, 0x60, 0x00, 0xf3];
    let mut padded = [0u8; 32];
    padded[27..].copy_from_slice(&runtime);
    let mut init_code = vec![0x7fu8]; // PUSH32
    init_code.extend_from_slice(&padded);
    init_code.extend_from_slice(&[
        0x60, 0x00, // PUSH1 0
        0x52, // MSTORE
        0x60, 0x05, // PUSH1 5
        0x60, 0x1b, // PUSH1 27
        0xf3, // RETURN
    ]);

    let create = CreateSmartContract {
        owner_address: owner_bytes.to_vec(),
        new_contract: Some(SmartContract {
            origin_address: owner_bytes.to_vec(),
            contract_address: vec![],
            abi: Some(Abi::default()),
            bytecode: init_code,
            call_value: 0,
            consume_user_resource_percent: 100,
            name: "Trivial".into(),
            origin_energy_limit: 1_000_000,
            code_hash: vec![],
            trx_hash: vec![],
            version: 1,
        }),
        call_token_value: 0,
        token_id: 0,
    };

    let tx_id = [0xab; 32];
    let outcome = execute_create(
        &stores,
        VmBlockEnv { block_number: 1, block_timestamp_ms: 1_700_000_000_000, ..Default::default()},
        &create,
        &tx_id,
        500_000,
    );
    let addr_bytes = match outcome {
        VmOutcome::Success { return_data, .. } => return_data,
        other => panic!("expected Success, got {other:?}"),
    };
    let mut a = [0u8; 21];
    a.copy_from_slice(&addr_bytes);
    let contract_addr = Address::from_raw(a);

    let row = stores
        .contracts
        .as_ref()
        .unwrap()
        .get(&contract_addr)
        .unwrap()
        .expect("SmartContract row missing after deploy");
    let expected = tron_crypto::hash::keccak256(&runtime);
    assert_eq!(
        row.code_hash,
        expected.as_slice(),
        "deployed contract row must carry keccak256(runtime_code)"
    );
}

/// Deploy a contract returning the 1-byte runtime [0x00]; `abi` as sent.
fn deploy_trivial(stores: &VmStores, abi: Option<Abi>) -> ([u8; 21], [u8; 21]) {
    let mut owner_bytes = [0u8; 21];
    owner_bytes[0] = 0x41;
    owner_bytes[1..].fill(0xb0);
    let owner = Address::from_raw(owner_bytes);
    stores
        .accounts
        .put(
            &owner,
            &Account {
                address: owner.as_bytes().to_vec(),
                balance: 1_000_000_000,
                ..Default::default()
            },
        )
        .unwrap();

    // Init code returning a trivial 1-byte runtime [0x00] (STOP).
    let mut padded = [0u8; 32];
    padded[31] = 0x00;
    let mut init_code = vec![0x7fu8]; // PUSH32
    init_code.extend_from_slice(&padded);
    init_code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x01, 0x60, 0x1f, 0xf3]);

    let create = CreateSmartContract {
        owner_address: owner_bytes.to_vec(),
        new_contract: Some(SmartContract {
            origin_address: owner_bytes.to_vec(),
            contract_address: vec![],
            abi,
            bytecode: init_code,
            call_value: 0,
            consume_user_resource_percent: 100,
            name: "T".into(),
            origin_energy_limit: 1_000_000,
            code_hash: vec![],
            trx_hash: vec![],
            version: 1,
        }),
        call_token_value: 0,
        token_id: 0,
    };
    let outcome = execute_create(
        stores,
        VmBlockEnv { block_number: 2, block_timestamp_ms: 9_999_999, ..Default::default()},
        &create,
        &[0xee; 32],
        500_000,
    );
    let addr = match outcome {
        VmOutcome::Success { return_data, .. } => return_data,
        other => panic!("expected Success, got {other:?}"),
    };
    let mut a = [0u8; 21];
    a.copy_from_slice(&addr);
    (owner_bytes, a)
}

#[test]
fn execute_create_account_row_is_type_name_address_only() {
    // java `VMActuator.create`: `createAccount(contractAddress,
    // newSmartContract.getName(), Contract)` — the account is built from
    // type, name and address. It gets no create_time (unlike a normal account
    // the VM creates), and the code and its hash are not on the account row:
    // the code store and the `SmartContract` row hold them.
    let stores = fresh_stores_with_contracts();
    stores.dynamic_properties.save_latest_block_header_timestamp(1_700_000_222_000);
    let (_owner, a) = deploy_trivial(&stores, Some(Abi::default()));
    let acct = stores
        .accounts
        .get(&Address::from_raw(a))
        .unwrap()
        .expect("contract account");
    assert_eq!(
        acct,
        Account {
            address: a.to_vec(),
            r#type: tron_proto::AccountType::Contract as i32,
            account_name: b"T".to_vec(),
            ..Default::default()
        }
    );
    assert_eq!(stores.code.get(&a).unwrap(), Some(vec![0x00]));
}

#[test]
fn execute_create_without_abi_still_writes_an_abi_row() {
    // java `RepositoryImpl.commitContractCache`: `if (!abiStore.has(key))
    // abiStore.put(key, new AbiCapsule(contractCapsule))` — no ABI in the
    // deploy means an EMPTY row, not a missing one.
    let stores = fresh_stores_with_contracts();
    let (_owner, a) = deploy_trivial(&stores, None);
    let abi = stores.abi.as_ref().unwrap();
    assert!(abi.contains(&Address::from_raw(a)).unwrap());
    assert_eq!(abi.get(&Address::from_raw(a)).unwrap(), Some(Abi::default()));
}

#[test]
fn execute_create_rejects_eip3541_ef_runtime_when_london_active() {
    // EIP-3541 (allowTvmLondon): a top-level deploy whose returned runtime code
    // begins with 0xEF must FAIL (java throws InvalidCodeException), not deploy.
    let stores = fresh_stores();
    stores.dynamic_properties.put_long(b"ALLOW_TVM_LONDON", 1);

    let mut owner_bytes = [0u8; 21];
    owner_bytes[0] = 0x41;
    owner_bytes[1..].fill(0xa0);
    let owner = Address::from_raw(owner_bytes);
    stores
        .accounts
        .put(
            &owner,
            &Account {
                address: owner.as_bytes().to_vec(),
                balance: 1_000_000_000,
                ..Default::default()
            },
        )
        .unwrap();

    // Init code that RETURNs a 1-byte runtime `[0xEF]` (right-aligned in a
    // PUSH32 word, returned from offset 31, length 1).
    let mut padded = [0u8; 32];
    padded[31] = 0xEF;
    let mut init_code = vec![0x7fu8]; // PUSH32
    init_code.extend_from_slice(&padded);
    init_code.extend_from_slice(&[
        0x60, 0x00, // PUSH1 0
        0x52, // MSTORE
        0x60, 0x01, // PUSH1 1
        0x60, 0x1f, // PUSH1 31
        0xf3, // RETURN
    ]);

    let create = CreateSmartContract {
        owner_address: owner_bytes.to_vec(),
        new_contract: Some(SmartContract {
            origin_address: owner_bytes.to_vec(),
            contract_address: vec![],
            abi: Some(Abi::default()),
            bytecode: init_code,
            call_value: 0,
            consume_user_resource_percent: 100,
            name: "EfReject".into(),
            origin_energy_limit: 1_000_000,
            code_hash: vec![],
            trx_hash: vec![],
            version: 1,
        }),
        call_token_value: 0,
        token_id: 0,
    };

    let tx_id = [0xcd; 32];
    let outcome = execute_create(
        &stores,
        VmBlockEnv { block_number: 1, block_timestamp_ms: 1_700_000_000_000, ..Default::default()},
        &create,
        &tx_id,
        500_000,
    );
    // The deploy must FAIL (a SUCCESS here would be the tripwire-poisoning
    // flip). The control case (a non-0xEF runtime) deploys as Success in
    // execute_create_deploys_contract_at_tron_derived_address.
    // java VMActuator throws InvalidCodeException → contractResult INVALID_CODE.
    match outcome {
        VmOutcome::Halt { result, .. } => {
            assert_eq!(
                result,
                tron_proto::transaction::result::ContractResult::InvalidCode,
                "EIP-3541 EF-prefixed runtime must record INVALID_CODE"
            );
        }
        other => panic!("expected Halt (EIP-3541 reject), got {other:?}"),
    }
}

#[test]
fn execute_create_cleans_up_on_init_code_revert() {
    let stores = fresh_stores();

    let mut owner_bytes = [0u8; 21];
    owner_bytes[0] = 0x41;
    owner_bytes[1..].fill(0xa1);
    stores.accounts.put(
        &Address::from_raw(owner_bytes),
        &Account {
            address: owner_bytes.to_vec(),
            balance: 1_000_000_000,
            ..Default::default()
        },
    ).unwrap();

    // Init code: PUSH1 0 PUSH1 0 REVERT — reverts immediately.
    let init_code = vec![0x60, 0x00, 0x60, 0x00, 0xfd];

    let create = CreateSmartContract {
        owner_address: owner_bytes.to_vec(),
        new_contract: Some(SmartContract {
            origin_address: owner_bytes.to_vec(),
            bytecode: init_code,
            consume_user_resource_percent: 100,
            origin_energy_limit: 1_000_000,
            version: 1,
            ..Default::default()
        }),
        call_token_value: 0,
        token_id: 0,
    };

    let tx_id = [0xcd; 32];
    let outcome = execute_create(
        &stores,
        VmBlockEnv {
            block_number: 1,
            block_timestamp_ms: 0, ..Default::default()
        },
        &create,
        &tx_id,
        500_000,
    );
    assert!(matches!(outcome, VmOutcome::Revert { .. }), "got {outcome:?}");

    // The pre-installed Account at the derived address must have been
    // cleaned up — no half-deployed contract left behind.
    let mut hash_input = Vec::new();
    hash_input.extend_from_slice(&owner_bytes);
    hash_input.extend_from_slice(&tx_id);
    let h = tron_crypto::hash::keccak256(&hash_input);
    let mut addr = [0u8; 21];
    addr[0] = 0x41;
    addr[1..].copy_from_slice(&h[12..]);
    let absent = stores.accounts.get(&Address::from_raw(addr)).unwrap();
    assert!(
        absent.is_none(),
        "contract account should not persist after init-code revert"
    );
}

#[test]
fn execute_create_halts_when_code_deposit_charge_exceeds_budget() {
    let stores = fresh_stores();

    let mut owner_bytes = [0u8; 21];
    owner_bytes[0] = 0x41;
    owner_bytes[1..].fill(0xa3);
    stores.accounts.put(
        &Address::from_raw(owner_bytes),
        &Account {
            address: owner_bytes.to_vec(),
            balance: 1_000_000_000,
            ..Default::default()
        },
    ).unwrap();

    // Init code that returns a LARGE runtime body — 1000 bytes of 0x00.
    // Code deposit = 1000 × 200 = 200_000 gas. With a tight 30_000 gas
    // budget, this must halt.
    //
    // Construct memory: write 1000 bytes (each MSTORE writes 32 bytes,
    // we need ~32 MSTOREs). For simplicity: PUSH2 0x03e8 (1000),
    // PUSH1 0 RETURN — returns memory from offset 0, length 1000.
    // Memory expands implicitly to 1000 bytes (cost ~negligible).
    let init_code = vec![
        0x61, 0x03, 0xe8, // PUSH2 1000  (size)
        0x60, 0x00, // PUSH1 0  (offset)
        0xf3, // RETURN
    ];

    let create = CreateSmartContract {
        owner_address: owner_bytes.to_vec(),
        new_contract: Some(SmartContract {
            origin_address: owner_bytes.to_vec(),
            bytecode: init_code,
            consume_user_resource_percent: 100,
            origin_energy_limit: 1_000_000,
            version: 1,
            ..Default::default()
        }),
        call_token_value: 0,
        token_id: 0,
    };

    let tx_id = [0xef; 32];
    // 30_000 < 1000 × 200, so deposit cost alone exceeds budget.
    let outcome = execute_create(
        &stores,
        VmBlockEnv {
            block_number: 1,
            block_timestamp_ms: 0, ..Default::default()
        },
        &create,
        &tx_id,
        30_000,
    );
    match outcome {
        VmOutcome::Halt { reason, result, .. } => {
            assert!(
                reason.contains("code-deposit"),
                "expected code-deposit OOG, got: {reason}"
            );
            // java VMActuator's notEnoughSpendEnergy path → OUT_OF_ENERGY.
            assert_eq!(
                result,
                tron_proto::transaction::result::ContractResult::OutOfEnergy,
                "code-deposit shortfall must record OUT_OF_ENERGY"
            );
        }
        other => panic!("expected Halt for code-deposit OOG, got {other:?}"),
    }

    // Account should be cleaned up.
    let mut hi = Vec::new();
    hi.extend_from_slice(&owner_bytes);
    hi.extend_from_slice(&tx_id);
    let h = tron_crypto::hash::keccak256(&hi);
    let mut addr = [0u8; 21];
    addr[0] = 0x41;
    addr[1..].copy_from_slice(&h[12..]);
    assert!(stores.accounts.get(&Address::from_raw(addr)).unwrap().is_none());
}

#[test]
fn top_level_create_writes_contract_row_and_marks_account() {
    let stores = fresh_stores_with_contracts();

    let mut owner_bytes = [0u8; 21];
    owner_bytes[0] = 0x41;
    owner_bytes[1..].fill(0xa2);
    stores
        .accounts
        .put(
            &Address::from_raw(owner_bytes),
            &Account {
                address: owner_bytes.to_vec(),
                balance: 1_000_000_000,
                ..Default::default()
            },
        )
        .unwrap();

    // Init code returns a 1-byte STOP runtime: PUSH1 1, PUSH1 0, RETURN reads
    // mem[0..1] (zero) → runtime [0x00].
    let init_code = vec![0x60, 0x01, 0x60, 0x00, 0xf3];

    let create = CreateSmartContract {
        owner_address: owner_bytes.to_vec(),
        new_contract: Some(SmartContract {
            origin_address: owner_bytes.to_vec(),
            bytecode: init_code,
            consume_user_resource_percent: 75,
            origin_energy_limit: 5_000_000,
            name: b"MyToken".to_vec(),
            abi: Some(Abi::default()),
            ..Default::default()
        }),
        call_token_value: 0,
        token_id: 0,
    };

    let tx_id = [0xee; 32];
    let outcome = execute_create(
        &stores,
        VmBlockEnv {
            block_number: 1,
            block_timestamp_ms: 0, ..Default::default()
        },
        &create,
        &tx_id,
        2_000_000,
    );
    let addr_bytes = match outcome {
        VmOutcome::Success { return_data, .. } => return_data,
        other => panic!("expected Success, got {other:?}"),
    };
    let mut addr = [0u8; 21];
    addr.copy_from_slice(&addr_bytes);
    let contract_addr = Address::from_raw(addr);

    // Account is marked a contract with the DECLARED name.
    let acct = stores.accounts.get(&contract_addr).unwrap().unwrap();
    assert_eq!(acct.r#type, tron_proto::AccountType::Contract as i32);
    assert_eq!(acct.account_name, b"MyToken".to_vec());

    // Contract row persisted with the tx's economic fields and version 0.
    let row = stores
        .contracts
        .as_ref()
        .unwrap()
        .get(&contract_addr)
        .unwrap()
        .expect("contract row missing after top-level deploy");
    assert_eq!(row.consume_user_resource_percent, 75);
    assert_eq!(row.origin_energy_limit, 5_000_000);
    assert_eq!(row.origin_address, owner_bytes.to_vec());
    assert_eq!(row.contract_address, addr.to_vec());
    assert_eq!(row.version, 0);
    assert!(row.abi.is_none(), "ContractStore must strip ABI");
}

/// A factory that CREATE2s one child (runtime = a single 0x00 byte) with
/// salt 0. `prefund` puts an account at the child's address beforehand.
/// Returns the stores, the factory, the child address and the root tx id.
fn run_create2_factory(prefund: Option<Account>) -> (VmStores, [u8; 21], [u8; 21], [u8; 32]) {
    run_create2_factory_around(prefund, |_| Vec::new(), |_| Vec::new(), Account::default())
}

/// [`run_create2_factory`] with factory code before (`prelude`) and after
/// (`epilogue`, entered with the child's address on the stack) the CREATE2;
/// both are given the child's address. `factory_holdings` supplies the
/// factory's balance and TRC-10. The head block is at 1_700_000_000_000 with
/// the mainnet account-creation switches on.
fn run_create2_factory_around(
    prefund: Option<Account>,
    prelude: impl Fn(&[u8; 21]) -> Vec<u8>,
    epilogue: impl Fn(&[u8; 21]) -> Vec<u8>,
    factory_holdings: Account,
) -> (VmStores, [u8; 21], [u8; 21], [u8; 32]) {
    use tron_proto::TriggerSmartContract;
    use tron_tvm::execute::execute_trigger_with_trace_tx_id;

    let stores = fresh_stores_with_contracts();
    // CREATE2 (0xf5) needs the Petersburg spec (ALLOW_TVM_CONSTANTINOPLE).
    // ALLOW_TVM_ISTANBUL (#41) makes a nested CREATE2 derive its address from
    // the executing contract (the standard EVM rule); pre-#41 it derives from
    // the CALLER (covered by the create_inputs `tron_create2_sender` unit test).
    stores
        .dynamic_properties
        .put_long(b"ALLOW_TVM_CONSTANTINOPLE", 1);
    stores
        .dynamic_properties
        .put_long(b"ALLOW_TVM_ISTANBUL", 1);

    // Child init code: PUSH1 1, PUSH1 0, RETURN → returns mem[0..1] = [0x00].
    let child_init: [u8; 5] = [0x60, 0x01, 0x60, 0x00, 0xf3];

    stores.dynamic_properties.put_long(b"ALLOW_MULTI_SIGN", 1);
    stores.dynamic_properties.put_long(b"ALLOW_TVM_SOLIDITY_059", 1);
    stores.dynamic_properties.put_long(b"ALLOW_TVM_TRANSFER_TRC10", 1);
    stores.dynamic_properties.save_latest_block_header_timestamp(1_700_000_000_000);

    let mut factory = [0u8; 21];
    factory[0] = 0x41;
    factory[1..].fill(0xbb);
    let child = tron_create2(&factory, [0u8; 32], &child_init);

    // Factory runtime: the prelude, then MSTORE the 5-byte child init at
    // mem[27..32] and CREATE2(value=0, offset=27, length=5, salt=0), then the
    // epilogue; STOP.
    let mut factory_runtime = prelude(&child);
    factory_runtime.extend_from_slice(&[
        0x64, child_init[0], child_init[1], child_init[2], child_init[3], child_init[4], // PUSH5 child_init
        0x60, 0x00, // PUSH1 0
        0x52, // MSTORE
        0x60, 0x00, // PUSH1 0  (salt)
        0x60, 0x05, // PUSH1 5  (length)
        0x60, 0x1b, // PUSH1 27 (offset)
        0x60, 0x00, // PUSH1 0  (value)
        0xf5, // CREATE2
    ]);
    factory_runtime.extend_from_slice(&epilogue(&child));
    factory_runtime.push(0x00); // STOP

    // Caller (EOA) with balance.
    let mut caller = [0u8; 21];
    caller[0] = 0x41;
    caller[1..].fill(0xa3);
    stores
        .accounts
        .put(
            &Address::from_raw(caller),
            &Account {
                address: caller.to_vec(),
                balance: 1_000_000_000,
                ..Default::default()
            },
        )
        .unwrap();

    // Pre-install the factory as a contract account with its runtime code.
    let factory_addr = Address::from_raw(factory);
    let factory_code_hash = tron_crypto::hash::keccak256(&factory_runtime);
    stores
        .accounts
        .put(
            &factory_addr,
            &Account {
                address: factory.to_vec(),
                code: factory_runtime.clone(),
                code_hash: factory_code_hash.to_vec(),
                r#type: tron_proto::AccountType::Contract as i32,
                ..factory_holdings
            },
        )
        .unwrap();
    stores
        .code
        .put(factory_addr.as_bytes(), &factory_runtime)
        .unwrap();

    if let Some(mut account) = prefund {
        account.address = child.to_vec();
        stores.accounts.put(&Address::from_raw(child), &account).unwrap();
    }

    let trigger = TriggerSmartContract {
        owner_address: caller.to_vec(),
        contract_address: factory.to_vec(),
        call_value: 0,
        data: vec![],
        call_token_value: 0,
        token_id: 0,
    };

    let tx_id = [0x7c; 32];
    let (outcome, _traces, _pen) = execute_trigger_with_trace_tx_id(
        &stores,
        VmBlockEnv {
            block_number: 1,
            block_timestamp_ms: 0, ..Default::default()
        },
        &trigger,
        2_000_000,
        tx_id,
    );
    assert!(matches!(outcome, VmOutcome::Success { .. }), "got {outcome:?}");
    (stores, factory, child, tx_id)
}

#[test]
fn nested_create2_writes_contract_row_and_marks_account() {
    let (stores, factory, child, tx_id) = run_create2_factory(None);

    // The CREATE2 child must exist at the java-tron-derived address.
    let child_addr = Address::from_raw(child);
    let child_acct = stores
        .accounts
        .get(&child_addr)
        .unwrap()
        .expect("CREATE2 child account missing");
    assert_eq!(child_acct.r#type, tron_proto::AccountType::Contract as i32);
    assert_eq!(child_acct.account_name, b"CreatedByContract".to_vec());

    // Contract row: percent 100, origin = factory, trx_hash = root tx id.
    let row = stores
        .contracts
        .as_ref()
        .unwrap()
        .get(&child_addr)
        .unwrap()
        .expect("CREATE2 child contract row missing");
    assert_eq!(row.consume_user_resource_percent, 100);
    assert_eq!(row.origin_address, factory.to_vec());
    assert_eq!(row.trx_hash, tx_id.to_vec());
    assert_eq!(row.contract_address, child.to_vec());
    assert_eq!(row.version, 0);

    // java `saveCode` (Program.java nested CREATE -> RepositoryImpl.saveCode,
    // ALLOW_TVM_CONSTANTINOPLE ON) sets the row's
    // `code_hash = Hash.sha3(code)` = keccak256(runtime_code). The child init
    // `PUSH1 1 PUSH1 0 RETURN` returns mem[0..1] = a single 0x00 byte.
    let child_runtime = stores.code.get(child_addr.as_bytes()).unwrap().expect("child code");
    assert_eq!(child_runtime, vec![0x00], "child runtime code");
    let expected_hash = tron_crypto::hash::keccak256(&child_runtime);
    assert_eq!(
        row.code_hash,
        expected_hash.as_slice(),
        "nested CREATE2 contract row must carry keccak256(runtime_code)"
    );

    // The account row is exactly java's `createAccount(addr,
    // "CreatedByContract", Contract)`: type, name, address. No create_time,
    // and neither the code nor its hash (code store / contract row hold them).
    assert_eq!(
        child_acct,
        Account {
            address: child.to_vec(),
            r#type: tron_proto::AccountType::Contract as i32,
            account_name: b"CreatedByContract".to_vec(),
            ..Default::default()
        }
    );

    // java `commitContractCache` gives every new contract an ABI row; a
    // nested deploy has no ABI, so the row is empty — but present.
    let abi = stores.abi.as_ref().unwrap();
    assert!(abi.contains(&child_addr).unwrap(), "empty ABI row must exist");
    assert_eq!(abi.get(&child_addr).unwrap(), Some(Abi::default()));
}

#[test]
fn nested_create2_onto_an_existing_account_keeps_it_and_clears_acquired_delegation() {
    // java `Program.createContractImpl`, account already there and no
    // contract at the address: `updateAccountType(Contract)` +
    // `clearDelegatedResource()` — the account keeps everything else,
    // including its (empty) name and its create_time.
    let prefunded = Account {
        create_time: 1_650_000_000_000,
        net_usage: 7,
        acquired_delegated_frozen_balance_for_bandwidth: 11,
        acquired_delegated_frozen_v2_balance_for_bandwidth: 12,
        account_resource: Some(tron_proto::account::AccountResource {
            energy_usage: 9,
            acquired_delegated_frozen_balance_for_energy: 13,
            acquired_delegated_frozen_v2_balance_for_energy: 14,
            ..Default::default()
        }),
        ..Default::default()
    };
    let (stores, _factory, child, _tx_id) = run_create2_factory(Some(prefunded));
    let got = stores.accounts.get(&Address::from_raw(child)).unwrap().expect("child account");
    assert_eq!(
        got,
        Account {
            address: child.to_vec(),
            r#type: tron_proto::AccountType::Contract as i32,
            create_time: 1_650_000_000_000,
            net_usage: 7,
            account_resource: Some(tron_proto::account::AccountResource {
                energy_usage: 9,
                ..Default::default()
            }),
            ..Default::default()
        }
    );
}

#[test]
fn nested_create2_onto_an_account_funded_earlier_in_the_same_transaction_keeps_it() {
    // Mainnet block 88148288, tx d4f0f6c4…: 10 TRX go to the future contract
    // address, then the same transaction CREATE2-deploys onto it. In java the
    // transfer made a normal account (`createNormalAccount`: head-block
    // create_time, default permissions) and `createContractImpl` found it
    // there: `updateAccountType(Contract)` + `clearDelegatedResource()`.
    let (stores, _factory, child, _tx_id) = run_create2_factory_around(
        None,
        |child| {
            let mut code = vec![
                0x60, 0x00, // PUSH1 0 (out size)
                0x60, 0x00, // PUSH1 0 (out offset)
                0x60, 0x00, // PUSH1 0 (in size)
                0x60, 0x00, // PUSH1 0 (in offset)
                0x62, 0x98, 0x96, 0x80, // PUSH3 10_000_000 (value)
                0x73, // PUSH20 child
            ];
            code.extend_from_slice(&child[1..]);
            code.extend_from_slice(&[
                0x61, 0xff, 0xff, // PUSH2 gas
                0xf1, // CALL
                0x50, // POP
            ]);
            code
        },
        |_| Vec::new(),
        Account { balance: 50_000_000, ..Default::default() },
    );
    let got = stores.accounts.get(&Address::from_raw(child)).unwrap().expect("child account");
    assert_eq!(got.r#type, tron_proto::AccountType::Contract as i32);
    assert_eq!(got.account_name, b"".to_vec(), "the normal account's (empty) name stays");
    assert_eq!(got.balance, 10_000_000);
    assert_eq!(got.create_time, 1_700_000_000_000, "stamped when the transfer created it");
    assert_eq!(got.owner_permission.as_ref().map(|p| p.id), Some(0));
    assert_eq!(got.active_permission.iter().map(|p| p.id).collect::<Vec<_>>(), vec![2]);
    assert_eq!(
        got.account_resource,
        Some(Default::default()),
        "clearDelegatedResource leaves an empty resource message"
    );
    assert_eq!(stores.code.get(&child).unwrap(), Some(vec![0x00]));
}

#[test]
fn trc10_sent_to_a_contract_created_in_the_same_transaction_leaves_it_created_by_contract() {
    // java's in-flight Repository already holds the new contract as
    // `createAccount(addr, "CreatedByContract", Contract)` when a later
    // CALLTOKEN in the same transaction credits it, so the credit creates
    // nothing: no create_time, no permissions (mainnet accounts
    // 410b6402fdb8… and 419cbad02d92…).
    const TOKEN: &str = "1000001";
    let mut holdings = Account::default();
    holdings.asset_v2.insert(TOKEN.to_string(), 100);
    let (stores, _factory, child, _tx_id) = run_create2_factory_around(
        None,
        |_| Vec::new(),
        |_| {
            vec![
                // stack: child
                0x60, 0x00, // PUSH1 0 (out size)
                0x60, 0x00, // PUSH1 0 (out offset)
                0x60, 0x00, // PUSH1 0 (in size)
                0x60, 0x00, // PUSH1 0 (in offset)
                0x62, 0x0f, 0x42, 0x41, // PUSH3 1_000_001 (token id)
                0x60, 0x05, // PUSH1 5 (token value)
                0x86, // DUP7 (child)
                0x61, 0xff, 0xff, // PUSH2 gas
                0xd0, // CALLTOKEN
                0x50, // POP
            ]
        },
        holdings,
    );
    let got = stores.accounts.get(&Address::from_raw(child)).unwrap().expect("child account");
    let mut held = got.clone();
    tron_chainbase::import_all_asset(&mut held);
    assert_eq!(held.asset_v2.get(TOKEN).copied(), Some(5), "the transfer happened");
    assert_eq!(got.r#type, tron_proto::AccountType::Contract as i32);
    assert_eq!(got.account_name, b"CreatedByContract".to_vec());
    assert_eq!(got.create_time, 0);
    assert_eq!(got.owner_permission, None);
    assert!(got.active_permission.is_empty());
    assert_eq!(got.account_resource, None);
}

#[test]
fn value_sent_to_the_address_of_a_reverted_create2_makes_a_normal_account() {
    // The child's init code reverts, so java never commits the create's
    // deposit; the transfer that follows creates an ordinary account there.
    // Our record of the attempted create must not turn it into a contract.
    use tron_proto::TriggerSmartContract;
    use tron_tvm::execute::execute_trigger_with_trace_tx_id;

    let stores = fresh_stores_with_contracts();
    for key in [&b"ALLOW_TVM_CONSTANTINOPLE"[..], b"ALLOW_TVM_ISTANBUL", b"ALLOW_MULTI_SIGN", b"ALLOW_TVM_SOLIDITY_059"] {
        stores.dynamic_properties.put_long(key, 1);
    }
    stores.dynamic_properties.save_latest_block_header_timestamp(1_700_000_000_000);

    // Child init: PUSH1 0 PUSH1 0 REVERT.
    let child_init: [u8; 5] = [0x60, 0x00, 0x60, 0x00, 0xfd];
    let mut factory = [0u8; 21];
    factory[0] = 0x41;
    factory[1..].fill(0xbc);
    let child = tron_create2(&factory, [0u8; 32], &child_init);

    let mut runtime = vec![
        0x64, child_init[0], child_init[1], child_init[2], child_init[3], child_init[4], // PUSH5 child_init
        0x60, 0x00, 0x52, // MSTORE at 0
        0x60, 0x00, 0x60, 0x05, 0x60, 0x1b, 0x60, 0x00, // salt, length, offset, value
        0xf5, // CREATE2 (fails)
        0x50, // POP
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, // out size, out offset, in size, in offset
        0x60, 0x07, // PUSH1 7 (value)
        0x73, // PUSH20 child
    ];
    runtime.extend_from_slice(&child[1..]);
    runtime.extend_from_slice(&[0x61, 0xff, 0xff, 0xf1, 0x50, 0x00]); // PUSH2 gas, CALL, POP, STOP

    let mut caller = [0u8; 21];
    caller[0] = 0x41;
    caller[1..].fill(0xa3);
    stores
        .accounts
        .put(
            &Address::from_raw(caller),
            &Account { address: caller.to_vec(), balance: 1_000_000_000, ..Default::default() },
        )
        .unwrap();
    stores
        .accounts
        .put(
            &Address::from_raw(factory),
            &Account {
                address: factory.to_vec(),
                balance: 1_000,
                r#type: tron_proto::AccountType::Contract as i32,
                ..Default::default()
            },
        )
        .unwrap();
    stores.code.put(&factory, &runtime).unwrap();

    let trigger = TriggerSmartContract {
        owner_address: caller.to_vec(),
        contract_address: factory.to_vec(),
        ..Default::default()
    };
    let (outcome, _traces, _pen) = execute_trigger_with_trace_tx_id(
        &stores,
        VmBlockEnv { block_number: 1, block_timestamp_ms: 0, ..Default::default() },
        &trigger,
        2_000_000,
        [0x7e; 32],
    );
    assert!(matches!(outcome, VmOutcome::Success { .. }), "got {outcome:?}");

    let got = stores.accounts.get(&Address::from_raw(child)).unwrap().expect("funded account");
    assert_eq!(got.balance, 7);
    assert_eq!(got.r#type, tron_proto::AccountType::Normal as i32);
    assert_eq!(got.account_name, b"".to_vec());
    assert_eq!(got.create_time, 1_700_000_000_000);
    assert!(got.owner_permission.is_some());
    assert!(
        stores.contracts.as_ref().unwrap().get(&Address::from_raw(child)).unwrap().is_none(),
        "no contract row for a create that reverted"
    );
}

#[test]
fn a_contract_that_is_only_called_keeps_its_stored_account_row() {
    // java `RepositoryImpl.commitAccountCache` stores created and changed
    // accounts only. A store of an unchanged row is visible on mainnet: the
    // row is rewritten in the asset-optimized form, which 857 old contract
    // accounts called between blocks 87951963 and 88671735 do not have in
    // java. Here the row is given a field order no encoder produces, so any
    // store of it shows.
    use tron_proto::TriggerSmartContract;
    use tron_tvm::execute::execute_trigger_with_trace_tx_id;

    let account_rows = mem();
    let mut stores = fresh_stores_with_contracts();
    stores.accounts = Arc::new(AccountStore::new(account_rows.clone()));

    let mut caller = [0u8; 21];
    caller[0] = 0x41;
    caller[1..].fill(0xa3);
    stores
        .accounts
        .put(
            &Address::from_raw(caller),
            &Account { address: caller.to_vec(), balance: 1_000_000_000, ..Default::default() },
        )
        .unwrap();

    let mut contract = [0u8; 21];
    contract[0] = 0x41;
    contract[1..].fill(0xbd);
    // address (field 3) first, then type = Contract (field 2).
    let mut row = vec![0x1a, 21];
    row.extend_from_slice(&contract);
    row.extend_from_slice(&[0x10, 0x02]);
    account_rows.put(&contract, &row).unwrap();
    assert_eq!(
        stores.accounts.get(&Address::from_raw(contract)).unwrap().map(|a| a.r#type),
        Some(tron_proto::AccountType::Contract as i32)
    );
    stores.code.put(&contract, &[0x00]).unwrap(); // STOP

    let trigger = TriggerSmartContract {
        owner_address: caller.to_vec(),
        contract_address: contract.to_vec(),
        ..Default::default()
    };
    let (outcome, _traces, _pen) = execute_trigger_with_trace_tx_id(
        &stores,
        VmBlockEnv { block_number: 1, block_timestamp_ms: 0, ..Default::default() },
        &trigger,
        1_000_000,
        [0x7f; 32],
    );
    assert!(matches!(outcome, VmOutcome::Success { .. }), "got {outcome:?}");
    assert_eq!(account_rows.get(&contract).unwrap(), Some(row));
}

/// Regression (block 83,349,051): java-tron enforces NO contract-code-size
/// limit, so a contract whose runtime code exceeds the EVM EIP-170 (24576) /
/// EIP-7954 (32768) caps must still deploy. Before lifting
/// `limit_contract_code_size`, a nested CREATE2 returning >24 KiB hit
/// `CreateContractSizeLimit`; since TRON forwards ALL gas to a CREATE frame
/// (no EIP-150 1/64 retention), that burned the caller's entire forwarded
/// budget and OOG'd the whole tx — exactly the ~34 KiB SunSwap-V3 pool deploy
/// that cascaded into thousands of divergences.
#[test]
fn nested_create2_deploys_contract_larger_than_eip170_limit() {
    use tron_proto::TriggerSmartContract;
    use tron_tvm::execute::execute_trigger_with_trace_tx_id;

    let stores = fresh_stores_with_contracts();
    // CREATE2 (0xf5) needs the Petersburg spec (ALLOW_TVM_CONSTANTINOPLE).
    // ALLOW_TVM_ISTANBUL (#41) makes a nested CREATE2 derive its address from
    // the executing contract (the standard EVM rule); pre-#41 it derives from
    // the CALLER (covered by the create_inputs `tron_create2_sender` unit test).
    stores
        .dynamic_properties
        .put_long(b"ALLOW_TVM_CONSTANTINOPLE", 1);
    stores
        .dynamic_properties
        .put_long(b"ALLOW_TVM_ISTANBUL", 1);

    // Child init: PUSH2 40000 (0x9c40), PUSH1 0, RETURN → returns 40000 zero
    // bytes (an all-STOP runtime) as the deployed code. 40000 > 24576 (EIP-170)
    // AND > 32768 (EIP-7954), so any EVM code-size cap would reject it.
    const RUNTIME_LEN: usize = 40_000;
    let child_init: [u8; 6] = [0x61, 0x9c, 0x40, 0x60, 0x00, 0xf3];

    // Factory runtime: MSTORE the 6-byte child init at mem[26..32], then
    // CREATE2(value=0, offset=26, length=6, salt=0); STOP.
    let factory_runtime = vec![
        0x65, child_init[0], child_init[1], child_init[2], child_init[3], child_init[4],
        child_init[5], // PUSH6 child_init
        0x60, 0x00, // PUSH1 0
        0x52, // MSTORE
        0x60, 0x00, // PUSH1 0  (salt)
        0x60, 0x06, // PUSH1 6  (length)
        0x60, 0x1a, // PUSH1 26 (offset = 32 - 6)
        0x60, 0x00, // PUSH1 0  (value)
        0xf5, // CREATE2
        0x00, // STOP
    ];

    let mut caller = [0u8; 21];
    caller[0] = 0x41;
    caller[1..].fill(0xa3);
    stores
        .accounts
        .put(
            &Address::from_raw(caller),
            &Account {
                address: caller.to_vec(),
                balance: 1_000_000_000,
                ..Default::default()
            },
        )
        .unwrap();

    let mut factory = [0u8; 21];
    factory[0] = 0x41;
    factory[1..].fill(0xbb);
    let factory_addr = Address::from_raw(factory);
    stores
        .accounts
        .put(
            &factory_addr,
            &Account {
                address: factory.to_vec(),
                balance: 0,
                code: factory_runtime.clone(),
                code_hash: tron_crypto::hash::keccak256(&factory_runtime).to_vec(),
                r#type: tron_proto::AccountType::Contract as i32,
                ..Default::default()
            },
        )
        .unwrap();
    stores
        .code
        .put(factory_addr.as_bytes(), &factory_runtime)
        .unwrap();

    let trigger = TriggerSmartContract {
        owner_address: caller.to_vec(),
        contract_address: factory.to_vec(),
        call_value: 0,
        data: vec![],
        call_token_value: 0,
        token_id: 0,
    };

    // Budget must cover the 40000 × 200 = 8M code-deposit plus the rest.
    let tx_id = [0x7d; 32];
    let (outcome, _traces, _pen) = execute_trigger_with_trace_tx_id(
        &stores,
        VmBlockEnv {
            block_number: 1,
            block_timestamp_ms: 0, ..Default::default()
        },
        &trigger,
        15_000_000,
        tx_id,
    );
    assert!(matches!(outcome, VmOutcome::Success { .. }), "got {outcome:?}");

    // The oversized child must exist (no size-limit rejection) with its full
    // 40000-byte runtime code.
    let child = tron_create2(&factory, [0u8; 32], &child_init);
    let child_addr = Address::from_raw(child);
    let child_acct = stores
        .accounts
        .get(&child_addr)
        .unwrap()
        .expect("oversized CREATE2 child account missing — size limit not lifted");
    assert_eq!(child_acct.r#type, tron_proto::AccountType::Contract as i32);
    let code = stores
        .code
        .get(child_addr.as_bytes())
        .unwrap()
        .expect("oversized CREATE2 child code missing");
    assert_eq!(code.len(), RUNTIME_LEN, "deployed runtime code wrong size");
}

/// java-tron nested CREATE address: `0x41 || sha3omit12(rootTxId ++ nonce_be8)`.
fn tron_create(root_tx_id: &[u8; 32], nonce: u64) -> [u8; 21] {
    let mut buf = Vec::new();
    buf.extend_from_slice(root_tx_id);
    buf.extend_from_slice(&nonce.to_be_bytes());
    let h = tron_crypto::hash::keccak256(&buf);
    let mut out = [0u8; 21];
    out[0] = 0x41;
    out[1..].copy_from_slice(&h[12..]);
    out
}

/// End-to-end: a staking opcode (FREEZEBALANCEV2) executed before a nested
/// CREATE must advance the per-tx internal-tx nonce counter, so the CREATE's
/// child lands at the nonce=1 address — NOT the nonce=0 address it would use if
/// the staking bump were missing. This proves the bridge bump and the frame's
/// create-nonce read share one counter (full java-tron parity for
/// staking-then-deploy).
#[test]
fn staking_opcode_shifts_following_nested_create_address() {
    let stores = fresh_stores_with_contracts();
    // FreezeV2 is gated on supportUnfreezeDelay() = UNFREEZE_DELAY_DAYS > 0
    // (java has no ALLOW_TVM_FREEZE_V2 dyn-props key).
    stores.dynamic_properties.put_long(b"UNFREEZE_DELAY_DAYS", 14);

    // Runtime: FREEZEBALANCEV2(1 TRX, resource 0), POP, then CREATE a child.
    let child_init: [u8; 5] = [0x60, 0x01, 0x60, 0x00, 0xf3];
    let runtime = vec![
        0x62, 0x0f, 0x42, 0x40, // PUSH3 1_000_000  (frozenBalance, pushed first/deeper)
        0x60, 0x00, // PUSH1 0  (resourceType, on top)
        0xda, // FREEZEBALANCEV2  -> bumps the nonce counter (0 -> 1)
        0x50, // POP  (discard success flag)
        0x64, child_init[0], child_init[1], child_init[2], child_init[3], child_init[4], // PUSH5 child_init
        0x60, 0x00, // PUSH1 0
        0x52, // MSTORE
        0x60, 0x05, // PUSH1 5  (length)
        0x60, 0x1b, // PUSH1 27 (offset)
        0x60, 0x00, // PUSH1 0  (value)
        0xf0, // CREATE  (plain) -> uses nonce=1
        0x00, // STOP
    ];

    let mut caller = [0u8; 21];
    caller[0] = 0x41;
    caller[1..].fill(0xc1);
    stores
        .accounts
        .put(
            &Address::from_raw(caller),
            &Account { address: caller.to_vec(), balance: 1_000_000_000, ..Default::default() },
        )
        .unwrap();

    let mut factory = [0u8; 21];
    factory[0] = 0x41;
    factory[1..].fill(0xc2);
    let factory_addr = Address::from_raw(factory);
    stores
        .accounts
        .put(
            &factory_addr,
            &Account {
                address: factory.to_vec(),
                balance: 100_000_000, // enough to freeze 1 TRX
                code: runtime.clone(),
                code_hash: tron_crypto::hash::keccak256(&runtime).to_vec(),
                r#type: tron_proto::AccountType::Contract as i32,
                ..Default::default()
            },
        )
        .unwrap();
    stores.code.put(factory_addr.as_bytes(), &runtime).unwrap();

    let trigger = tron_proto::TriggerSmartContract {
        owner_address: caller.to_vec(),
        contract_address: factory.to_vec(),
        call_value: 0,
        data: vec![],
        call_token_value: 0,
        token_id: 0,
    };

    let tx_id = [0x9a; 32];
    let (outcome, _t, _p) = tron_tvm::execute::execute_trigger_with_trace_tx_id(
        &stores,
        VmBlockEnv { block_number: 1, block_timestamp_ms: 1_000_000, ..Default::default()},
        &trigger,
        3_000_000,
        tx_id,
    );
    assert!(matches!(outcome, VmOutcome::Success { .. }), "got {outcome:?}");

    // Child must be at the nonce=1 address (staking op bumped the counter)…
    let child_n1 = Address::from_raw(tron_create(&tx_id, 1));
    assert!(
        stores.accounts.get(&child_n1).unwrap().is_some(),
        "child should deploy at the nonce=1 address (staking opcode bumped the nonce)"
    );
    // …and NOT at the nonce=0 address (which is where the pre-fix bug would put it).
    let child_n0 = Address::from_raw(tron_create(&tx_id, 0));
    assert!(
        stores.accounts.get(&child_n0).unwrap().is_none(),
        "child must NOT be at the nonce=0 address"
    );
}

/// Init code that RETURNs the 1-byte `[0x00]` (STOP) runtime: PUSH1 1, PUSH1 0,
/// RETURN reads mem[0..1] (zero) → runtime `[0x00]`.
fn trivial_stop_init_code() -> Vec<u8> {
    vec![0x60, 0x01, 0x60, 0x00, 0xf3]
}

/// java VMActuator.create(): a token-funded `CreateSmartContract`
/// (`allowTvmTransferTrc10` ON, tokenValue > 0, valid tokenId) must DEPLOY
/// (contractRet SUCCESS), transferring the TRC-10 from the caller to the NEW
/// contract address (`MUtil.transferToken`). Before the fix the create path
/// returned `CallTokenIgnored` → the executor flipped SUCCESS→FAILED and the
/// TRC-10 credit was lost.
#[test]
fn token_funded_create_deploys_and_moves_trc10_when_flag_on() {
    let stores = fresh_stores_with_contracts();
    stores
        .dynamic_properties
        .put_long(b"ALLOW_TVM_TRANSFER_TRC10", 1);

    const TOKEN_ID: i64 = 1_000_001;
    const TOKEN_VALUE: i64 = 5_000;
    let token_key = TOKEN_ID.to_string();

    // Owner with TRX balance AND a TRC-10 (asset_v2) balance to fund the deploy.
    let mut owner_bytes = [0u8; 21];
    owner_bytes[0] = 0x41;
    owner_bytes[1..].fill(0xd0);
    let owner = Address::from_raw(owner_bytes);
    let mut owner_acct = Account {
        address: owner.as_bytes().to_vec(),
        balance: 1_000_000_000,
        ..Default::default()
    };
    owner_acct.asset_v2.insert(token_key.clone(), 12_000);
    stores.accounts.put(&owner, &owner_acct).unwrap();

    let create = CreateSmartContract {
        owner_address: owner_bytes.to_vec(),
        new_contract: Some(SmartContract {
            origin_address: owner_bytes.to_vec(),
            bytecode: trivial_stop_init_code(),
            consume_user_resource_percent: 100,
            origin_energy_limit: 1_000_000,
            name: "TokenFunded".into(),
            abi: Some(Abi::default()),
            ..Default::default()
        }),
        call_token_value: TOKEN_VALUE,
        token_id: TOKEN_ID,
    };

    let tx_id = [0x11; 32];
    let outcome = execute_create(
        &stores,
        VmBlockEnv { block_number: 1, block_timestamp_ms: 1_700_000_000_000, ..Default::default()},
        &create,
        &tx_id,
        500_000,
    );
    let addr_bytes = match outcome {
        VmOutcome::Success { return_data, .. } => return_data,
        other => panic!("expected Success for token-funded deploy, got {other:?}"),
    };
    assert_eq!(addr_bytes.len(), 21);
    let mut a = [0u8; 21];
    a.copy_from_slice(&addr_bytes);
    let contract_addr = Address::from_raw(a);
    assert_eq!(
        a,
        tron_tvm::execute::derive_top_level_contract_address(&tx_id, &owner_bytes)
    );

    // Caller debited by exactly TOKEN_VALUE.
    let owner_after = stores.accounts.get(&owner).unwrap().unwrap();
    assert_eq!(
        *owner_after.asset_v2.get(&token_key).unwrap_or(&0),
        12_000 - TOKEN_VALUE,
        "caller's TRC-10 must be debited by the deploy endowment"
    );

    // New contract address credited the TRC-10 amount AND deployed (Contract).
    let contract_acct = stores.accounts.get(&contract_addr).unwrap().unwrap();
    assert_eq!(
        *contract_acct.asset_v2.get(&token_key).unwrap_or(&0),
        TOKEN_VALUE,
        "new contract address must be credited the TRC-10 endowment"
    );
    assert_eq!(contract_acct.r#type, tron_proto::AccountType::Contract as i32);
    assert_eq!(stores.code.get(&a).unwrap(), Some(vec![0x00]));
}

/// java VMActuator.create() flag-off path: when `allowTvmTransferTrc10` is OFF,
/// `tokenValue`/`tokenId` are forced to 0, so a token-bearing deploy still
/// SUCCEEDS but moves NO TRC-10 (and is NOT rejected).
#[test]
fn token_funded_create_deploys_without_moving_trc10_when_flag_off() {
    let stores = fresh_stores_with_contracts();
    // ALLOW_TVM_TRANSFER_TRC10 left unset (0) → flag OFF.

    const TOKEN_ID: i64 = 1_000_001;
    const TOKEN_VALUE: i64 = 5_000;
    let token_key = TOKEN_ID.to_string();

    let mut owner_bytes = [0u8; 21];
    owner_bytes[0] = 0x41;
    owner_bytes[1..].fill(0xd1);
    let owner = Address::from_raw(owner_bytes);
    let mut owner_acct = Account {
        address: owner.as_bytes().to_vec(),
        balance: 1_000_000_000,
        ..Default::default()
    };
    owner_acct.asset_v2.insert(token_key.clone(), 12_000);
    stores.accounts.put(&owner, &owner_acct).unwrap();

    let create = CreateSmartContract {
        owner_address: owner_bytes.to_vec(),
        new_contract: Some(SmartContract {
            origin_address: owner_bytes.to_vec(),
            bytecode: trivial_stop_init_code(),
            consume_user_resource_percent: 100,
            origin_energy_limit: 1_000_000,
            name: "FlagOff".into(),
            abi: Some(Abi::default()),
            ..Default::default()
        }),
        call_token_value: TOKEN_VALUE,
        token_id: TOKEN_ID,
    };

    let tx_id = [0x22; 32];
    let outcome = execute_create(
        &stores,
        VmBlockEnv { block_number: 1, block_timestamp_ms: 1_700_000_000_000, ..Default::default()},
        &create,
        &tx_id,
        500_000,
    );
    let addr_bytes = match outcome {
        // Flag-off java deploys normally (tokenValue/tokenId forced 0).
        VmOutcome::Success { return_data, .. } => return_data,
        other => panic!("expected Success for flag-off token deploy, got {other:?}"),
    };
    let mut a = [0u8; 21];
    a.copy_from_slice(&addr_bytes);
    let contract_addr = Address::from_raw(a);

    // No TRC-10 moved: caller keeps its full balance, contract holds none.
    let owner_after = stores.accounts.get(&owner).unwrap().unwrap();
    assert_eq!(
        *owner_after.asset_v2.get(&token_key).unwrap_or(&0),
        12_000,
        "flag-off deploy must NOT debit the caller's TRC-10"
    );
    let contract_acct = stores.accounts.get(&contract_addr).unwrap().unwrap();
    assert_eq!(
        *contract_acct.asset_v2.get(&token_key).unwrap_or(&0),
        0,
        "flag-off deploy must NOT credit the new contract any TRC-10"
    );
    assert_eq!(contract_acct.r#type, tron_proto::AccountType::Contract as i32);
}

/// A token-funded deploy whose init code REVERTs must reverse the up-front
/// TRC-10 transfer (caller made whole) and leave no contract account —
/// mirroring java's discarded `rootRepository` deposit.
#[test]
fn token_funded_create_reverts_token_on_init_revert() {
    let stores = fresh_stores_with_contracts();
    stores
        .dynamic_properties
        .put_long(b"ALLOW_TVM_TRANSFER_TRC10", 1);

    const TOKEN_ID: i64 = 1_000_001;
    const TOKEN_VALUE: i64 = 5_000;
    let token_key = TOKEN_ID.to_string();

    let mut owner_bytes = [0u8; 21];
    owner_bytes[0] = 0x41;
    owner_bytes[1..].fill(0xd2);
    let owner = Address::from_raw(owner_bytes);
    let mut owner_acct = Account {
        address: owner.as_bytes().to_vec(),
        balance: 1_000_000_000,
        ..Default::default()
    };
    owner_acct.asset_v2.insert(token_key.clone(), 12_000);
    stores.accounts.put(&owner, &owner_acct).unwrap();

    // Init code: PUSH1 0 PUSH1 0 REVERT — reverts immediately.
    let create = CreateSmartContract {
        owner_address: owner_bytes.to_vec(),
        new_contract: Some(SmartContract {
            origin_address: owner_bytes.to_vec(),
            bytecode: vec![0x60, 0x00, 0x60, 0x00, 0xfd],
            consume_user_resource_percent: 100,
            origin_energy_limit: 1_000_000,
            ..Default::default()
        }),
        call_token_value: TOKEN_VALUE,
        token_id: TOKEN_ID,
    };

    let tx_id = [0x33; 32];
    let outcome = execute_create(
        &stores,
        VmBlockEnv { block_number: 1, block_timestamp_ms: 0, ..Default::default()},
        &create,
        &tx_id,
        500_000,
    );
    assert!(matches!(outcome, VmOutcome::Revert { .. }), "got {outcome:?}");

    // Caller's TRC-10 fully restored.
    let owner_after = stores.accounts.get(&owner).unwrap().unwrap();
    assert_eq!(
        *owner_after.asset_v2.get(&token_key).unwrap_or(&0),
        12_000,
        "init-revert must reverse the up-front TRC-10 transfer"
    );

    // No contract account left behind.
    let addr = tron_tvm::execute::derive_top_level_contract_address(&tx_id, &owner_bytes);
    assert!(
        stores.accounts.get(&Address::from_raw(addr)).unwrap().is_none(),
        "contract account should not persist after init-code revert"
    );
}
