//! The rules every live network has had since block 4,727,890
//! (ENERGY_LIMIT_HARD_FORK), on a chain that begins at block 0: each is shown
//! by what a transaction does with the chain as memnode makes it and, the
//! control, with its marker taken off.
use memnode::{Chain, Done, Key};
use tron_chainbase::{AccountStore, DynamicPropertiesStore};
use tron_crypto::address::Address;

const TRX: i64 = 1_000_000;
/// The fee limit memnode's transactions have, sun, and the price of Energy.
const FEE_LIMIT: i64 = 1_000 * TRX;

/// The code that puts `runtime` on the chain.
fn creation(runtime: &str) -> Vec<u8> {
    let runtime = hex::decode(runtime).unwrap();
    let mut code = hex::decode(format!("60{:02x}80600b6000396000f3", runtime.len())).unwrap();
    code.extend(runtime);
    code
}
/// A chain at block 0 with alice, who holds all its stake for Energy, and bob
/// with none; `today` is memnode's own, else its marker is taken off.
fn chain(today: bool) -> (Chain, Key, Key) {
    let (alice, bob) = (Key::of(3), Key::of(4));
    let mut chain = Chain::new(1_800_000_000_000, &[&alice, &bob], 100_000_000 * TRX);
    let properties = DynamicPropertiesStore::new(chain.state.dyn_props.clone());
    assert_eq!(properties.latest_block_header_number(), Some(0));
    if !today {
        properties.put_long(b"PRIVATE_PROTOCOL_VERSION", 0);
    }
    assert_eq!(tron_chainbase::energy_limit_hard_fork_active(&properties), today);
    chain.freeze(&alice, 50_000_000 * TRX, 1);
    done(chain.block());
    (chain, alice, bob)
}
fn done(block: Vec<Done>) -> Done {
    assert_eq!(block.len(), 1);
    assert!(block[0].success, "{}", block[0].outcome);
    block[0].clone()
}
fn energy_price(chain: &Chain) -> i64 {
    DynamicPropertiesStore::new(chain.state.dyn_props.clone()).get_long(b"ENERGY_FEE").unwrap_or(100)
}
fn energy_used(chain: &Chain, of: &Key) -> i64 {
    let account = AccountStore::new(chain.state.accounts.clone()).get(&Address::from_raw(of.address)).unwrap().unwrap();
    account.account_resource.map_or(0, |r| r.energy_usage)
}

/// A fee limit buys Energy at the network's price; before, by the caller's own
/// ratio of stake to Energy. A call that never ends takes all it was given.
#[test]
fn a_fee_limit_buys_energy_at_the_network_s_price() {
    let given = |today| {
        let (mut chain, alice, _) = chain(today);
        // JUMPDEST; PUSH1 0; JUMP.
        let endless = chain.deploy(&alice, &creation("5b600056"), &[]);
        done(chain.block());
        chain.call(&alice, &endless, vec![], 0);
        let block = chain.block();
        assert!(!block[0].success);
        (block[0].energy, FEE_LIMIT / energy_price(&chain))
    };
    let (energy, bought) = given(true);
    assert_eq!(energy, bought, "{energy}");
    // 50e9 Energy a day for 50e6 TRX: 1,000 a TRX, 1,000 TRX of fee.
    let (energy, bought) = given(false);
    assert!(energy <= 1_000_000 && energy < bought, "{energy} of {bought}");
}

/// Of a call the contract's owner pays, no more is theirs than the limit the
/// contract names; before, all of it.
#[test]
fn a_contract_s_owner_pays_no_more_than_its_limit() {
    const LIMIT: i64 = 1_000;
    let paid = |today| {
        let (mut chain, alice, bob) = chain(today);
        // SSTORE(0, 1); STOP: a new slot is 20,000 Energy.
        let stores = chain.deploy_paying(&alice, &creation("600160005500"), &[], 0, LIMIT);
        done(chain.block());
        let before = energy_used(&chain, &alice);
        chain.call(&bob, &stores, vec![], 0);
        let call = done(chain.block());
        assert!(call.energy > 20_000, "{}", call.energy);
        (energy_used(&chain, &alice) - before, call)
    };
    let (owner, call) = paid(true);
    // What the owner used before fades by a few units over a block.
    assert!((LIMIT - 10..=LIMIT).contains(&owner), "{owner}");
    assert!(call.fee > 0, "the caller, who has no stake, pays the rest in TRX");
    let (owner, call) = paid(false);
    assert!((call.energy - 10..=call.energy).contains(&owner), "{owner} of {}", call.energy);
}

/// What a call undone wrote is not in storage; before, over a slot its caller
/// had written, it stayed.
#[test]
fn a_call_undone_leaves_nothing_in_storage() {
    let left = |today| {
        let (mut chain, alice, _) = chain(today);
        // With no data: SSTORE(0, 1); itself called with a byte of data; a log
        // of SLOAD(0). With data: SSTORE(0, 2); REVERT.
        let nested = "36602357600160005560006000600160006000305af15060005460005260206000a0005b600260005560006000fd";
        let contract = chain.deploy(&alice, &creation(nested), &[]);
        done(chain.block());
        chain.call(&alice, &contract, vec![], 0);
        let call = done(chain.block());
        assert_eq!(call.logs.len(), 1);
        call.logs[0].data[31]
    };
    assert_eq!(left(true), 1);
    assert_eq!(left(false), 2);
}
