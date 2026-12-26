//! A chain made with a live network's parameters is that network as far as
//! they go: it answers them as the network's own nodes did, and blocks are made
//! by them. The snapshots are files; nothing here asks a network.
use crate::common::{hex41, wallet};
use memnode::{Chain, Key, Network, Profile};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use tron_chainbase::{AccountStore, DynamicPropertiesStore};
use tron_crypto::address::Address;

const TRX: i64 = 1_000_000;
const START: i64 = 1_800_000_000_000;
/// The parameters java's newer version names and our node's
/// `getchainparameters` does not, each by the number its proposal has.
const NOT_ANSWERED: [(&str, i64); 6] = [
    ("getAllowStrictEcdsaValidation", 100),
    ("getCloseExchange", 101),
    ("getAllowTvmVotePowerOptimization", 103),
    ("getAllowTvmResourceOptimization", 104),
    ("getAllowFnDsa512", 1000),
    ("getAllowMlDsa44", 1001),
];

/// The rows by their names, each once; a zero has no value.
fn named(rows: &[Value]) -> BTreeMap<String, i64> {
    let named: BTreeMap<_, _> = rows.iter().map(|r| (r["key"].as_str().unwrap().to_owned(), r["value"].as_i64().unwrap_or(0))).collect();
    assert_eq!(named.len(), rows.len(), "a parameter named twice");
    named
}
/// A chain with the network's parameters, alice the staker of all its stake
/// and bob with TRX alone.
fn on(network: &Network) -> (Chain, Key, Key) {
    let (alice, bob) = (Key::of(3), Key::of(4));
    let mut chain = Chain::with_profile(START, &[&alice, &bob], 1_000_000 * TRX, Profile { network: Some(network.clone()), ..Default::default() });
    chain.endow(&alice.address, (network.energy_weight + network.net_weight) * TRX);
    chain.freeze(&alice, network.energy_weight * TRX, 1);
    chain.freeze(&alice, network.net_weight * TRX, 0);
    assert!(chain.block().iter().all(|d| d.success));
    (chain, alice, bob)
}
fn networks() -> [Network; 2] {
    ["mainnet", "nile"].map(Network::named)
}

#[test]
fn a_snapshot_says_where_and_when_it_was_taken() {
    for (name, file) in [("mainnet", include_str!("../../networks/mainnet.json")), ("nile", include_str!("../../networks/nile.json"))] {
        let said: Value = serde_json::from_str(file).unwrap();
        assert_eq!(said["network"], json!(name));
        assert!(said["source"]["node"].as_str().unwrap().starts_with("https://"));
        let [first, last] = ["first_block", "last_block"].map(|b| {
            let (number, id) = (said[b]["number"].as_u64().unwrap(), said[b]["id"].as_str().unwrap());
            assert!(id.len() == 64 && id.starts_with(&format!("{number:016x}")), "{name}: {b} {id}");
            (number, said[b]["time"].as_str().unwrap().to_owned())
        });
        let asked = said["asked"].as_str().unwrap().to_owned();
        assert!(first <= last && last.1 <= asked && asked.ends_with('Z'), "{name}: {first:?} {last:?} {asked}");
        let rows = named(said["chainParameter"].as_array().unwrap());
        // The totals and the rows say one limit of each resource.
        assert_eq!(said["totals"]["TotalEnergyLimit"], json!(rows["getTotalEnergyCurrentLimit"]), "{name}");
        assert_eq!(said["totals"]["TotalNetLimit"], json!(rows["getTotalNetLimit"]), "{name}");
    }
}

/// Name by name and value by value, none more and none less, but for the few
/// our node does not name: those are in the chain's state all the same, under
/// the key their proposal sets.
#[tokio::test]
async fn the_parameters_are_answered_as_the_network_answers_them() {
    for network in networks() {
        let (chain, _, _) = on(&network);
        let answered = wallet(chain.serve().await.http, "/wallet/getchainparameters", json!({})).await;
        let ours = named(answered["chainParameter"].as_array().unwrap());
        let mut theirs = named(&network.parameters);
        let properties = DynamicPropertiesStore::new(chain.state.dyn_props.clone());
        for (name, proposal) in NOT_ANSWERED {
            assert!(!ours.contains_key(name), "{name} is answered now: no longer an exception");
            if let Some(value) = theirs.remove(name) {
                let key = tron_consensus::proposals::parameter_id_to_key(proposal).unwrap();
                assert_eq!(properties.get_long(key), Some(value), "{}: {name}", network.name);
            }
        }
        assert_eq!(ours, theirs, "{}", network.name);
    }
}

/// The totals are the network's before anything is done on it and follow what
/// is done; the power to vote is counted by the network's resource model; an
/// unfreeze ends after the network's own days, not before.
#[tokio::test]
async fn stake_is_counted_and_released_by_the_network_s_terms() {
    for network in networks() {
        let (mut chain, alice, bob) = on(&network);
        let parameters = named(&network.parameters);
        let served = chain.serve().await;
        let resource = |of: [u8; 21]| wallet(served.http, "/wallet/getaccountresource", json!({"address":hex41(&of),"visible":false}));
        let said = resource(alice.address).await;
        let totals = |said: &Value| ["TotalEnergyWeight", "TotalNetWeight", "TotalEnergyLimit", "TotalNetLimit"].map(|n| said[n].as_i64().unwrap());
        let (energy_limit, net_limit) = (parameters["getTotalEnergyCurrentLimit"], parameters["getTotalNetLimit"]);
        assert_eq!(totals(&said), [network.energy_weight, network.net_weight, energy_limit, net_limit], "{}", network.name);
        assert_eq!(said["EnergyLimit"], json!(energy_limit), "all the stake has all the Energy");
        // Without the new resource model a stake for either gives its power.
        assert_eq!(parameters["getAllowNewResourceModel"], 0);
        assert_eq!(said["tronPowerLimit"], json!(network.energy_weight + network.net_weight), "{}", network.name);

        // The days are counted from the block before the unfreeze's own.
        let end = chain.head_time_ms() + parameters["getUnfreezeDelayDays"] * 86_400_000;
        chain.freeze(&bob, 1_000 * TRX, 1);
        chain.unfreeze(&alice, 400 * TRX, 1);
        assert!(chain.block().iter().all(|d| d.success));
        let said = resource(bob.address).await;
        assert_eq!(totals(&said), [network.energy_weight + 600, network.net_weight, energy_limit, net_limit], "{}", network.name);
        let theirs = 1_000 * energy_limit as i128 / (network.energy_weight + 600) as i128;
        assert!((said["EnergyLimit"].as_i64().unwrap() as i128 - theirs).abs() <= 1, "{}: {said}", network.name);

        let unfreezing = |chain: &Chain| {
            let account = AccountStore::new(chain.state.accounts.clone()).get(&Address::from_raw(alice.address)).unwrap().unwrap();
            account.unfrozen_v2.iter().map(|u| (u.unfreeze_amount, u.unfreeze_expire_time)).collect::<Vec<_>>()
        };
        assert_eq!(unfreezing(&chain), [(400 * TRX, end)], "{}", network.name);
        // A second unfreeze in a block takes out what has ended by it.
        let mut second = |at: i64| {
            chain.time_ms = at;
            chain.block();
            let before = chain.balance(&alice.address);
            chain.unfreeze(&alice, TRX, 1);
            assert!(chain.block().iter().all(|d| d.success));
            (chain.balance(&alice.address) - before, unfreezing(&chain).iter().any(|u| u.1 == end))
        };
        assert_eq!(second(end - 60_000), (0, true), "{}: a minute before", network.name);
        assert_eq!(second(end), (400 * TRX, false), "{}: at its end", network.name);
    }
}

/// With ALLOW_DYNAMIC_ENERGY on, as on both networks, the chain keeps what
/// each contract used in the maintenance period; memnode's own does not.
#[test]
fn a_contract_s_energy_is_counted_for_its_price() {
    let kept = |network: Option<Network>| {
        let alice = Key::of(3);
        let mut chain = Chain::with_profile(START, &[&alice], 1_000_000 * TRX, Profile { network, ..Default::default() });
        chain.freeze(&alice, 1_000 * TRX, 1);
        chain.block();
        // SSTORE(0, 1); STOP.
        let stores = chain.deploy(&alice, &hex::decode("600680600b6000396000f3600160005500").unwrap(), &[]);
        assert!(chain.block()[0].success);
        chain.call(&alice, &stores, vec![], 0);
        assert!(chain.block()[0].success);
        chain.state.contract_state.as_ref().unwrap().scan_all().unwrap().len()
    };
    assert_eq!(kept(None), 0);
    for network in networks() {
        assert_eq!(named(&network.parameters)["getAllowDynamicEnergy"], 1);
        assert_eq!(kept(Some(network)), 1);
    }
}
