//! Which public chain this process follows.
//!
//! Mainnet is what every process runs unless the node selects another chain
//! at start. The selection is process-wide because the rules that depend on
//! it (fork numbering, the genesis representatives) are consulted deep inside
//! block execution, far from the configuration.

use std::sync::atomic::{AtomicU8, Ordering};

use crate::genesis::{
    mainnet_inputs, mainnet_witnesses, nile_inputs, nile_witnesses, GenesisInputs, GenesisWitness,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Mainnet,
    /// The Nile test network, which runs the post-quantum branch of java-tron
    /// (github.com/tron-nile-testnet/nile-testnet).
    Nile,
}

impl Chain {
    /// The name used in the node configuration and in logs.
    pub fn name(self) -> &'static str {
        match self {
            Chain::Mainnet => "mainnet",
            Chain::Nile => "nile",
        }
    }

    pub fn from_name(name: &str) -> Option<Chain> {
        match name {
            "mainnet" => Some(Chain::Mainnet),
            "nile" => Some(Chain::Nile),
            _ => None,
        }
    }

    pub fn genesis_inputs(self) -> GenesisInputs<'static> {
        match self {
            Chain::Mainnet => mainnet_inputs(),
            Chain::Nile => nile_inputs(),
        }
    }

    /// `genesis.block.witnesses` of the chain's configuration.
    pub fn genesis_witnesses(self) -> &'static [GenesisWitness] {
        match self {
            Chain::Mainnet => mainnet_witnesses(),
            Chain::Nile => nile_witnesses(),
        }
    }
}

static CHAIN: AtomicU8 = AtomicU8::new(0);

/// Select the chain of this process. Called once at node start, before any
/// block is applied.
pub fn set_chain(chain: Chain) {
    CHAIN.store(chain as u8, Ordering::Relaxed);
}

pub fn chain() -> Chain {
    match CHAIN.load(Ordering::Relaxed) {
        1 => Chain::Nile,
        _ => Chain::Mainnet,
    }
}

/// The burn account of this process's chain (java
/// `AccountStore.getBlackhole`): the third genesis account.
pub fn blackhole_address() -> [u8; 21] {
    chain().genesis_inputs().assets[2].address
}

/// The genesis representatives of this process's chain.
pub fn genesis_witnesses() -> &'static [GenesisWitness] {
    chain().genesis_witnesses()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The selector is process-wide, so no test here calls `set_chain`.
    #[test]
    fn a_process_that_selects_nothing_runs_mainnet() {
        assert_eq!(chain(), Chain::Mainnet);
        assert_eq!(genesis_witnesses()[0].address, mainnet_witnesses()[0].address);
    }

    #[test]
    fn names_round_trip() {
        for c in [Chain::Mainnet, Chain::Nile] {
            assert_eq!(Chain::from_name(c.name()), Some(c));
        }
        assert_eq!(Chain::from_name("shasta"), None);
    }
}
