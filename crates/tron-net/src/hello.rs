//! `HelloMessage` assembly — the first frame exchanged on any TRON P2P
//! connection. Constructing this correctly proves the full stack
//! (crypto + proto + types + net) is wired up: a Java peer that receives
//! it must accept us as a compatible node on the right network.
//!
//! Source: `org.tron.core.net.message.handshake.HelloMessage`. The Java
//! builder loads genesis/solid/head BlockIds from `ChainBaseManager` and
//! folds them into per-field `(hash, number)` pairs. We mirror that here
//! with a pure-data input struct.

use tron_proto::hello_message::BlockId as WireBlockId;
use tron_proto::{Endpoint, HelloMessage};
use tron_types::BlockId;

/// Mainnet `node.p2p.version`. A peer that doesn't match this version is
/// rejected with [`tron_proto::ReasonCode::IncompatibleVersion`].
pub const MAINNET_P2P_VERSION: i32 = 11_111;
/// Nile testnet `node.p2p.version`.
pub const NILE_P2P_VERSION: i32 = 201_910_292;
/// Shasta testnet `node.p2p.version`.
pub const SHASTA_P2P_VERSION: i32 = 1;

/// IPv4 address we put in our own endpoints (libp2p Hello, application Hello,
/// discovery home node) when the operator has not configured one. A node
/// that does not know its external address must still name a syntactically
/// valid one: java-tron's `NetUtil.validNode` drops the whole message
/// otherwise. Loopback is valid there and promises nothing about
/// reachability.
pub const DEFAULT_ADVERTISE_HOST: &str = "127.0.0.1";

/// `true` iff `host` is an IPv4 literal java-tron accepts in an endpoint.
///
/// Mirrors `NetUtil.validIpV4` (`PATTERN_IPv4`): four decimal octets without
/// leading zeros, the first in `1..=255`. `0.0.0.0` therefore fails — a
/// peer that receives it in a libp2p Hello or a discovery packet answers
/// `BAD_MESSAGE` and drops the message (libp2p `Message.parse` /
/// `KadMessage.valid`), and from 4.8.3 the application `HelloMessage`
/// applies the same rule to its `from` endpoint.
pub fn is_valid_advertise_ipv4(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>()
        .is_ok_and(|ip| ip.octets()[0] != 0)
}

/// Inputs for assembling a HelloMessage. Each `*_block_id` argument is the
/// 32-byte [`tron_types::BlockId`] (first 8 bytes = number). The wire
/// format carries `(hash, number)` as separate fields — see
/// [`to_wire_block_id`].
pub struct HelloInputs<'a> {
    /// Sender endpoint: ip address, port, 64-byte node id (uncompressed
    /// pubkey without the 0x04 marker).
    pub from: Endpoint,
    /// Network protocol version. `11111` on mainnet.
    pub version: i32,
    pub timestamp_ms: i64,
    pub genesis: BlockId,
    pub solid: BlockId,
    pub head: BlockId,
    /// Node type — `0` = full, `1` = light, `2` = archive in java-tron.
    pub node_type: i32,
    /// `lowestBlockNum` — `0` for non-lite nodes.
    pub lowest_block_num: i64,
    /// Software version string (e.g. `"4.8.2"`); written as raw UTF-8
    /// bytes into the wire field.
    pub code_version: &'a [u8],
}

/// Convert a [`BlockId`] into the per-field-pair format that
/// `HelloMessage` carries on the wire.
///
/// **Redundancy alert**: the `hash` bytes already contain the number in
/// their first 8 bytes (see [`BlockId`] docs). The `number` field is set
/// to the same value as a separate `int64` — this is what java-tron
/// writes, so we match it byte-for-byte.
pub fn to_wire_block_id(id: BlockId) -> WireBlockId {
    WireBlockId {
        hash: id.as_bytes().to_vec(),
        number: id.num() as i64,
    }
}

/// Build a `HelloMessage` proto from typed inputs.
///
/// Does **not** sign — `address` and `signature` fields are left empty.
/// Witness nodes sign by setting these via a separate authenticated
/// handshake path; full nodes connect unauthenticated.
pub fn build_hello(inputs: HelloInputs<'_>) -> HelloMessage {
    HelloMessage {
        from: Some(inputs.from),
        version: inputs.version,
        timestamp: inputs.timestamp_ms,
        genesis_block_id: Some(to_wire_block_id(inputs.genesis)),
        solid_block_id: Some(to_wire_block_id(inputs.solid)),
        head_block_id: Some(to_wire_block_id(inputs.head)),
        address: Vec::new(),
        signature: Vec::new(),
        node_type: inputs.node_type,
        lowest_block_num: inputs.lowest_block_num,
        code_version: inputs.code_version.to_vec(),
        // A witness node's post-quantum proof of identity; a full node
        // carries none, like `signature`.
        pq_auth_sig: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cases taken from java-tron's `NetUtil.PATTERN_IPv4`.
    #[test]
    fn advertise_ipv4_follows_the_java_pattern() {
        for ok in ["127.0.0.1", "1.0.0.0", "10.0.0.5", "203.0.113.7", "255.255.255.255"] {
            assert!(is_valid_advertise_ipv4(ok), "{ok} must be accepted");
        }
        for bad in [
            "0.0.0.0",      // unspecified
            "0.1.2.3",      // first octet must be 1..=255
            "01.2.3.4",     // no leading zeros
            "1.2.3.04",
            "256.1.1.1",
            "1.2.3",
            "1.2.3.4.5",
            " 1.2.3.4",
            "1.2.3.4:18888",
            "::1",
            "localhost",
            "",
        ] {
            assert!(!is_valid_advertise_ipv4(bad), "{bad:?} must be rejected");
        }
    }

    #[test]
    fn default_advertise_host_is_itself_valid() {
        assert!(is_valid_advertise_ipv4(DEFAULT_ADVERTISE_HOST));
    }
}
