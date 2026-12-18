//! ProposalStore — directory name `proposal`.
//!
//! Key:   8-byte big-endian `i64` of the proposal ID
//!        (`ProposalCapsule.calculateDbKey(long)` → `ByteArray.fromLong`).
//! Value: protobuf-encoded `Proposal` message.

use std::sync::Arc;

use prost::Message;
use tron_proto::Proposal;

use crate::backend::KvBackend;
use crate::stores::StoreError;

pub const DB_NAME: &str = "proposal";

fn varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *bytes.get(*at)?;
        *at += 1;
        if shift < 64 {
            value |= u64::from(byte & 0x7f) << shift;
        }
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// The ids of the `map<int64, int64>` entries held in field `field` of an
/// encoded message, in the order the bytes list them, each id once (a repeated
/// id keeps its first place, as in java's insertion-ordered map). Works for a
/// stored `Proposal` (field 3) and a `ProposalCreateContract` (field 2).
/// Bytes that do not parse end the list where they stop.
pub fn parameter_order(bytes: &[u8], field: u64) -> Vec<i64> {
    let mut order = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let Some(tag) = read_varint(bytes, &mut at) else { break };
        match tag & 7 {
            0 => {
                if read_varint(bytes, &mut at).is_none() {
                    break;
                }
            }
            1 => at += 8,
            5 => at += 4,
            2 => {
                let Some(len) = read_varint(bytes, &mut at) else { break };
                let Some(end) = at.checked_add(len as usize).filter(|&e| e <= bytes.len()) else {
                    break;
                };
                if tag >> 3 == field {
                    let entry = &bytes[at..end];
                    let (mut pos, mut id) = (0, 0i64);
                    while pos < entry.len() {
                        let Some(inner) = read_varint(entry, &mut pos) else { break };
                        let Some(value) = read_varint(entry, &mut pos) else { break };
                        if inner == 0x08 {
                            id = value as i64;
                        }
                    }
                    if !order.contains(&id) {
                        order.push(id);
                    }
                }
                at = end;
            }
            _ => break,
        }
    }
    order
}

/// The bytes java-tron stores for a proposal. They differ from the generic
/// protobuf encoding in the parameter map: java writes the key and the value
/// of every entry, zero included, and lists the entries in the order they
/// were inserted, which is the order of the creating transaction. Parameters
/// absent from `order` follow by ascending id.
fn encode_like_java(proposal: &Proposal, order: &[i64]) -> Vec<u8> {
    let mut out = Vec::new();
    if proposal.proposal_id != 0 {
        out.push(0x08);
        varint(proposal.proposal_id as u64, &mut out);
    }
    if !proposal.proposer_address.is_empty() {
        out.push(0x12);
        varint(proposal.proposer_address.len() as u64, &mut out);
        out.extend_from_slice(&proposal.proposer_address);
    }
    let listed = order.iter().filter(|id| proposal.parameters.contains_key(id));
    let rest = proposal.parameters.keys().filter(|id| !order.contains(id));
    for id in listed.chain(rest) {
        let mut entry = vec![0x08];
        varint(*id as u64, &mut entry);
        entry.push(0x10);
        varint(proposal.parameters[id] as u64, &mut entry);
        out.push(0x1a);
        varint(entry.len() as u64, &mut out);
        out.extend_from_slice(&entry);
    }
    if proposal.expiration_time != 0 {
        out.push(0x20);
        varint(proposal.expiration_time as u64, &mut out);
    }
    if proposal.create_time != 0 {
        out.push(0x28);
        varint(proposal.create_time as u64, &mut out);
    }
    for approval in &proposal.approvals {
        out.push(0x32);
        varint(approval.len() as u64, &mut out);
        out.extend_from_slice(approval);
    }
    if proposal.state != 0 {
        out.push(0x38);
        varint(proposal.state as u64, &mut out);
    }
    out
}

pub struct ProposalStore {
    backend: Arc<dyn KvBackend>,
}

impl ProposalStore {
    pub const DB_NAME: &'static str = DB_NAME;

    pub fn new(backend: Arc<dyn KvBackend>) -> Self {
        Self { backend }
    }

    pub fn key_for(id: i64) -> [u8; 8] {
        id.to_be_bytes()
    }

    /// Store a proposal that is already in the store, or one built outside a
    /// transaction. The parameters keep the order of the stored row; a row
    /// that is new lists them by ascending id.
    pub fn put(&self, id: i64, proposal: &Proposal) -> Result<(), StoreError> {
        let key = Self::key_for(id);
        let order = match self.backend.get(&key)? {
            Some(stored) => parameter_order(&stored, 3),
            None => Vec::new(),
        };
        self.backend.put(&key, &encode_like_java(proposal, &order))?;
        Ok(())
    }

    /// Store a proposal a transaction has just created. `order` is the order
    /// in which the transaction listed the parameters (see
    /// [`parameter_order`]): java keeps it in the stored row.
    pub fn put_new(&self, id: i64, proposal: &Proposal, order: &[i64]) -> Result<(), StoreError> {
        self.backend.put(&Self::key_for(id), &encode_like_java(proposal, order))?;
        Ok(())
    }

    pub fn get(&self, id: i64) -> Result<Option<Proposal>, StoreError> {
        let Some(bytes) = self.backend.get(&Self::key_for(id))? else {
            return Ok(None);
        };
        Ok(Some(Proposal::decode(bytes.as_slice())?))
    }

    pub fn delete(&self, id: i64) -> Result<(), StoreError> {
        self.backend.delete(&Self::key_for(id))?;
        Ok(())
    }

    /// Snapshot every proposal in the store. Used by the maintenance
    /// round to find proposals whose `expiration_time` has just passed
    /// and that should transition to `Approved` / `Disapproved`.
    pub fn all(&self) -> Result<Vec<(i64, Proposal)>, StoreError> {
        let mut out = Vec::new();
        for (k, v) in self.backend.scan_all()? {
            if k.len() != 8 {
                continue;
            }
            let mut id_bytes = [0u8; 8];
            id_bytes.copy_from_slice(&k);
            let id = i64::from_be_bytes(id_bytes);
            let proposal = Proposal::decode(v.as_slice())?;
            out.push((id, proposal));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MemBackend;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    /// Proposal 20861 of the Nile test network as the official snapshot of
    /// 2026-12-17 holds it: its one parameter has id 0, and java writes that
    /// zero key (`08 00`) where the generic encoding leaves it out.
    #[test]
    fn a_parameter_with_id_zero_is_stored_as_java_stores_it() {
        let java = hex(concat!(
            "08fda201121541e98ec1e5d55585f19cd9759d494af777d7041e0e",
            "1a06080010c0ee6d2080b5d790a834289899b78fa8343803"
        ));
        let proposal = Proposal::decode(java.as_slice()).unwrap();
        assert_eq!(proposal.proposal_id, 20861);
        assert_eq!(proposal.parameters.get(&0), Some(&1_800_000));
        assert_ne!(proposal.encode_to_vec(), java, "the generic encoding drops the zero key");

        let store = ProposalStore::new(Arc::new(MemBackend::new()));
        store.put_new(20861, &proposal, &[0]).unwrap();
        assert_eq!(store.backend.get(&ProposalStore::key_for(20861)).unwrap().unwrap(), java);
        assert_eq!(store.get(20861).unwrap().unwrap(), proposal);
    }

    #[test]
    fn a_zero_value_is_written_and_the_order_of_the_transaction_is_kept() {
        let mut proposal = Proposal { proposal_id: 7, ..Default::default() };
        proposal.parameters.insert(1, 0);
        proposal.parameters.insert(5, 9);
        // A ProposalCreateContract listing parameter 5 before parameter 1,
        // then 5 once more: it keeps its first place.
        let contract = hex("0a0141120408051009120408011000120408051009");
        let order = parameter_order(&contract, 2);
        assert_eq!(order, vec![5, 1]);

        let store = ProposalStore::new(Arc::new(MemBackend::new()));
        store.put_new(7, &proposal, &order).unwrap();
        let created = store.backend.get(&ProposalStore::key_for(7)).unwrap().unwrap();
        assert_eq!(created, hex("08071a04080510091a0408011000"));

        // A later update (an approval) keeps the stored order.
        proposal.approvals.push(vec![0x41]);
        store.put(7, &proposal).unwrap();
        let updated = store.backend.get(&ProposalStore::key_for(7)).unwrap().unwrap();
        assert_eq!(updated, hex("08071a04080510091a0408011000320141"));
        assert_eq!(parameter_order(&updated, 3), vec![5, 1]);
    }

    #[test]
    fn a_proposal_built_outside_a_transaction_lists_parameters_by_id() {
        let mut proposal = Proposal { proposal_id: 1, ..Default::default() };
        proposal.parameters.insert(9, 1);
        proposal.parameters.insert(2, 3);
        let store = ProposalStore::new(Arc::new(MemBackend::new()));
        store.put(1, &proposal).unwrap();
        let stored = store.backend.get(&ProposalStore::key_for(1)).unwrap().unwrap();
        assert_eq!(parameter_order(&stored, 3), vec![2, 9]);
        assert_eq!(store.get(1).unwrap().unwrap(), proposal);
    }
}
