//! What `broadcasttransaction` answers over HTTP: the code of
//! `Return.response_code` the refusal was made with, typed where it was made;
//! a transaction whole in its form but unsigned refused by its signature; a
//! body that is no transaction an error of the request, as before.
use std::sync::{Arc, Mutex};

use prost::Message as _;
use serde_json::{json, Value};
use tron_chainbase::{KvBackend, MemBackend};
use tron_proto::transaction::Raw;
use tron_rpc::mempool::{Mempool, RefusalCode, SubmitOutcome};
use tron_rpc::{methods, RpcState};

fn mem() -> Arc<dyn KvBackend> {
    Arc::new(MemBackend::new())
}
/// A pool that answers with what it is told to, and keeps what it was sent.
struct Told {
    answer: SubmitOutcome,
    sent: Mutex<Vec<Vec<u8>>>,
}
impl Mempool for Told {
    fn submit_tron(&self, raw: &[u8]) -> SubmitOutcome {
        self.sent.lock().unwrap().push(raw.to_vec());
        self.answer.clone()
    }
}
fn state(answer: SubmitOutcome) -> (RpcState, Arc<Told>) {
    let pool = Arc::new(Told { answer, sent: Mutex::new(Vec::new()) });
    (RpcState::new(mem(), mem(), mem(), mem(), mem(), 11_111).with_mempool(pool.clone()), pool)
}
fn raw_hex() -> (String, String) {
    let raw = Raw { expiration: 1_900_000_000_000, timestamp: 1_800_000_000_000, ..Default::default() }.encode_to_vec();
    (hex::encode(&raw), hex::encode(tron_crypto::hash::sha256(&raw)))
}
fn broadcast(state: &RpcState, transaction: Value) -> Result<Value, methods::RpcError> {
    methods::broadcast_transaction_v2(&Value::Array(vec![transaction]), state)
}

#[test]
fn a_refusal_is_answered_with_its_code_and_its_reason() {
    let (raw, id) = raw_hex();
    let signed = json!({"txID":id,"raw_data_hex":raw,"signature":[hex::encode([7u8; 65])]});
    for code in [
        RefusalCode::Duplicate,
        RefusalCode::Signature,
        RefusalCode::Tapos,
        RefusalCode::Expiration,
        RefusalCode::TooBig,
        RefusalCode::Busy,
        RefusalCode::ContractValidate,
        RefusalCode::Other,
    ] {
        let (state, _) = state(SubmitOutcome::Rejected { code, reason: format!("why {code:?}") });
        let answer = broadcast(&state, signed.clone()).unwrap();
        assert_eq!(
            answer,
            json!({"result":false,"code":code.java_name(),"message":format!("why {code:?}")}),
            "{code:?}"
        );
    }
    let (state, _) = state(SubmitOutcome::Accepted([9u8; 32]));
    let answer = broadcast(&state, signed).unwrap();
    assert_eq!((&answer["result"], &answer["code"]), (&json!(true), &json!("SUCCESS")), "{answer}");
    assert_eq!(RefusalCode::Duplicate.java_name(), "DUP_TRANSACTION_ERROR");
    assert_eq!(RefusalCode::Signature.java_name(), "SIGERROR");
}

#[test]
fn a_whole_transaction_signed_by_no_one_is_refused_by_its_signature() {
    let (raw, id) = raw_hex();
    for unsigned in [
        json!({"txID":id,"raw_data_hex":raw,"signature":[]}),
        json!({"txID":id,"raw_data_hex":raw}),
        json!({"raw_data_hex":raw,"signature":null}),
    ] {
        let (state, pool) = state(SubmitOutcome::Accepted([9u8; 32]));
        let answer = broadcast(&state, unsigned.clone()).unwrap();
        assert_eq!(answer["result"], false, "{unsigned}: {answer}");
        assert_eq!(answer["code"], "SIGERROR", "{unsigned}: {answer}");
        assert!(pool.sent.lock().unwrap().is_empty(), "never sent to the pool");
    }
}

/// A body that is no transaction is an error of the request, signed or not,
/// read whole before its signature is looked at (review of c3df26a, R1): an
/// empty raw (it decodes as a default one), a `txID` that is no string or
/// names another hash, bad hex, no raw, signatures that are no list.
#[test]
fn a_body_that_is_no_transaction_stays_an_error_of_the_request() {
    let (raw, _) = raw_hex();
    let signature = json!([hex::encode([7u8; 65])]);
    let mut bodies = vec![
        json!({"raw_data_hex":"zz","signature":[]}),
        json!({"raw_data_hex":""}),
        json!({"raw_data_hex":"0x","signature":[]}),
        json!({"raw_data_hex":"","signature":signature}),
        json!({"signature":[]}),
        json!({"raw_data_hex":raw,"signature":"not a list"}),
        json!("not a transaction"),
    ];
    for id in [json!("00"), json!(123), json!(false), json!(null), json!(["00"])] {
        bodies.push(json!({"raw_data_hex":raw,"txID":id}));
        bodies.push(json!({"raw_data_hex":raw,"txID":id,"signature":[]}));
        bodies.push(json!({"raw_data_hex":raw,"txID":id,"signature":signature}));
    }
    for body in bodies {
        let (state, pool) = state(SubmitOutcome::Accepted([9u8; 32]));
        assert!(broadcast(&state, body.clone()).is_err(), "{body}");
        assert!(pool.sent.lock().unwrap().is_empty(), "{body}: sent to the pool");
    }
}

/// And a whole transaction, signed or not, with its `txID` or without one,
/// is read as one: signed it goes to the pool, unsigned it is refused by
/// its signature.
#[test]
fn a_whole_transaction_is_read_alike_with_its_id_or_without() {
    let (raw, id) = raw_hex();
    let signature = json!([hex::encode([7u8; 65])]);
    for body in [json!({"raw_data_hex":raw,"signature":signature}), json!({"txID":id,"raw_data_hex":raw,"signature":signature})] {
        let (state, pool) = state(SubmitOutcome::Accepted([9u8; 32]));
        assert_eq!(broadcast(&state, body.clone()).unwrap()["result"], true, "{body}");
        assert_eq!(pool.sent.lock().unwrap().len(), 1, "{body}");
    }
}

/// The codes' names and numbers are those java's own `Return.response_code`
/// pairs, as the proto generates them.
#[test]
fn each_code_is_named_and_numbered_as_the_proto_pairs_them() {
    use tron_proto::protocol::r#return::ResponseCode;
    for code in [
        RefusalCode::Signature,
        RefusalCode::Duplicate,
        RefusalCode::Tapos,
        RefusalCode::Expiration,
        RefusalCode::TooBig,
        RefusalCode::Busy,
        RefusalCode::ContractValidate,
        RefusalCode::Other,
    ] {
        let generated = ResponseCode::from_str_name(code.java_name()).unwrap_or_else(|| panic!("{code:?}"));
        assert_eq!(generated as i32, code.java_number(), "{code:?}");
    }
}
