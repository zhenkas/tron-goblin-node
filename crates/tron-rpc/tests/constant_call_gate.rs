//! The latest `triggerConstantContract` runs once inside the committed-read
//! gate on both routes that serve it (HTTP `/wallet/triggerconstantcontract`
//! and JSON-RPC `triggerConstantContract`); the archive call at a height and a
//! state without a gate take none.
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use tower::ServiceExt;
use tron_chainbase::{BlockUndoStore, DynamicPropertiesStore, KvBackend, MemBackend, UndoStoreId};
use tron_index::ArchiveWriter;
use tron_rpc::{ArchiveApiState, EthCallBackends, RpcState};

fn mem() -> Arc<dyn KvBackend> {
    Arc::new(MemBackend::new())
}

const OWNER: &str = "411111111111111111111111111111111111111111";
const CONTRACT: &str = "412222222222222222222222222222222222222222";

/// A state whose gate counts how often it is entered and fails if it is
/// entered again inside itself.
fn state(gated: bool) -> (RpcState, Arc<AtomicUsize>) {
    let accounts = mem();
    let dp = mem();
    DynamicPropertiesStore::new(dp.clone()).save_latest_block_header_number(1);
    let backends = EthCallBackends {
        accounts: accounts.clone(),
        code: mem(),
        storage: mem(),
        witnesses: mem(),
        votes: mem(),
        contract_state: mem(),
        dyn_props: dp.clone(),
        delegated_resources: mem(),
        delegation: mem(),
        contracts: mem(),
        block_index: Some(mem()),
    };
    let archived = vec![(UndoStoreId::Accounts, accounts.clone()), (UndoStoreId::DynProps, dp.clone())];
    let writer = ArchiveWriter::new(mem(), Some(BlockUndoStore::new(mem())), archived.clone());
    writer.check_or_init().unwrap();
    writer.on_block_applied(1, Some(&[])).unwrap();
    let mut s = RpcState::new(accounts, mem(), mem(), mem(), dp, 11_111)
        .with_support_constant(true)
        .with_eth_call_backends(backends)
        .with_archive(ArchiveApiState::new(writer.reader(), archived));
    let entered = Arc::new(AtomicUsize::new(0));
    if gated {
        let inside = Arc::new(AtomicBool::new(false));
        let e = entered.clone();
        s = s.with_committed_read_gate(Arc::new(move |read| {
            e.fetch_add(1, Ordering::SeqCst);
            assert!(!inside.swap(true, Ordering::SeqCst), "the gate is entered inside itself");
            let r = read();
            inside.store(false, Ordering::SeqCst);
            r
        }));
    }
    (s, entered)
}

async fn post(app: axum::Router, path: &str, body: Value) -> Value {
    let res = app
        .oneshot(
            Request::post(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap()
}

fn http_body() -> Value {
    json!({"owner_address": OWNER, "contract_address": CONTRACT, "function_selector": "decimals()"})
}

async fn http(s: &RpcState) -> Value {
    post(tron_rpc::http_rest::router(s.clone()), "/wallet/triggerconstantcontract", http_body()).await
}

async fn json_rpc(s: &RpcState) -> Value {
    let v = post(
        tron_rpc::server::router(s.clone()),
        "/",
        json!({"jsonrpc": "2.0", "id": 1, "method": "triggerConstantContract",
               "params": [{"from": OWNER, "to": CONTRACT, "data": "0x"}]}),
    )
    .await;
    v["result"].clone()
}

fn answered(v: &Value) {
    assert_eq!(v["result"]["result"], json!(true), "{v}");
    assert!(v["constant_result"].is_array(), "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_latest_call_enters_the_gate_once_on_each_route() {
    let (s, entered) = state(true);
    answered(&http(&s).await);
    assert_eq!(entered.load(Ordering::SeqCst), 1, "HTTP");
    answered(&json_rpc(&s).await);
    assert_eq!(entered.load(Ordering::SeqCst), 2, "JSON-RPC");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_call_does_not_enter_the_gate() {
    let (s, entered) = state(true);
    let s = s.with_support_constant(false);
    let v = http(&s).await;
    assert_ne!(v["result"]["result"], json!(true), "{v}");
    assert_eq!(entered.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn without_a_gate_the_latest_call_answers_as_before() {
    let (s, _) = state(false);
    answered(&http(&s).await);
    answered(&json_rpc(&s).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_archive_call_at_a_height_takes_no_gate() {
    let (s, entered) = state(true);
    let mut body = http_body();
    body["block"] = json!(1);
    let v = post(tron_rpc::http_rest::router(s.clone()), "/v1/archive/triggerconstantcontract", body).await;
    assert!(v.get("constant_result").is_some() || v.get("data").is_some(), "{v}");
    assert_eq!(entered.load(Ordering::SeqCst), 0);
}
