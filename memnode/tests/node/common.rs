//! What the tests ask the wallet's door with.
use serde_json::Value;
use std::net::SocketAddr;
use tokio::{io::AsyncWriteExt, net::TcpStream};

pub fn hex41(address: &[u8; 21]) -> String {
    hex::encode(address)
}
/// One call of the wallet over HTTP.
pub async fn wallet(at: SocketAddr, path: &str, body: Value) -> Value {
    use tokio::io::AsyncReadExt;
    let body = body.to_string();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: node\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = TcpStream::connect(at).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8(answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").expect("an HTTP answer");
    assert!(head.starts_with("HTTP/1.1 200"), "{path}: {head}");
    serde_json::from_str(body).unwrap_or_else(|_| panic!("{path}: not JSON: {body}"))
}
