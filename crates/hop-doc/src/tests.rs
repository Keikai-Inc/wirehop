use super::*;
use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Member {
    name: String,
}

async fn node(dir: &Path) -> (DocStack, Router) {
    let opts = hop_net::EndpointOptions {
        relays: hop_net::Relays::Disabled,
        alpns: vec![],
        online_timeout: Duration::from_secs(1),
        local_discovery: false,
        port: None,
        ..Default::default()
    };
    let ep = hop_net::bind(iroh::SecretKey::generate(&mut rand::rng()), &opts).await.unwrap();
    let stack = DocStack::spawn(ep, dir).await.unwrap();
    let router = stack.router().spawn();
    (stack, router)
}

#[tokio::test]
async fn validated_reads_tombstones_and_latest() {
    let dir = tempfile::tempdir().unwrap();
    let (stack, _router) = node(dir.path()).await;
    let doc = stack.create().await.unwrap();

    stack.put_json(&doc, "member/a", &Member { name: "ann".into() }).await.unwrap();
    stack.put_json(&doc, "member/b", &Member { name: "bob".into() }).await.unwrap();
    stack.put_json(&doc, "other/x", &Member { name: "x".into() }).await.unwrap();

    let all: Vec<Member> = list_prefix(&doc, &stack.blobs, "member/", &accept_all, || {}).await.unwrap();
    assert_eq!(all.len(), 2);

    let me = stack.author;
    let reject_me = move |_: &[u8], a: AuthorId| a != me;
    let none: Vec<Member> = list_prefix(&doc, &stack.blobs, "member/", &reject_me, || {}).await.unwrap();
    assert!(none.is_empty(), "validator applied");

    stack.put_json(&doc, "member/a", &Member { name: "ann2".into() }).await.unwrap();
    let a: Option<Member> = latest(&doc, &stack.blobs, "member/a", &accept_all).await.unwrap();
    assert_eq!(a.unwrap().name, "ann2");

    stack.tombstone(&doc, "member/a").await.unwrap();
    let a: Option<Member> = latest(&doc, &stack.blobs, "member/a", &accept_all).await.unwrap();
    assert!(a.is_none(), "tombstone hides the value");
    let left: Vec<Member> = list_prefix(&doc, &stack.blobs, "member/", &accept_all, || {}).await.unwrap();
    assert_eq!(left, vec![Member { name: "bob".into() }]);
}

#[tokio::test]
async fn reopen_after_restart_keeps_entries() {
    let dir = tempfile::tempdir().unwrap();
    let id = {
        let (stack, router) = node(dir.path()).await;
        let doc = stack.create().await.unwrap();
        stack.put_json(&doc, "k", &Member { name: "persisted".into() }).await.unwrap();
        let id = doc.id();
        doc.close().await.unwrap();
        router.shutdown().await.unwrap();
        drop(stack);
        id
    };
    let (stack, _router) = node(dir.path()).await;
    let doc = stack.open(id).await.unwrap();
    let v: Option<Member> = latest(&doc, &stack.blobs, "k", &accept_all).await.unwrap();
    assert_eq!(v.unwrap().name, "persisted");
}

#[tokio::test]
async fn two_nodes_converge_through_a_ticket() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (a, _ra) = node(da.path()).await;
    let (b, _rb) = node(db.path()).await;
    let doc_a = a.create().await.unwrap();
    a.put_json(&doc_a, "member/a", &Member { name: "ann".into() }).await.unwrap();

    let ticket = doc_a
        .share(
            iroh_docs::api::protocol::ShareMode::Write,
            iroh_docs::api::protocol::AddrInfoOptions::RelayAndAddresses,
        )
        .await
        .unwrap();
    let doc_b = b.import(ticket).await.unwrap();
    b.put_json(&doc_b, "member/b", &Member { name: "bob".into() }).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let on_a: Vec<Member> = list_prefix(&doc_a, &a.blobs, "member/", &accept_all, || {}).await.unwrap();
        let on_b: Vec<Member> = list_prefix(&doc_b, &b.blobs, "member/", &accept_all, || {}).await.unwrap();
        if on_a.len() == 2 && on_b.len() == 2 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "no convergence: a={on_a:?} b={on_b:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
