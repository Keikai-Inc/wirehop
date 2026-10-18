//! Replicated documents on iroh-docs, shared by `hop` (the warren netdoc) and
//! Slade (workspace and channel documents).
//!
//! An iroh-docs namespace is a set of signed `(key, author) -> content-hash`
//! entries with last-writer-wins per `(key, author)`; values live in an
//! iroh-blobs store and replicate over gossip. This crate adds what both
//! products need on top:
//!
//! - [`DocStack`]: spawn docs + gossip + blobs on an endpoint, and a router
//!   builder the caller extends with its own ALPNs.
//! - [`Validator`]: an application rule deciding whether an entry written by a
//!   given author is honored (admin-only keys, self-owned keys, ...).
//! - [`list_prefix`] / [`latest`]: JSON reads that skip entries the validator
//!   rejects, tombstones (empty content), and content not yet synced.
//! - [`resume_sync`] / [`spawn_periodic`]: re-affirm sync with known peers.
//!   iroh-docs only starts live sync on `import`; a reopened namespace does not
//!   sync until told to, so a rebooted node must call this.
//!
//! Timestamp-skew refusal is in the vendored iroh-docs (entries more than ten
//! minutes in the future are refused).

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use futures_lite::StreamExt;
use iroh::protocol::{Router, RouterBuilder};
use iroh::{Endpoint, EndpointAddr};
use iroh_blobs::BlobsProtocol;
use iroh_blobs::store::fs::FsStore;
use iroh_docs::api::Doc;
use iroh_docs::protocol::Docs;
use iroh_docs::store::Query;
use iroh_docs::{AuthorId, Entry};
use iroh_gossip::net::Gossip;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub use iroh_docs::{DocTicket, NamespaceId};

/// The iroh-docs engine with its gossip and blob store, on one endpoint.
#[derive(Clone)]
pub struct DocStack {
    pub docs: Docs,
    pub gossip: Gossip,
    pub blobs: FsStore,
    /// This node's default author (persisted in the docs store).
    pub author: AuthorId,
    pub endpoint: Endpoint,
}

impl DocStack {
    /// Spawn the stack persisting under `store_dir` (`blobs/` plus the docs
    /// database). Call [`DocStack::router`] and spawn it to accept peers.
    pub async fn spawn(endpoint: Endpoint, store_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(store_dir)
            .with_context(|| format!("creating doc store dir {}", store_dir.display()))?;
        let blobs = FsStore::load(store_dir.join("blobs")).await.context("loading blobs store")?;
        let gossip = Gossip::builder().spawn(endpoint.clone());
        let docs = Docs::persistent(store_dir.to_path_buf())
            .spawn(endpoint.clone(), (*blobs).clone(), gossip.clone())
            .await
            .context("spawning iroh-docs")?;
        let author = docs.author_default().await.context("default author")?;
        Ok(Self { docs, gossip, blobs, author, endpoint })
    }

    /// A router accepting the docs, gossip and blobs ALPNs. Add your own
    /// protocols with `.accept(...)` and call `.spawn()`; keep the returned
    /// [`Router`] alive for as long as the node serves.
    pub fn router(&self) -> RouterBuilder {
        Router::builder(self.endpoint.clone())
            .accept(iroh_docs::ALPN, self.docs.clone())
            .accept(iroh_gossip::ALPN, self.gossip.clone())
            .accept(iroh_blobs::ALPN, BlobsProtocol::new(&self.blobs, None))
    }

    /// Open a namespace held in the local store.
    pub async fn open(&self, id: NamespaceId) -> Result<Doc> {
        self.docs
            .open(id)
            .await
            .context("opening namespace")?
            .with_context(|| format!("namespace {id} not found in local store"))
    }

    /// Create a new namespace with this node holding the write key.
    pub async fn create(&self) -> Result<Doc> {
        self.docs.create().await.context("creating namespace")
    }

    /// Import a namespace from a ticket (read or write) and start syncing.
    pub async fn import(&self, ticket: DocTicket) -> Result<Doc> {
        self.docs.import(ticket).await.context("importing namespace")
    }

    /// Write `value` as JSON under `key` with this node's author.
    pub async fn put_json<T: Serialize>(&self, doc: &Doc, key: &str, value: &T) -> Result<()> {
        let bytes = serde_json::to_vec(value).context("serializing entry value")?;
        doc.set_bytes(self.author, key.as_bytes().to_vec(), bytes).await.context("writing entry")?;
        Ok(())
    }

    /// Delete `key` for this node's author by writing an empty deletion
    /// marker. It replicates like any other write; [`latest`] treats a newer
    /// marker from any honored author as "absent".
    ///
    /// iroh-docs semantics: an entry at key `k` removes the same author's
    /// older entries whose key starts with `k`, and this marker does too. Never
    /// use a key that is a strict prefix of another key you write (end keys
    /// with a separator or a fixed-length id).
    pub async fn tombstone(&self, doc: &Doc, key: &str) -> Result<()> {
        doc.del(self.author, key.as_bytes().to_vec()).await.context("writing tombstone")?;
        Ok(())
    }
}

/// Decides whether an entry for `key` written by `author` is honored.
pub trait Validator {
    fn honor(&self, key: &[u8], author: AuthorId) -> bool;
}

impl<F: Fn(&[u8], AuthorId) -> bool> Validator for F {
    fn honor(&self, key: &[u8], author: AuthorId) -> bool {
        self(key, author)
    }
}

/// Honor every entry.
pub fn accept_all(_: &[u8], _: AuthorId) -> bool {
    true
}

/// Decode an entry's content as JSON; `None` for a tombstone.
pub async fn decode_entry<T: DeserializeOwned>(blobs: &FsStore, entry: &Entry) -> Result<Option<T>> {
    if entry.content_len() == 0 {
        return Ok(None);
    }
    let bytes = blobs
        .get_bytes(entry.content_hash())
        .await
        .context("reading entry content from blobs")?;
    Ok(Some(serde_json::from_slice(&bytes).context("deserializing entry value")?))
}

/// Every honored, live entry under `prefix`, decoded as `T`.
///
/// An entry whose content has not synced yet, or does not decode, is skipped
/// (and `on_undecodable` is called) rather than failing the whole read: one
/// lagging entry must not empty a roster.
pub async fn list_prefix<T: DeserializeOwned>(
    doc: &Doc,
    blobs: &FsStore,
    prefix: &str,
    validator: &impl Validator,
    on_undecodable: impl Fn(),
) -> Result<Vec<T>> {
    Ok(list_prefix_keyed(doc, blobs, prefix, validator, on_undecodable)
        .await?
        .into_iter()
        .map(|(_, _, v)| v)
        .collect())
}

/// Like [`list_prefix`] but returns `(key, author, value)` for each entry,
/// one per `(key, author)`.
pub async fn list_prefix_keyed<T: DeserializeOwned>(
    doc: &Doc,
    blobs: &FsStore,
    prefix: &str,
    validator: &impl Validator,
    on_undecodable: impl Fn(),
) -> Result<Vec<(Vec<u8>, AuthorId, T)>> {
    let stream = doc.get_many(Query::key_prefix(prefix.as_bytes()).build()).await.context("get_many")?;
    let mut stream = std::pin::pin!(stream);
    let mut out = Vec::new();
    while let Some(entry) = stream.next().await {
        let entry = entry.context("reading entry from stream")?;
        if !validator.honor(entry.key(), entry.author()) {
            continue;
        }
        match decode_entry::<T>(blobs, &entry).await {
            Ok(Some(value)) => out.push((entry.key().to_vec(), entry.author(), value)),
            Ok(None) => {}
            Err(e) => {
                tracing::warn!("hop-doc: skipping entry {} under {prefix}: {e:#}", String::from_utf8_lossy(entry.key()));
                on_undecodable();
            }
        }
    }
    Ok(out)
}

/// The newest honored entry for exactly `key` across all authors, decoded as
/// `T`. A newer honored deletion marker, from any author, hides older values
/// (returns `None`).
pub async fn latest<T: DeserializeOwned>(
    doc: &Doc,
    blobs: &FsStore,
    key: &str,
    validator: &impl Validator,
) -> Result<Option<T>> {
    let query = Query::key_exact(key.as_bytes()).include_empty().build();
    let stream = doc.get_many(query).await.context("get_many")?;
    let mut stream = std::pin::pin!(stream);
    let mut best: Option<Entry> = None;
    while let Some(entry) = stream.next().await {
        let entry = entry.context("reading entry from stream")?;
        if !validator.honor(entry.key(), entry.author()) {
            continue;
        }
        if best.as_ref().is_none_or(|b| entry.timestamp() > b.timestamp()) {
            best = Some(entry);
        }
    }
    match best {
        Some(entry) => decode_entry(blobs, &entry).await,
        None => Ok(None),
    }
}

/// Re-affirm live sync on `doc` with `peers` (excluding `self_id`). Returns how
/// many peers were asked. Best-effort: an unaddressable peer can make
/// `start_sync` error, which is logged, not returned.
pub async fn resume_sync(doc: &Doc, self_id: iroh::EndpointId, peers: Vec<EndpointAddr>) -> usize {
    let mut seen = std::collections::HashSet::new();
    let peers: Vec<EndpointAddr> = peers.into_iter().filter(|p| p.id != self_id && seen.insert(p.id)).collect();
    if peers.is_empty() {
        return 0;
    }
    let n = peers.len();
    if let Err(e) = doc.start_sync(peers).await {
        tracing::debug!("hop-doc: start_sync failed (best-effort): {e:#}");
    }
    n
}

/// Re-fetch content for entries under any of `prefixes` whose blob is not in
/// the local store, from the peers `doc` is currently syncing with. Returns
/// how many blobs were fetched.
///
/// iroh-docs can deliver an entry (key, author, hash) without its content
/// ever arriving, e.g. when a sync with a just-restarted peer is interrupted.
/// Readers skip such entries, so without this heal the value stays invisible
/// until some later write happens to bring it. Each fetch is bounded by
/// `per_blob`.
pub async fn heal_missing_content(
    doc: &Doc,
    blobs: &FsStore,
    endpoint: &Endpoint,
    prefixes: &[&str],
    per_blob: Duration,
) -> usize {
    let providers: Vec<iroh::PublicKey> = match doc.get_sync_peers().await {
        Ok(Some(peers)) => peers.iter().filter_map(|b| iroh::PublicKey::from_bytes(b).ok()).collect(),
        _ => return 0,
    };
    if providers.is_empty() {
        return 0;
    }
    let mut missing = std::collections::HashSet::new();
    for prefix in prefixes {
        let Ok(stream) = doc.get_many(Query::key_prefix(prefix.as_bytes()).build()).await else { continue };
        let mut stream = std::pin::pin!(stream);
        while let Some(Ok(entry)) = stream.next().await {
            if entry.content_len() == 0 {
                continue;
            }
            if blobs.get_bytes(entry.content_hash()).await.is_err() {
                missing.insert(entry.content_hash());
            }
        }
    }
    if missing.is_empty() {
        return 0;
    }
    tracing::warn!("hop-doc: {} entr(ies) missing content locally; re-fetching from {} sync peer(s)", missing.len(), providers.len());
    let downloader = iroh_blobs::api::downloader::Downloader::new(blobs, endpoint);
    let mut fetched = 0;
    for hash in missing {
        let dl = downloader.download(hash, iroh_blobs::api::downloader::Shuffled::new(providers.clone()));
        match tokio::time::timeout(per_blob, dl).await {
            Ok(Ok(())) => fetched += 1,
            Ok(Err(e)) => tracing::debug!("hop-doc: re-fetch of {hash} failed: {e:#}"),
            Err(_) => tracing::debug!("hop-doc: re-fetch of {hash} timed out"),
        }
    }
    fetched
}

/// Run `tick` every `interval` on a background task, forever.
pub fn spawn_periodic<F, Fut>(interval: Duration, mut tick: F) -> tokio::task::JoinHandle<()>
where
    F: FnMut() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            tick().await;
        }
    })
}

#[cfg(test)]
mod tests;
