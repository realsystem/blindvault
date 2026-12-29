//! HTTP routes. Every route except `/healthz` requires a client certificate; admin routes
//! additionally require the certificate fingerprint to be pinned in `server.toml`.
//!
//! Error bodies are always empty, and "no such secret" and "you are not a recipient" are
//! indistinguishable to the caller (both 404).

use crate::config::Pinned;
use crate::db::{self, Db, NewRevocation, PutOutcome};
use crate::identity::{Peer, PeerIdentity};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{Next, from_fn};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Router};
use bv_crypto::{has_recipient, verify_envelope, verify_revoke};
use bv_proto::canonical::{from_cbor, to_cbor};
use bv_proto::{
    AuditPage, Envelope, MAX_ENVELOPE_BYTES, SignedRevokeRequest, hex32, normalize_serial, now_unix,
};
use serde::Deserialize;
use std::collections::HashSet;
use std::sync::{Arc, PoisonError, RwLock};

/// In-memory copy of the revocation tables, consulted on every request.
#[derive(Debug, Default)]
pub struct RevocationSet {
    serials: HashSet<String>,
    host_ids: HashSet<String>,
}

impl RevocationSet {
    fn add(&mut self, serial: Option<String>, host: Option<String>) {
        self.serials.extend(serial);
        self.host_ids.extend(host);
    }

    fn contains(&self, p: &PeerIdentity) -> bool {
        self.serials.contains(&p.serial)
            || p.host_id
                .is_some_and(|h| self.host_ids.contains(&hex::encode(h)))
    }
}

/// Shared server state.
#[derive(Debug)]
pub struct AppState {
    pub(crate) db: Db,
    pub(crate) revoked: Arc<RwLock<RevocationSet>>,
    pub(crate) pinned: Pinned,
    pub(crate) skew: u64,
}

impl AppState {
    /// Build state, loading persisted revocations into memory.
    ///
    /// # Errors
    /// Database errors, as text.
    pub async fn new(db: Db, pinned: Pinned, skew: u64) -> Result<Arc<Self>, String> {
        let rows = db.run(|c| db::load_revocations(c)).await?;
        let mut set = RevocationSet::default();
        for (serial, host) in rows {
            set.add(serial, host);
        }
        Ok(Arc::new(Self {
            db,
            revoked: Arc::new(RwLock::new(set)),
            pinned,
            skew,
        }))
    }

    fn is_revoked(&self, p: &PeerIdentity) -> bool {
        // A poisoned lock fails closed: treat everyone as revoked.
        self.revoked.read().map_or(true, |s| s.contains(p))
    }

    fn is_admin(&self, p: &PeerIdentity) -> bool {
        self.pinned.admin_cert_fps.contains(&p.fingerprint)
    }
}

/// Build the router.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/v1/secrets/{id}", get(get_secret))
        .route("/v1/admin/secrets/{id}", put(put_secret))
        .route("/v1/admin/revoke", post(revoke))
        .route("/v1/admin/audit", get(audit))
        .route_layer(from_fn(require_certificate))
        .route("/healthz", get(healthz)) // after route_layer: open to everyone
        .layer(DefaultBodyLimit::max(MAX_ENVELOPE_BYTES + 4096))
        .with_state(state)
}

/// Refuse peers without a client certificate before any handler or extractor runs. Handlers
/// that take a body would otherwise wait for (and buffer) it on behalf of an anonymous peer.
async fn require_certificate(req: Request, next: Next) -> Response {
    match req.extensions().get::<Peer>() {
        Some(Peer(Some(_))) => next.run(req).await,
        _ => code(StatusCode::FORBIDDEN),
    }
}

/// What the audit log records for a secret id taken from the URL: the canonical id, or a
/// fixed word. Never raw input, which a hostile host could use to store junk in the log.
fn audit_target(id_hex: &str) -> String {
    hex32(id_hex).map_or_else(|_| "invalid-id".to_string(), hex::encode)
}

fn code(c: StatusCode) -> Response {
    c.into_response()
}

fn cbor(body: Vec<u8>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/cbor")],
        body,
    )
        .into_response()
}

fn internal(e: &str) -> Response {
    tracing::error!(error = %e, "internal error");
    code(StatusCode::INTERNAL_SERVER_ERROR)
}

async fn healthz() -> StatusCode {
    StatusCode::OK
}

/// Audit a denied request by an authenticated peer.
async fn deny(state: &AppState, who: &PeerIdentity, target: String) -> Response {
    let actor = who.actor();
    let r = state
        .db
        .run(move |c| db::append_audit(c, now_unix(), &actor, "ACCESS_DENIED", &target, "DENIED"))
        .await;
    match r {
        Ok(()) => code(StatusCode::FORBIDDEN),
        Err(e) => internal(&e),
    }
}

/// Require an authenticated, non-revoked peer. Anonymous callers get 403 and are not
/// audited (an unauthenticated network peer must not be able to grow the audit log).
async fn authenticate(
    state: &AppState,
    peer: &Peer,
    target: &str,
) -> Result<PeerIdentity, Response> {
    let Some(who) = peer.0.clone() else {
        return Err(code(StatusCode::FORBIDDEN));
    };
    if state.is_revoked(&who) {
        return Err(deny(state, &who, target.to_string()).await);
    }
    Ok(who)
}

async fn authenticate_admin(
    state: &AppState,
    peer: &Peer,
    target: &str,
) -> Result<PeerIdentity, Response> {
    let who = authenticate(state, peer, target).await?;
    if !state.is_admin(&who) {
        return Err(deny(state, &who, target.to_string()).await);
    }
    Ok(who)
}

async fn get_secret(
    State(state): State<Arc<AppState>>,
    Extension(peer): Extension<Peer>,
    Path(id_hex): Path<String>,
) -> Response {
    let target = audit_target(&id_hex);
    let who = match authenticate(&state, &peer, &target).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    let Some(host_id) = who.host_id else {
        return deny(&state, &who, target).await;
    };
    let Ok(id) = hex32(&id_hex) else {
        return code(StatusCode::NOT_FOUND);
    };
    let actor = who.actor();
    let t = target.clone();
    let result = state
        .db
        .run(move |c| {
            let now = now_unix();
            let Some(blob) = db::latest_envelope(c, &id)? else {
                db::append_audit(c, now, &actor, "GET_SECRET", &t, "NOT_FOUND")?;
                return Ok(None);
            };
            // Non-recipients get the same answer as a missing secret.
            let is_recipient = from_cbor::<Envelope>(&blob)
                .map(|e| has_recipient(&e, &host_id))
                .unwrap_or(false);
            if !is_recipient {
                db::append_audit(c, now, &actor, "ACCESS_DENIED", &t, "DENIED")?;
                return Ok(None);
            }
            db::append_audit(c, now, &actor, "GET_SECRET", &t, "OK")?;
            Ok(Some(blob))
        })
        .await;
    match result {
        Ok(Some(blob)) => cbor(blob),
        Ok(None) => code(StatusCode::NOT_FOUND),
        Err(e) => internal(&e),
    }
}

async fn put_secret(
    State(state): State<Arc<AppState>>,
    Extension(peer): Extension<Peer>,
    Path(id_hex): Path<String>,
    body: Bytes,
) -> Response {
    let target = audit_target(&id_hex);
    let who = match authenticate_admin(&state, &peer, &target).await {
        Ok(w) => w,
        Err(r) => return r,
    };
    let Ok(path_id) = hex32(&id_hex) else {
        return code(StatusCode::BAD_REQUEST);
    };
    let Ok(env) = from_cbor::<Envelope>(&body) else {
        return code(StatusCode::BAD_REQUEST);
    };
    // SQLite integers are signed; a larger value would be stored clamped and break the
    // version/epoch ordering checks.
    if env.header.secret_id != path_id
        || env.header.version > i64::MAX as u64
        || env.header.epoch > i64::MAX as u64
    {
        return code(StatusCode::BAD_REQUEST);
    }
    if verify_envelope(&env, &state.pinned.admin_keys).is_err() {
        let actor = who.actor();
        let r = state
            .db
            .run(move |c| db::append_audit(c, now_unix(), &actor, "PUT_SECRET", &target, "DENIED"))
            .await;
        return match r {
            Ok(()) => code(StatusCode::FORBIDDEN),
            Err(e) => internal(&e),
        };
    }
    let actor = who.actor();
    let header = env.header.clone();
    let blob = body.to_vec();
    match state
        .db
        .run(move |c| db::put_envelope(c, &header, &blob, now_unix(), &actor))
        .await
    {
        Ok(PutOutcome::Stored) => code(StatusCode::NO_CONTENT),
        Ok(PutOutcome::Conflict) => code(StatusCode::CONFLICT),
        Err(e) => internal(&e),
    }
}

async fn revoke(
    State(state): State<Arc<AppState>>,
    Extension(peer): Extension<Peer>,
    body: Bytes,
) -> Response {
    let who = match authenticate_admin(&state, &peer, "revoke").await {
        Ok(w) => w,
        Err(r) => return r,
    };
    let Ok(signed) = from_cbor::<SignedRevokeRequest>(&body) else {
        return code(StatusCode::BAD_REQUEST);
    };
    if verify_revoke(&signed, &state.pinned.admin_keys).is_err() {
        return deny(&state, &who, "revoke".into()).await;
    }
    let req = &signed.request;
    let now = now_unix();
    if now.abs_diff(req.timestamp) > state.skew {
        return code(StatusCode::BAD_REQUEST); // stale or replayed
    }
    let serial = match req.cert_serial.as_deref().map(normalize_serial) {
        Some(None) => return code(StatusCode::BAD_REQUEST),
        Some(Some(s)) => Some(s),
        None => None,
    };
    let host = match req.host_id.as_deref().map(hex32) {
        Some(Err(_)) => return code(StatusCode::BAD_REQUEST),
        Some(Ok(h)) => Some(hex::encode(h)),
        None => None,
    };
    if (serial.is_none() && host.is_none()) || req.reason.is_empty() || req.reason.len() > 256 {
        return code(StatusCode::BAD_REQUEST);
    }
    let rev = NewRevocation {
        cert_serial: serial.clone(),
        host_id: host.clone(),
        reason: req.reason.clone(),
        revoked_by: hex::encode(req.signer),
        signature: signed.signature,
    };
    let actor = who.actor();
    let revoked = Arc::clone(&state.revoked);
    let result = state
        .db
        .run(move |c| {
            db::insert_revocation(c, &rev, now, &actor)?;
            // Persisted first, then applied, both in this closure: it runs to completion even
            // if the client disconnects and this handler's future is dropped.
            revoked
                .write()
                .unwrap_or_else(PoisonError::into_inner)
                .add(serial, host);
            Ok(())
        })
        .await;
    match result {
        Ok(()) => code(StatusCode::NO_CONTENT),
        Err(e) => internal(&e),
    }
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    #[serde(default)]
    after_id: u64,
    #[serde(default = "default_limit")]
    limit: u64,
}

fn default_limit() -> u64 {
    500
}

async fn audit(
    State(state): State<Arc<AppState>>,
    Extension(peer): Extension<Peer>,
    Query(q): Query<AuditQuery>,
) -> Response {
    if let Err(r) = authenticate_admin(&state, &peer, "audit").await {
        return r;
    }
    let limit = q.limit.clamp(1, 1000);
    let after = q.after_id;
    match state.db.run(move |c| db::audit_page(c, after, limit)).await {
        Ok((entries, has_more)) => match to_cbor(&AuditPage { entries, has_more }) {
            Ok(b) => cbor(b),
            Err(e) => internal(&e.to_string()),
        },
        Err(e) => internal(&e),
    }
}
