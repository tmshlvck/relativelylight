//! The authorization gate — the seam between the `crud` engine (which enforces) and `auth` (which
//! resolves identities). Separate from `auth`, so an app can write a gate over any credential (or
//! pass `Open` when nothing needs gating).
//!
//! A gate is attached **per model** (so it takes no model argument), is handed the request's
//! [`Caller`](crate::authz::Caller), and returns a [`Decision`](crate::authz::Decision). The engine maps `Allow`/`NeedsLogin`/`Denied` → `200`/`401`/`403`; a
//! page handler serves `NeedsLogin` as a redirect to the login page. The gate resolves the caller
//! itself — the identity-resolving presets live in [`crate::auth`](crate::auth) because they need
//! an `Auth` handle; `Open` (allow everything) lives here. See `docs/AUTH.md` §6.

use async_trait::async_trait;
use http::HeaderMap;
use std::sync::{Arc, Mutex};

/// The CRUD operation being authorized.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    List,
    Read,
    Create,
    Update,
    Delete,
}

impl Operation {
    /// Whether this operation mutates data.
    pub fn is_write(self) -> bool {
        matches!(self, Operation::Create | Operation::Update | Operation::Delete)
    }
}

/// A gate's answer. The caller renders it: the `crud` engine maps `Allow`/`NeedsLogin`/`Denied` to
/// `200`/`401`/`403`; a page handler serves `NeedsLogin` as a redirect to the login page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Allow,
    NeedsLogin,
    Denied,
}

/// The request a gate is asked about: its headers, and what has been resolved about it so far. One
/// render or write builds one, and every gate it consults shares it, so a page asking a dozen gates
/// resolves its caller once ([`Auth::identify_caller`](crate::auth::Auth::identify_caller)) and asks
/// each gate once per operation.
pub struct Caller<'a> {
    headers: &'a HeaderMap,
    /// Each gate's answer so far, by model and operation.
    pub(crate) decisions: Mutex<Vec<(String, Operation, Decision)>>,
    /// Each `Auth`'s identity for this request, by the address of its shared state.
    pub(crate) identities: Mutex<Vec<(usize, Option<crate::auth::Identity>)>>,
}

impl<'a> Caller<'a> {
    pub fn new(headers: &'a HeaderMap) -> Self {
        Self { headers, decisions: Mutex::default(), identities: Mutex::default() }
    }

    pub fn headers(&self) -> &'a HeaderMap {
        self.headers
    }
}

/// Authorizes one operation on one model. Attached per model (so no model argument) and handed the
/// [`Caller`], so it can resolve the identity itself (`auth.identify_caller(caller)`) and inspect
/// anything else in the request.
#[async_trait]
pub trait Authz: Send + Sync {
    async fn authorize(&self, op: Operation, caller: &Caller<'_>) -> Decision;
}

/// Everything allowed (no auth). Pass this to `Crud::register` when a model needs no gating.
pub struct Open;

#[async_trait]
impl Authz for Open {
    async fn authorize(&self, _: Operation, _: &Caller<'_>) -> Decision {
        Decision::Allow
    }
}

/// Lets a shared `Arc<dyn Authz>` (or `Arc<G>`) be passed wherever a gate is expected — so the same
/// gate instance can guard several models.
#[async_trait]
impl<T: Authz + ?Sized> Authz for Arc<T> {
    async fn authorize(&self, op: Operation, caller: &Caller<'_>) -> Decision {
        (**self).authorize(op, caller).await
    }
}
