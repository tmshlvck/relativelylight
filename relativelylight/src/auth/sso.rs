//! SSO / OpenID Connect (feature `sso`). Sign users in through an external identity provider
//! (Google, Okta, or any OIDC-compliant corporate IdP) via the Authorization Code flow with PKCE,
//! then map them onto local `auth_user` rows + group memberships.
//!
//! **Group mapping.** A login's local groups are the **union** of two rule tables:
//! - a **global username-pattern table** — `regexp → [groups]` — applied to the resolved username.
//!   This is the fallback for providers that carry no usable group/role claim (e.g. plain Google
//!   OIDC), where all you have to key off is the email/username.
//! - a **per-provider claim table** — `claim-value → [groups]` — applied to each value of the
//!   provider's configured groups claim (e.g. Okta / a corporate IdP that emits group names).
//!
//! On every login the resulting set is **reconciled** onto the user: groups in the set are added,
//! groups the user has but the set doesn't are removed. SSO accounts' groups are therefore fully
//! managed by these rules (don't hand-assign groups to an SSO user — they'll be stripped next login).
//!
//! **Accounts.** An SSO login resolves to an `auth_user` whose `sso_provider` marks it external (no
//! local password / 2FA). With **auto-registration** on for a provider, an unknown user is created on
//! first login; with it off, an admin must pre-create the user and set its `sso_provider` first, else
//! the login is refused. See `docs/AUTH.md`.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;
use crate::middleware::RealIp;
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::{
    reqwest, AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};
use regex::Regex;
use sea_orm::sea_query::{Expr, ExprTrait, Func};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, Set};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::auth::{session, user, Auth};

const TXN_COOKIE: &str = "rl_sso_txn"; // short-lived cookie carrying the in-flight login transaction

/// How long a provider's discovery document (and the signing keys it carries) is reused before being
/// re-fetched. An hour: metadata is near-static, and providers that rotate signing keys publish the new
/// one well before retiring the old, so a stale hour cannot orphan a live token. See [`Discovery`].
const DISCOVERY_TTL: Duration = Duration::from_secs(3600);

/// One OIDC provider the app offers (Google, Okta, a corporate IdP …). Secrets and the group-claim
/// table are configured at app start.
#[derive(Clone)]
pub struct SsoProvider {
    pub(crate) key: String,   // URL segment + `sso_provider` value, e.g. "google"
    pub(crate) label: String, // button label on the login page, e.g. "Google"
    pub(crate) issuer: String, // OIDC issuer URL (used for discovery)
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
    pub(crate) redirect_url: String,
    pub(crate) scopes: Vec<String>,
    /// Claim whose value becomes the local username (default `"preferred_username"`; Google → `"email"`).
    pub(crate) username_claim: String,
    /// Claim holding the provider's group/role values, if any (e.g. `"groups"`). `None` → no claim table.
    pub(crate) groups_claim: Option<String>,
    /// `claim-value → [groups]` table (union'd with the global username table).
    pub(crate) claim_rules: HashMap<String, Vec<String>>,
    /// Create unknown users on first login (typical for a corporate IdP). Off → admin must pre-create.
    pub(crate) auto_register: bool,
    /// Re-authentication must be a sign-in at most this many seconds old (`auth_time`); `None` takes
    /// the round trip as the same account as enough. See [`SsoProvider::reauth_max_age`].
    pub(crate) reauth_max_age: Option<u64>,
}

impl SsoProvider {
    /// A provider keyed by `key` (the `/sso/{key}/…` URL segment and the account's `sso_provider`
    /// value). `issuer` is the OIDC issuer for discovery; `redirect_url` must match what's registered
    /// with the provider and point at `{base_path}/{key}/callback`.
    pub fn new(
        key: impl Into<String>,
        label: impl Into<String>,
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            label: label.into(),
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            redirect_url: redirect_url.into(),
            // `openid` is added automatically by the OIDC flow — don't list it here (avoids a dup).
            scopes: vec!["email".into(), "profile".into()],
            username_claim: "preferred_username".into(),
            groups_claim: None,
            claim_rules: HashMap::new(),
            auto_register: false,
            reauth_max_age: None,
        }
    }

    /// Replace the extra requested scopes (default `email profile`). The `openid` scope is always
    /// added by the OIDC flow, so you don't list it here.
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).filter(|s| s != "openid").collect();
        self
    }

    /// The claim to use as the local username (default `"preferred_username"`; use `"email"` for Google).
    /// It is the account's key, so it must be one the provider doesn't let a user set freely. With
    /// `"email"`, a token whose `email_verified` is `false` is refused.
    pub fn username_claim(mut self, claim: impl Into<String>) -> Self {
        self.username_claim = claim.into();
        self
    }

    /// The claim holding the provider's group/role values (e.g. `"groups"`), to drive the claim table.
    pub fn groups_claim(mut self, claim: impl Into<String>) -> Self {
        self.groups_claim = Some(claim.into());
        self
    }

    /// Add a `claim-value → groups` rule: when the groups claim contains `value`, grant `groups`.
    pub fn claim_group_rule<I, S>(mut self, value: impl Into<String>, groups: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.claim_rules.insert(value.into(), groups.into_iter().map(Into::into).collect());
        self
    }

    /// Create unknown users on first login (default off). Off: an admin must pre-create the user and
    /// set its `sso_provider` to this key before they can sign in.
    pub fn auto_register(mut self, on: bool) -> Self {
        self.auto_register = on;
        self
    }

    /// Make re-authentication **strict** for this provider: the confirmation must carry an `auth_time`
    /// at most `secs` old (requested with `max_age` and the `claims` parameter). Off by default, where
    /// the round trip back as the same account is the confirmation. For providers that re-prompt, not
    /// Google (`docs/AUTH.md` §5b, §5h).
    pub fn reauth_max_age(mut self, secs: u64) -> Self {
        self.reauth_max_age = Some(secs);
        self
    }
}

/// SSO configuration: the global username→group rules plus the registered providers. Built at app
/// start from an [`Auth`] handle (it creates sessions and users, and reconciles groups); merge
/// [`routes`](Sso::routes) into your router and link the login page to `{base_path}/{key}/login`.
#[derive(Clone)]
pub struct Sso {
    pub(crate) auth: Auth,
    pub(crate) base_path: String,
    /// Global `username-regexp → [groups]` table (union'd with each provider's claim table).
    pub(crate) username_rules: Vec<(Regex, Vec<String>)>,
    pub(crate) providers: Vec<SsoProvider>,
    /// Shared discovery cache + HTTP client (see [`Discovery`]). `Arc` so cloning `Sso` — which
    /// [`routes`](Sso::routes) does — shares one cache rather than starting a fresh one per clone.
    discovery: Arc<Mutex<Discovery>>,
}

/// The per-provider discovery cache and the HTTP client used to populate it.
///
/// So `login` and `callback` don't fetch `/.well-known/openid-configuration` per request: that costs two
/// round-trips per sign-in, fails sign-in while the provider is slow, and (`/sso/{key}/login` needs no
/// authentication) lets anyone aim a flood of requests at the provider.
#[derive(Default)]
struct Discovery {
    /// Built once and reused, so TLS setup and the connection pool aren't thrown away per request.
    http: Option<reqwest::Client>,
    /// `provider key → (fetched_at, metadata)`, valid for [`DISCOVERY_TTL`].
    meta: HashMap<String, (Instant, CoreProviderMetadata)>,
}

impl Sso {
    pub fn new(auth: &Auth) -> Self {
        Self {
            auth: auth.clone(),
            base_path: "/sso".into(),
            username_rules: Vec::new(),
            providers: Vec::new(),
            discovery: Arc::new(Mutex::new(Discovery::default())),
        }
    }

    /// Route prefix for the SSO endpoints (default `"/sso"` → `/sso/{key}/login`, `/sso/{key}/callback`).
    pub fn base_path(mut self, path: impl Into<String>) -> Self {
        self.base_path = path.into();
        self
    }

    /// Add a global `username-pattern → groups` rule. `pattern` is a regular expression matched
    /// against the resolved username (anchor it with `^…$` for an exact match). **Panics at startup on
    /// an invalid regex** — this is config, so fail fast.
    pub fn username_group_rule<I, S>(mut self, pattern: &str, groups: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let re = Regex::new(pattern)
            .unwrap_or_else(|e| panic!("invalid SSO username regex {pattern:?}: {e}"));
        self.username_rules.push((re, groups.into_iter().map(Into::into).collect()));
        self
    }

    /// Register a provider.
    pub fn provider(mut self, provider: SsoProvider) -> Self {
        self.providers.push(provider);
        self
    }

    /// One login button per registered provider — `(label, url)` — to render on your login page.
    /// The URL is `{base_path}/{key}/login`.
    pub fn buttons(&self) -> Vec<SsoButton> {
        let base = self.base_path.trim_end_matches('/');
        self.providers
            .iter()
            .map(|p| SsoButton { label: p.label.clone(), url: format!("{base}/{}/login", p.key) })
            .collect()
    }

    /// The SSO routes to merge into your router: `GET {base_path}/{key}/login` (redirect to the
    /// provider), `GET {base_path}/{key}/callback` (exchange the code, map the user, sign in) and
    /// `GET {base_path}/{key}/reauth` (an SSO account confirming it's you, `docs/AUTH.md` §5h).
    ///
    /// It also tells the `Auth` this `Sso` was built from where each provider's confirmation lives, for
    /// its confirm-it's-you blocks.
    pub fn routes(&self) -> Router {
        let base = self.base_path.trim_end_matches('/').to_string();
        let confirm = self
            .providers
            .iter()
            .map(|p| super::SsoConfirmRoute {
                key: p.key.clone(),
                label: p.label.clone(),
                url: format!("{base}/{}/reauth", p.key),
            })
            .collect();
        let _ = self.auth.inner.sso_confirm.set(confirm);
        Router::new()
            .route(&format!("{base}/{{provider}}/login"), get(login))
            .route(&format!("{base}/{{provider}}/callback"), get(callback))
            .route(&format!("{base}/{{provider}}/reauth"), get(reauth))
            .with_state(Arc::new(self.clone()))
    }

    pub(crate) fn find_provider(&self, key: &str) -> Option<&SsoProvider> {
        self.providers.iter().find(|p| p.key == key)
    }
}

/// The groups a login should have: the union of the global username-pattern matches and the provider's
/// claim-table matches over `claim_values` (the provider's groups claim, empty if none).
pub(crate) fn resolve_groups(
    username_rules: &[(Regex, Vec<String>)],
    claim_rules: &HashMap<String, Vec<String>>,
    username: &str,
    claim_values: &[String],
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (re, groups) in username_rules {
        if re.is_match(username) {
            out.extend(groups.iter().cloned());
        }
    }
    for value in claim_values {
        if let Some(groups) = claim_rules.get(value) {
            out.extend(groups.iter().cloned());
        }
    }
    out
}

/// Which groups to add / remove to make `current` equal `desired` (for on-login reconciliation).
pub(crate) fn group_diff(
    current: &BTreeSet<String>,
    desired: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let to_add = desired.difference(current).cloned().collect();
    let to_remove = current.difference(desired).cloned().collect();
    (to_add, to_remove)
}

// ===================== OIDC flow (Authorization Code + PKCE) =====================

/// A login button for the app's login page. Deliberately **not** `#[non_exhaustive]`: an app builds these
/// itself when it needs the button list before `Sso` exists (the login shell is configured on `Auth`,
/// which `Sso` then clones — see `examples/auth`), and two display fields aren't worth a constructor.
pub struct SsoButton {
    pub label: String,
    pub url: String,
}

/// The in-flight login transaction, carried in a short-lived cookie between `login` and `callback`.
#[derive(Serialize, Deserialize)]
struct Txn {
    provider: String,
    csrf: String,  // expected `state` on return
    nonce: String, // bound into the ID token
    pkce: String,  // PKCE code verifier
    /// Set when this is a confirmation (§5h), not a sign-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reauth: Option<ReauthTxn>,
}

/// What a confirmation needs on the way back. The session that asked is named by its **hash**: the
/// cross-site callback arrives without the `Strict` session cookie, and this unsigned cookie must not
/// carry a credential.
#[derive(Serialize, Deserialize)]
struct ReauthTxn {
    session: String,
    back: String,
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// The provider metadata (cached, see [`Discovery`]) + the parsed redirect URL + the shared HTTP client.
/// (The OIDC client itself is constructed inline in each handler — openidconnect's endpoint typestate
/// can't be named through a `fn` return.)
async fn discover(
    sso: &Sso,
    p: &SsoProvider,
) -> Result<(CoreProviderMetadata, RedirectUrl, reqwest::Client), String> {
    let redirect = RedirectUrl::new(p.redirect_url.clone()).map_err(|e| format!("redirect url: {e}"))?;

    // Take the client and any live cache entry under the lock, then release it — the fetch below must
    // not hold a std::sync::Mutex across an await.
    let (http, cached) = {
        let mut d = sso.discovery.lock().map_err(|_| "discovery cache poisoned".to_string())?;
        if d.http.is_none() {
            d.http = Some(
                reqwest::ClientBuilder::new()
                    // Never follow redirects: the URLs here come from configuration and from the
                    // provider's own metadata, so a redirect is something to refuse, not to chase
                    // into the network we happen to be inside (SSRF hardening).
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(|e| format!("http client: {e}"))?,
            );
        }
        let http = d.http.clone().expect("just built");
        let fresh = d
            .meta
            .get(&p.key)
            .filter(|(at, _)| at.elapsed() < DISCOVERY_TTL)
            .map(|(_, m)| m.clone());
        (http, fresh)
    };
    if let Some(meta) = cached {
        return Ok((meta, redirect, http));
    }

    let issuer = IssuerUrl::new(p.issuer.clone()).map_err(|e| format!("issuer url: {e}"))?;
    let meta = CoreProviderMetadata::discover_async(issuer, &http)
        .await
        .map_err(|e| format!("discovery: {e}"))?;
    // A concurrent miss may have inserted already; both fetched the same document, so either wins.
    if let Ok(mut d) = sso.discovery.lock() {
        d.meta.insert(p.key.clone(), (Instant::now(), meta.clone()));
    }
    Ok((meta, redirect, http))
}

/// `GET {base}/{provider}/login` — redirect to the provider's authorization endpoint (PKCE + nonce +
/// CSRF state), stashing the transaction in a short-lived cookie.
async fn login(State(sso): State<Arc<Sso>>, Path(provider): Path<String>, jar: CookieJar) -> Response {
    let Some(p) = sso.find_provider(&provider) else {
        return (StatusCode::NOT_FOUND, "unknown SSO provider").into_response();
    };
    authorize(&sso, p, jar, None).await
}

/// `?back=` on [`reauth`]: the page to return to.
#[derive(Deserialize)]
struct ReauthQuery {
    back: Option<String>,
}

/// `GET {base}/{provider}/reauth[?back=/path]` — an SSO account **confirming it's you**
/// (`docs/AUTH.md` §5h): to the provider and back to `back`, else the `Referer`'s page, else the
/// profile. `auth`'s pages name `back`: one rendered in answer to a refused `POST` sits at that
/// post's URL, which a `GET` can't load. It needs the session, a restricted one too (adding a first
/// factor is re-authenticated). Its `SameSite=Strict` cookie keeps other sites from starting one; a
/// `Lax` one (`Auth::same_site_lax`) is sent on another site's link, so a navigation the browser
/// reports as coming from anywhere but this origin (`Sec-Fetch-Site`) is refused as well.
async fn reauth(
    State(sso): State<Arc<Sso>>,
    Path(provider): Path<String>,
    Query(q): Query<ReauthQuery>,
    headers: HeaderMap,
    jar: CookieJar,
) -> Response {
    let inner = &sso.auth.inner;
    // Another site's (or a sibling host's) link: with a `Lax` cookie it would arrive signed in, and
    // the provider may well answer without asking anyone anything — a confirmation left on a session
    // whoever stole it could spend. A browser that sends no `Sec-Fetch-Site` is let through.
    let site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    if site.is_some_and(|s| s != "same-origin" && s != "none") {
        let msg = "Start the confirmation from this site's own page.";
        return (StatusCode::FORBIDDEN, msg).into_response();
    }
    let Some((who, user)) = super::signed_in(inner, &headers).await else {
        return Redirect::to(super::LOGIN_PATH).into_response();
    };
    let Some(p) = sso.find_provider(&provider) else {
        return (StatusCode::NOT_FOUND, "unknown SSO provider").into_response();
    };
    if user.sso_key() != Some(p.key.as_str()) {
        return (StatusCode::FORBIDDEN, "this account doesn't sign in through that provider").into_response();
    }
    let Some(super::SessionRef(token)) = &who.session else {
        return Redirect::to(super::LOGIN_PATH).into_response();
    };
    let referer = || {
        headers
            .get(axum::http::header::REFERER)
            .and_then(|v| v.to_str().ok())
            .and_then(|r| r.parse::<axum::http::Uri>().ok())
            .and_then(|u| u.path_and_query().map(|pq| pq.as_str().to_string()))
    };
    let back = q
        .back
        .filter(|b| is_local_path(b))
        .or_else(|| referer().filter(|b| is_local_path(b)))
        .unwrap_or_else(|| super::PROFILE_PATH.to_string());
    let txn = ReauthTxn { session: super::sha256_hex(token), back };
    authorize(&sso, p, jar, Some(txn)).await
}

/// Redirect to `p`'s authorization endpoint (PKCE + nonce + CSRF state), the transaction stashed in a
/// short-lived cookie: a sign-in, or with `reauth` a confirmation.
async fn authorize(sso: &Sso, p: &SsoProvider, jar: CookieJar, reauth: Option<ReauthTxn>) -> Response {
    let (meta, redirect, _http) = match discover(sso, p).await {
        Ok(x) => x,
        Err(e) => return (StatusCode::BAD_GATEWAY, format!("SSO provider unavailable: {e}")).into_response(),
    };
    let client = CoreClient::from_provider_metadata(
        meta,
        ClientId::new(p.client_id.clone()),
        Some(ClientSecret::new(p.client_secret.clone())),
    )
    .set_redirect_uri(redirect);
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let mut req = client.authorize_url(
        CoreAuthenticationFlow::AuthorizationCode,
        CsrfToken::new_random,
        Nonce::new_random,
    );
    for s in &p.scopes {
        req = req.add_scope(Scope::new(s.clone()));
    }
    // Strict: ask for a recent sign-in the two standard ways. No `prompt`: Google refuses values it
    // doesn't support, and a confirmation must work wherever a sign-in does.
    if let (Some(_), Some(max)) = (&reauth, p.reauth_max_age) {
        req = req
            .set_max_age(Duration::from_secs(max))
            .add_extra_param("claims", r#"{"id_token":{"auth_time":{"essential":true}}}"#);
    }
    let (auth_url, csrf, nonce) = req.set_pkce_challenge(challenge).url();

    let txn = Txn {
        provider: p.key.clone(),
        csrf: csrf.secret().clone(),
        nonce: nonce.secret().clone(),
        pkce: verifier.secret().clone(),
        reauth,
    };
    let jar = jar.add(txn_cookie(sso, &txn));
    (jar, Redirect::to(auth_url.as_str())).into_response()
}

/// `GET {base}/{provider}/callback` — validate state, exchange the code, verify the ID token, map the
/// user, reconcile groups, and start a session.
async fn callback(
    State(sso): State<Arc<Sso>>,
    Path(provider): Path<String>,
    RealIp(client_ip): RealIp,
    headers: HeaderMap,
    jar: CookieJar,
    Query(q): Query<CallbackQuery>,
) -> Response {
    // Every exit removes the transaction cookie: whatever happened, this transaction is finished, and a
    // rejected one left in place would otherwise sit in the browser for the rest of its ten minutes.
    let txn = read_txn(&jar);
    let jar = jar.remove(Cookie::build(TXN_COOKIE).path("/").build());
    match finish(&sso, &provider, client_ip, &headers, q, txn).await {
        Ok(Continue { session, to, message }) => {
            // The CSRF token rotates with a new session, as at every other sign-in.
            let jar = match session {
                Some(token) => super::with_session(&sso.auth.inner, jar, token).0,
                None => jar,
            };
            continue_to(jar, &to, &message)
        }
        Err((status, msg)) => (status, jar, msg).into_response(),
    }
}

/// Where a callback that got through goes on to ([`continue_to`]), and the session it signed in, if any.
struct Continue {
    session: Option<String>,
    to: String,
    message: String,
}

/// The callback's work, for [`callback`]: `Err` is a refusal, `(status, message)`.
async fn finish(
    sso: &Sso,
    provider: &str,
    client_ip: std::net::IpAddr,
    headers: &HeaderMap,
    q: CallbackQuery,
    txn: Option<Txn>,
) -> Result<Continue, (StatusCode, String)> {
    let refuse = |status: StatusCode, msg: &str| Err((status, msg.to_string()));
    if let Some(err) = q.error {
        return Err((StatusCode::BAD_REQUEST, format!("SSO error from provider: {err}")));
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return refuse(StatusCode::BAD_REQUEST, "missing code/state");
    };
    let Some(txn) = txn else {
        return refuse(StatusCode::BAD_REQUEST, "no or invalid SSO transaction");
    };
    // CSRF: the returned state must match what we issued, for the same provider.
    if txn.provider != provider || txn.csrf != state {
        return refuse(StatusCode::BAD_REQUEST, "SSO state mismatch");
    }
    let Some(p) = sso.find_provider(provider) else {
        return refuse(StatusCode::NOT_FOUND, "unknown SSO provider");
    };

    let (meta, redirect, http) = discover(sso, p)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("SSO provider unavailable: {e}")))?;
    let client = CoreClient::from_provider_metadata(
        meta,
        ClientId::new(p.client_id.clone()),
        Some(ClientSecret::new(p.client_secret.clone())),
    )
    .set_redirect_uri(redirect);
    // Exchange the authorization code (PKCE) for tokens.
    let token = client
        .exchange_code(AuthorizationCode::new(code))
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("token request: {e}")))?
        .set_pkce_verifier(PkceCodeVerifier::new(txn.pkce))
        .request_async(&http)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("token exchange failed: {e}")))?;
    let Some(id_token) = token.id_token() else {
        return refuse(StatusCode::BAD_GATEWAY, "provider returned no ID token");
    };
    // SECURITY: verify signature, issuer, audience, expiry, and the nonce we bound.
    let verifier = client.id_token_verifier();
    if let Err(e) = id_token.claims(&verifier, &Nonce::new(txn.nonce)) {
        return Err((StatusCode::BAD_GATEWAY, format!("ID token verification failed: {e}")));
    }
    // The token is verified; read the (already-authenticated) payload for the configured claims.
    let Some(payload) = id_token_payload(id_token) else {
        return refuse(StatusCode::BAD_GATEWAY, "could not read ID token claims");
    };
    let Some(username) = payload.get(&p.username_claim).and_then(|v| v.as_str()) else {
        return Err((StatusCode::BAD_GATEWAY, format!("ID token has no '{}' claim", p.username_claim)));
    };
    // An address the provider says it hasn't verified is anyone's to type: as the account's key it
    // would sign them in as whoever owns it here, and match the group rules written for that domain.
    if p.username_claim == "email" && payload.get("email_verified") == Some(&serde_json::Value::Bool(false)) {
        return refuse(StatusCode::FORBIDDEN, "the provider has not verified this e-mail address");
    }
    // A confirmation (§5h) ends here, before anything that registers, regroups or signs in.
    if let Some(rt) = txn.reauth {
        return confirm(sso, p, username, &payload, rt).await;
    }
    let claim_values = p
        .groups_claim
        .as_ref()
        .and_then(|gc| payload.get(gc))
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>())
        .unwrap_or_default();

    let inner = &sso.auth.inner;
    let db = &inner.db;
    let user = resolve_user(db, p, username).await?;
    let desired = resolve_groups(&sso.username_rules, &p.claim_rules, username, &claim_values);
    reconcile_groups(db, &user.username, user.id, &desired).await;
    // An SSO account may have this site's TOTP too (§5m, `Auth::sso_level`): then the provider's
    // callback is the first step, and the session is half-authenticated until the code.
    let needs_totp = user.has_totp();
    let method = super::session::Method::Sso;
    let Some((token, to)) =
        super::open_login(inner, &user, needs_totp, method, None, headers, client_ip).await
    else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "session error");
    };
    let message = if needs_totp { "Signed in. One more step." } else { "Signed in." };
    Ok(Continue { session: Some(token), to, message: message.into() })
}

/// Leave the callback for `to`, a path of this site, by a page that navigates itself: the provider sent
/// the browser here, so a redirect would still be cross-site and arrive without the `SameSite=Strict`
/// session cookie. A navigation this page starts is same-site.
fn continue_to(jar: CookieJar, to: &str, message: &str) -> Response {
    let to = crate::html::esc(to);
    let message = crate::html::esc(message);
    let page = format!(
        "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={to}\">\
         <title>{message}</title><p>{message} <a href=\"{to}\">Continue</a></p>"
    );
    (jar, axum::response::Html(page)).into_response()
}

/// The end of a confirmation (§5h): the provider's account must own the session that asked (found by the
/// transaction's hash) and, if strict, have signed in recently. That session then holds a one-use
/// confirmation.
async fn confirm(
    sso: &Sso,
    p: &SsoProvider,
    username: &str,
    payload: &serde_json::Value,
    rt: ReauthTxn,
) -> Result<Continue, (StatusCode, String)> {
    let inner = &sso.auth.inner;
    let refuse = |msg: String| Err((StatusCode::FORBIDDEN, msg));
    let account = match find_user_ci(&inner.db, username).await? {
        Some(u) if u.is_active && u.sso_key() == Some(p.key.as_str()) => u,
        _ => return refuse("That sign-in isn't an account of this site. Nothing was confirmed.".into()),
    };
    let sessions = session::Entity::find()
        .filter(session::Column::UserId.eq(account.id))
        .all(&inner.db)
        .await
        .unwrap_or_default();
    let asked = sessions.into_iter().find(|s| {
        super::sha256_hex(&s.id) == rt.session && inner.session_live(s) && !s.awaiting_totp
    });
    let Some(asked) = asked else {
        return refuse(
            "That sign-in isn't the account signed in here, or your session has ended. Nothing was \
             confirmed."
                .into(),
        );
    };
    if let Some(max) = p.reauth_max_age {
        // A minute either way for the two clocks; a provider that sent no `auth_time` proves nothing.
        let now = super::now_secs();
        let max = i64::try_from(max).unwrap_or(i64::MAX);
        let fresh = payload
            .get("auth_time")
            .and_then(|v| v.as_f64())
            .map(|t| t as i64)
            .is_some_and(|t| t <= now + 60 && now.saturating_sub(t) <= max.saturating_add(60));
        if !fresh {
            return refuse(format!(
                "{} didn't confirm a recent sign-in, so nothing was confirmed. Sign in to {} again, then retry.",
                p.label, p.label
            ));
        }
    }
    if inner.record_sso_confirmation(&asked.id).await.is_err() {
        return Err((StatusCode::INTERNAL_SERVER_ERROR, "could not record the confirmation".into()));
    }
    let to = if is_local_path(&rt.back) { rt.back } else { super::PROFILE_PATH.to_string() };
    Ok(Continue { session: None, to, message: format!("Confirmed with {}.", p.label) })
}

/// Find the SSO user for `username`, honoring the provider binding and auto-registration policy.
async fn resolve_user(
    db: &sea_orm::DatabaseConnection,
    p: &SsoProvider,
    username: &str,
) -> Result<user::Model, (StatusCode, String)> {
    // The username came from the (verified) ID token, but still sanity-check it before it becomes an
    // identity key — a misconfigured claim mapping could yield an empty/oversized/control-laden value.
    if let Err(e) = super::valid_username(username) {
        return Err((StatusCode::BAD_GATEWAY, format!("ID token username claim is invalid: {e}")));
    }
    if let Some(u) = find_user_ci(db, username).await? {
        // A disabled account is refused before anything is written (groups, `last_login_at`, a
        // session), as the password path refuses it in `verify_credentials`.
        if !u.is_active {
            return Err((StatusCode::FORBIDDEN, "account is disabled".into()));
        }
        return match u.sso_key() {
            Some(key) if key == p.key => Ok(u),
            Some(_) => Err((StatusCode::FORBIDDEN, "account is bound to a different SSO provider".into())),
            None => Err((StatusCode::FORBIDDEN, "this is a local (password) account, not SSO".into())),
        };
    }
    if !p.auto_register {
        return Err((StatusCode::FORBIDDEN, "no such SSO account — an admin must create it first".into()));
    }
    let created = user::ActiveModel {
        username: Set(username.to_string()),
        password_hash: Set(String::new()), // no password → no local login
        must_change_password: Set(false),  // …and so nothing to change
        is_active: Set(true),
        sso_provider: Set(Some(p.key.clone())),
        ..Default::default()
    }
    .insert(db)
    .await;
    match created {
        Ok(u) => Ok(u),
        // Two first logins for the same new user can race on the unique index. The loser re-reads
        // rather than failing: the row the winner wrote is the row it wanted.
        Err(_) => match find_user_ci(db, username).await? {
            Some(u) if u.is_active => Ok(u),
            Some(_) => Err((StatusCode::FORBIDDEN, "account is disabled".into())),
            None => Err((StatusCode::INTERNAL_SERVER_ERROR, "could not create the SSO account".into())),
        },
    }
}

/// Find a user by username, **case-insensitively** — the SSO path only.
///
/// The username arrives as a provider claim, and providers are not consistent about case: an IdP that
/// emits `Alice@corp.com` where it once emitted `alice@corp.com` would otherwise miss the existing
/// account, and with auto-registration on it would create a second one — two accounts, two group sets,
/// one human. Matching case-insensitively also means a local account can still be *recognised* (and so
/// correctly refused) whatever case the claim arrives in.
///
/// Ties are broken by lowest id and are only possible for rows that predate this: nothing here creates a
/// pair differing solely by case. Local password login still matches exactly — changing that is a
/// behaviour break for every existing account, and is not this function's business.
async fn find_user_ci(
    db: &sea_orm::DatabaseConnection,
    username: &str,
) -> Result<Option<user::Model>, (StatusCode, String)> {
    user::Entity::find()
        .filter(
            Expr::expr(Func::lower(Expr::col(user::Column::Username))).eq(username.to_lowercase()),
        )
        .order_by_asc(user::Column::Id)
        .one(db)
        .await
        // Deliberately generic: this reaches an unauthenticated caller, and a `DbErr` renders as SQL and
        // schema detail.
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "account lookup failed".into()))
}

/// Make the user's group memberships exactly `desired` (add missing, remove extras).
async fn reconcile_groups(
    db: &sea_orm::DatabaseConnection,
    username: &str,
    user_id: i32,
    desired: &BTreeSet<String>,
) {
    let current: BTreeSet<String> = super::groups_of(db, user_id).await.into_iter().collect();
    let (add, remove) = group_diff(&current, desired);
    for g in add {
        let _ = super::add_to_group(db, username, &g).await;
    }
    for g in remove {
        let _ = super::remove_from_group(db, username, &g).await;
    }
}

/// The verified ID token's payload as JSON (to read the configured username / groups claims). The
/// token's signature + nonce were already checked by `id_token.claims(...)`; here we just decode the
/// same token's payload segment.
fn id_token_payload(id_token: &openidconnect::core::CoreIdToken) -> Option<serde_json::Value> {
    let jwt = serde_json::to_value(id_token).ok()?; // IdToken serializes to the compact JWT string
    let jwt = jwt.as_str()?;
    let payload = jwt.split('.').nth(1)?;
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Build the short-lived transaction cookie (base64 JSON; HttpOnly; SameSite=Lax so it survives the
/// top-level redirect back from the provider).
///
/// **Why it isn't signed, deliberately.** The cookie carries the `state`, the `nonce` and the PKCE
/// verifier in the clear, so the `state` check compares two values that both came from the same cookie:
/// anyone able to *write* a cookie for this host can supply a transaction of their choosing. Signing it
/// would prevent forgery — and buy nothing, because an attacker never needs to forge one. `GET
/// {base}/{key}/login` hands a genuine, freshly-minted transaction to whoever asks, so they can obtain a
/// valid cookie together with its matching `state`/`nonce`/verifier and plant *that*. A key to manage,
/// for no change in what an attacker can do.
///
/// So the protection rests on the same assumption as the double-submit CSRF token (`docs/AUTH.md` §7):
/// a cross-site attacker can neither read your cookies nor set one for your host. What the assumption
/// buys, and what it costs if it fails, is written down in §5b.
fn txn_cookie(sso: &Sso, txn: &Txn) -> Cookie<'static> {
    let json = serde_json::to_vec(txn).unwrap_or_default();
    let value = URL_SAFE_NO_PAD.encode(json);
    Cookie::build((TXN_COOKIE, value))
        .http_only(true)
        .same_site(SameSite::Lax)
        .path("/")
        .secure(sso.auth.inner.secure_cookies)
        .max_age(time::Duration::minutes(10))
        .build()
}

fn read_txn(jar: &CookieJar) -> Option<Txn> {
    let raw = jar.get(TXN_COOKIE)?.value().to_string();
    let bytes = URL_SAFE_NO_PAD.decode(raw).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Whether `path` is a path on this site (`/…`), safe to redirect to: not `//host` or `/\host`, which a
/// browser reads as another origin. The confirmation's `back`.
fn is_local_path(path: &str) -> bool {
    // No backslash or control character anywhere: a browser drops tabs and newlines from a URL and
    // reads `\` as `/`, so `/\t/evil.example` would land on `//evil.example`.
    path.starts_with('/')
        && !path.starts_with("//")
        && !path.chars().any(|c| c == '\\' || c.is_control())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules() -> Vec<(Regex, Vec<String>)> {
        vec![
            (Regex::new(r"@example\.com$").unwrap(), vec!["staff".into()]),
            (Regex::new(r"^admin@").unwrap(), vec!["admin".into()]),
        ]
    }

    #[test]
    fn username_rules_union() {
        let claim_rules = HashMap::new();
        // Matches both @example.com and ^admin@ → union {staff, admin}.
        let g = resolve_groups(&rules(), &claim_rules, "admin@example.com", &[]);
        assert_eq!(g, BTreeSet::from(["admin".to_string(), "staff".to_string()]));
        // Matches only the domain rule.
        let g = resolve_groups(&rules(), &claim_rules, "bob@example.com", &[]);
        assert_eq!(g, BTreeSet::from(["staff".to_string()]));
        // Matches nothing.
        let g = resolve_groups(&rules(), &claim_rules, "bob@other.org", &[]);
        assert!(g.is_empty());
    }

    #[test]
    fn claim_rules_union_with_username_rules() {
        let mut claim_rules = HashMap::new();
        claim_rules.insert("eng-admins".to_string(), vec!["admin".to_string()]);
        claim_rules.insert("eng".to_string(), vec!["editors".to_string()]);
        // Domain rule (staff) unions with two matched claim values (admin, editors); "other" ignored.
        let g = resolve_groups(
            &rules(),
            &claim_rules,
            "dev@example.com",
            &["eng".into(), "eng-admins".into(), "other".into()],
        );
        assert_eq!(
            g,
            BTreeSet::from(["admin".to_string(), "editors".to_string(), "staff".to_string()])
        );
    }

    #[test]
    fn diff_adds_and_removes() {
        let current = BTreeSet::from(["staff".to_string(), "old".to_string()]);
        let desired = BTreeSet::from(["staff".to_string(), "admin".to_string()]);
        let (add, remove) = group_diff(&current, &desired);
        assert_eq!(add, vec!["admin".to_string()]); // in desired, not current
        assert_eq!(remove, vec!["old".to_string()]); // in current, not desired
    }
}
