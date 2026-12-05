//! Negative-path tests for `auth` — the "wrong credentials / wrong session / wrong user must be
//! rejected" half of the contract. The positive paths are exercised by the examples and by a handful
//! of controls here (a correct login, a correct TOTP code) that keep the negatives from being vacuous.
//!
//! They run against a fresh in-memory SQLite database and drive the real [`Auth::routes`] router with
//! `tower`'s `oneshot`, so what's under test is the shipped HTTP behavior, not a re-implementation.
//! Each test names the security property it pins:
//!
//! - **sessions** — a cookie only authenticates while its row is live, unexpired, past the second
//!   factor, and its user is active (`identify` is the only authn entry point).
//! - **login** — bad password / unknown user / inactive account / SSO account are all rejected with
//!   `401` and no session cookie.
//! - **TOTP** — a wrong or foreign code never completes the half-authenticated session, and a wrong
//!   code during enrolment never activates 2FA.
//! - **profile** — a password change needs the current password; resetting *another* user's password
//!   or disabling their 2FA needs a manager group, and a rejected request changes nothing.
//! - **gates** — every preset's decision for anonymous / non-member / member callers, including that
//!   an expired, half-authenticated, or deactivated session is treated as anonymous.

use super::*;
use crate::auth::lockout::Lockout;
use crate::authz::{Caller, Decision, Operation};
use crate::validate::PasswordPolicy;
use axum::body::Body;
use axum::http::{header, Request};
use sea_orm::Database;
use tower::ServiceExt; // oneshot

const PW: &str = "correct-horse-battery-staple";
/// A second *acceptable* password. It has to satisfy the default policy (§5g) like any other — the
/// suite changes passwords constantly, and a fixture the policy refuses would fail every one of those
/// tests for the wrong reason.
const OTHER_PW: &str = "trombone-hedgehog-marmalade";
/// A password the default policy refuses, for the tests that are *about* the policy: seven characters,
/// and `hunter` with a digit stuck on the end is on the common-value list twice over.
const WEAK_PW: &str = "hunter2";
/// The CSRF token the fixture's posts carry. Double-submit is stateless — what matters is that the
/// cookie and the submitted value agree, so a test can pick the value.
const CSRF: &str = "5cbf19b46ff34d0a8de0dcbe12b6b7e2c0c1a5f4b3e2d1c0b9a8978685746352";

// ===================== Fixture =====================

/// A configured `Auth` over a fresh in-memory DB, plus its router.
struct Fx {
    db: DatabaseConnection,
    auth: Auth,
    app: Router,
}

impl Fx {
    async fn new() -> Fx {
        Fx::build(Lockout::default(), |a| a).await
    }

    /// As [`Fx::new`], with a chance to configure `Auth` before it's cloned into the router (the
    /// builders need sole ownership of the inner `Arc`).
    async fn with(configure: impl FnOnce(Auth) -> Auth) -> Fx {
        Fx::build(Lockout::default(), configure).await
    }

    /// As [`Fx::new`] with a specific lockout policy (it is a `new` argument, not a builder).
    async fn with_lockout(lockout: Lockout) -> Fx {
        Fx::build(lockout, |a| a).await
    }

    /// As [`Fx::new`] but behind a **trusted proxy**, so the middleware believes forwarded headers.
    async fn behind_proxy(lockout: Lockout) -> Fx {
        Fx::build_with(lockout, |a| a, true).await
    }

    async fn build(lockout: Lockout, configure: impl FnOnce(Auth) -> Auth) -> Fx {
        Fx::build_with(lockout, configure, false).await
    }

    async fn build_with(
        lockout: Lockout,
        configure: impl FnOnce(Auth) -> Auth,
        trust_proxy: bool,
    ) -> Fx {
        let db = Database::connect("sqlite::memory:").await.expect("sqlite in-memory");
        migrate(&db).await.expect("migrate");
        let auth = configure(Auth::new(db.clone(), lockout).secure_cookies(false));
        // The address-resolving layer, exactly as an app must apply it — `auth`'s login routes answer
        // 500 without it, so every test here is also a standing check that it's wired.
        let app = auth.routes().layer(axum::middleware::from_fn_with_state(
            crate::middleware::TrustProxy(trust_proxy),
            crate::middleware::resolve_real_ip,
        ));
        Fx { db, auth, app }
    }

    /// Add an active local user with password [`PW`]; returns its id.
    async fn user(&self, username: &str) -> i32 {
        create_user(&self.db, username, PW).await.expect("create_user");
        self.row(username).await.id
    }

    /// Add an active local user who is a member of `group`; returns its id.
    async fn user_in(&self, username: &str, group: &str) -> i32 {
        let id = self.user(username).await;
        add_to_group(&self.db, username, group).await.expect("add_to_group");
        id
    }

    async fn row(&self, username: &str) -> user::Model {
        user::Entity::find()
            .filter(user::Column::Username.eq(username))
            .one(&self.db)
            .await
            .expect("query")
            .expect("user exists")
    }

    async fn update_user(&self, username: &str, edit: impl FnOnce(&mut user::ActiveModel)) {
        let mut am: user::ActiveModel = self.row(username).await.into();
        edit(&mut am);
        am.update(&self.db).await.expect("update user");
    }

    async fn deactivate(&self, username: &str) {
        self.update_user(username, |am| am.is_active = Set(false)).await;
    }

    /// Turn `username` into an SSO account (no local password / 2FA).
    async fn make_sso(&self, username: &str, provider: &str) {
        self.update_user(username, |am| am.sso_provider = Set(Some(provider.into()))).await;
    }

    /// Switch 2FA on for `username`, returning the active secret.
    async fn enable_totp(&self, username: &str) -> String {
        let secret = totp::generate_secret();
        let s = secret.clone();
        self.update_user(username, move |am| am.totp_secret = Set(Some(s))).await;
        secret
    }

    /// Whether `password` still authenticates `username` (used to assert a rejected change was a
    /// no-op — a `403`/`400` that silently wrote anyway would be the real bug).
    async fn password_works(&self, username: &str, password: &str) -> bool {
        verify_password(&self.row(username).await.password_hash, password)
    }

    /// A login post carrying `X-Forwarded-For`, as a proxy would send it.
    async fn post_forwarded(&self, xff: &str, username: &str, password: &str) -> Resp {
        self.post_with_header("x-forwarded-for", xff, username, password).await
    }

    /// A login post carrying a CDN-style client header (for the custom-resolver test).
    async fn post_cdn(&self, ip: &str, username: &str, password: &str) -> Resp {
        self.post_with_header("cf-connecting-ip", ip, username, password).await
    }

    /// A login post with one extra header, plus a socket peer (`127.0.0.1`) — so a test can tell which
    /// of the two the lockout actually counted.
    async fn post_with_header(&self, name: &str, value: &str, username: &str, password: &str) -> Resp {
        let (body, cookie) =
            self.browser_post(&form(&[("username", username), ("password", password)]), None);
        let mut req = self
            .req("POST", "/login", Some(&cookie))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(name, value)
            .body(Body::from(body))
            .unwrap();
        let addr: std::net::SocketAddr = "127.0.0.1:9999".parse().unwrap();
        req.extensions_mut().insert(axum::extract::ConnectInfo(addr));
        self.send(req).await
    }

    /// The account's lockout row, if it has one.
    async fn lockout_row(&self, username: &str) -> Option<lockout::username_entity::Model> {
        lockout::username_entity::Entity::find_by_id(username.to_lowercase())
            .one(&self.db)
            .await
            .expect("query")
    }

    async fn session_row(&self, token: &str) -> Option<session::Model> {
        session::Entity::find_by_id(token.to_string()).one(&self.db).await.expect("query")
    }

    /// A live, fully authenticated session for `username` (the shortcut the login tests avoid).
    async fn session_for(&self, username: &str) -> String {
        let id = self.row(username).await.id;
        create_session_row(&self.db, id, now_secs() + 3600, false).await
    }

    /// `Cookie:` header value carrying `token` under the configured session cookie name.
    fn cookie(&self, token: &str) -> String {
        format!("{}={token}", self.auth.session_cookie_name())
    }

    fn headers(&self, cookie: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(c) = cookie {
            h.insert(header::COOKIE, c.parse().unwrap());
        }
        h
    }

    /// `identify` for a request carrying `token`.
    async fn identify_token(&self, token: &str) -> Option<Identity> {
        self.auth.identify(&self.headers(Some(&self.cookie(token)))).await
    }

    async fn get(&self, path: &str, cookie: Option<&str>) -> Resp {
        self.send(self.req("GET", path, cookie).body(Body::empty()).unwrap()).await
    }

    /// Post as a browser filling in one of our forms: the body carries the hidden `_csrf` field and
    /// the request carries the matching token cookie. Use [`post_raw`](Fx::post_raw) to post without
    /// one (that's what the CSRF tests do).
    async fn post(&self, path: &str, form: &str, cookie: Option<&str>) -> Resp {
        let (body, cookie) = self.browser_post(form, cookie);
        self.post_raw(path, &body, Some(&cookie)).await
    }

    /// As [`post`](Fx::post), but the request also carries a socket peer, as it would behind
    /// `into_make_service_with_connect_info` — that's where the per-IP limiter gets its address.
    async fn post_from(&self, path: &str, form: &str, cookie: Option<&str>, peer: &str) -> Resp {
        let (body, cookie) = self.browser_post(form, cookie);
        let mut req = self
            .req("POST", path, Some(&cookie))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let addr: std::net::SocketAddr = peer.parse().expect("peer address");
        req.extensions_mut().insert(axum::extract::ConnectInfo(addr));
        self.send(req).await
    }

    /// The body + cookie header a browser would send for one of our forms (hidden `_csrf` + cookie).
    fn browser_post(&self, form: &str, cookie: Option<&str>) -> (String, String) {
        let body = if form.is_empty() {
            format!("{}={CSRF}", crate::csrf::FIELD)
        } else {
            format!("{form}&{}={CSRF}", crate::csrf::FIELD)
        };
        let csrf_cookie = format!("{}={CSRF}", self.auth.csrf().cookie());
        let cookie = match cookie {
            Some(c) => format!("{c}; {csrf_cookie}"),
            None => csrf_cookie,
        };
        (body, cookie)
    }

    /// Try to log in with the wrong password `n` times, returning the last response.
    async fn fail_login(&self, username: &str, n: usize) -> Resp {
        let mut last = None;
        for _ in 0..n {
            last = Some(
                self.post("/login", &form(&[("username", username), ("password", "wrong")]), None)
                    .await,
            );
        }
        last.expect("at least one attempt")
    }

    /// Log in with the *correct* password.
    async fn try_login(&self, username: &str) -> Resp {
        self.post("/login", &form(&[("username", username), ("password", PW)]), None).await
    }

    /// Post exactly what's given — nothing added, so the CSRF check sees only what the caller sent.
    async fn post_raw(&self, path: &str, form: &str, cookie: Option<&str>) -> Resp {
        let req = self
            .req("POST", path, cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(form.to_string()))
            .unwrap();
        self.send(req).await
    }

    fn req(&self, method: &str, path: &str, cookie: Option<&str>) -> axum::http::request::Builder {
        let mut b = Request::builder().method(method).uri(path);
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        b
    }

    async fn send(&self, mut req: Request<Body>) -> Resp {
        // A real server always supplies this (`into_make_service_with_connect_info`), and without it the
        // address middleware correctly refuses the request — so the fixture supplies it too, unless a
        // test deliberately set its own.
        if req.extensions().get::<axum::extract::ConnectInfo<std::net::SocketAddr>>().is_none() {
            let addr: std::net::SocketAddr = "127.0.0.1:9999".parse().unwrap();
            req.extensions_mut().insert(axum::extract::ConnectInfo(addr));
        }
        let res = self.app.clone().oneshot(req).await.expect("router response");
        let status = res.status();
        let headers = res.headers().clone();
        let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.expect("body");
        Resp { status, headers, body: String::from_utf8_lossy(&body).into_owned() }
    }
}

/// Insert a session row directly — the only way to forge the states a client can't reach through the
/// login flow (expired, half-authenticated, orphaned). `last_seen_at` is stamped *now*, so the idle
/// clock is satisfied and the row's liveness turns purely on `expires_at`;
/// [`create_idle_session_row`] is the variant for testing the other clock.
async fn create_session_row(
    db: &DatabaseConnection,
    user_id: i32,
    expires_at: i64,
    awaiting_totp: bool,
) -> String {
    create_session_row_seen(db, user_id, expires_at, now_secs(), awaiting_totp).await
}

/// As [`create_session_row`], but with an explicit `last_seen_at` — for driving the **idle** timeout
/// independently of the absolute one.
async fn create_session_row_seen(
    db: &DatabaseConnection,
    user_id: i32,
    expires_at: i64,
    last_seen_at: i64,
    awaiting_totp: bool,
) -> String {
    let token = crate::csrf::random_token();
    session::ActiveModel {
        id: Set(token.clone()),
        user_id: Set(user_id),
        expires_at: Set(expires_at),
        last_seen_at: Set(last_seen_at),
        awaiting_totp: Set(awaiting_totp),
        method: Set(session::Method::Password.as_str().into()),
        passkey_class: Set(None),
        reauth_until: Set(None),
    }
    .insert(db)
    .await
    .expect("insert session");
    token
}

struct Resp {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Resp {
    fn location(&self) -> Option<&str> {
        self.headers.get(header::LOCATION)?.to_str().ok()
    }

    /// Every `Set-Cookie` value on the response.
    fn set_cookies(&self) -> Vec<&str> {
        self.headers.get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).collect()
    }

    /// The session token the response hands out, if any (ignoring a removal, which has an empty value).
    fn session_token(&self, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        self.set_cookies().iter().find_map(|c| {
            let rest = c.strip_prefix(&prefix)?;
            let value = rest.split(';').next().unwrap_or("");
            (!value.is_empty()).then(|| value.to_string())
        })
    }

    /// Assert this is a redirect to `path`.
    fn assert_redirect(&self, path: &str) {
        assert!(
            self.status.is_redirection(),
            "expected a redirect to {path}, got {} — body: {}",
            self.status,
            self.body
        );
        assert_eq!(self.location(), Some(path), "wrong redirect target");
    }
}

// ===================== Sessions: what a cookie is worth =====================

#[tokio::test]
async fn no_or_unusable_cookie_does_not_identify() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let token = fx.session_for("alice").await;

    // No cookie header at all.
    assert!(fx.auth.identify(&fx.headers(None)).await.is_none());
    // Some other cookie, no session cookie.
    assert!(fx.auth.identify(&fx.headers(Some("other=1"))).await.is_none());
    // Right name, empty / unknown / near-miss values.
    for value in ["", "deadbeef", "'; DROP TABLE auth_session;--", &token[1..], &format!("{token}x")] {
        assert!(
            fx.identify_token(value).await.is_none(),
            "an unknown token must not authenticate: {value:?}"
        );
    }
    // A valid token under the *wrong* cookie name is worthless.
    assert!(fx.auth.identify(&fx.headers(Some(&format!("session={token}")))).await.is_none());
    // The cookie is the only identity source today: a token offered as a Bearer credential (or any
    // other header) must not authenticate until an API-token source is actually implemented.
    let mut bearer = HeaderMap::new();
    bearer.insert(header::AUTHORIZATION, format!("Bearer {token}").parse().unwrap());
    assert!(fx.auth.identify(&bearer).await.is_none(), "no header-based identity source exists");
    // Control: the real token under the real name does identify.
    assert_eq!(fx.identify_token(&token).await.map(|w| w.username), Some("alice".into()));
}

#[tokio::test]
async fn expired_session_does_not_identify() {
    let fx = Fx::new().await;
    let id = fx.user("alice").await;
    let stale = create_session_row(&fx.db, id, now_secs() - 1, false).await;
    assert!(fx.identify_token(&stale).await.is_none(), "an expired session must not authenticate");
    // The boundary: expiry in the future still works, so the check isn't rejecting everything.
    let live = create_session_row(&fx.db, id, now_secs() + 60, false).await;
    assert!(fx.identify_token(&live).await.is_some());
}

#[tokio::test]
async fn an_idle_session_does_not_identify_even_inside_its_absolute_deadline() {
    // The two clocks are independent, and this is the one that limits a stolen cookie: the absolute
    // deadline is a week away, but nobody has used the session for longer than the idle window.
    let fx = Fx::with(|a| a.session_idle_secs(600)).await;
    let id = fx.user("alice").await;
    let far = now_secs() + 7 * 24 * 3600;

    let idle = create_session_row_seen(&fx.db, id, far, now_secs() - 601, false).await;
    assert!(fx.identify_token(&idle).await.is_none(), "past the idle window: must not authenticate");
    // Controls: just inside the window still works, and so does the same row once it's been touched.
    let fresh = create_session_row_seen(&fx.db, id, far, now_secs() - 599, false).await;
    assert!(fx.identify_token(&fresh).await.is_some(), "inside the idle window");

    // And the absolute deadline still wins over a busy session — a session used a second ago but past
    // its expiry is dead, or the absolute cap would be unenforceable.
    let expired = create_session_row_seen(&fx.db, id, now_secs() - 1, now_secs(), false).await;
    assert!(fx.identify_token(&expired).await.is_none(), "absolute expiry beats a fresh last_seen");
}

#[tokio::test]
async fn using_a_session_pushes_the_idle_clock_forward() {
    // Otherwise an idle timeout would log out an actively working user at a fixed interval.
    let fx = Fx::with(|a| a.session_idle_secs(600)).await;
    let id = fx.user("alice").await;
    // Stale enough to be refreshed (past IDLE_REFRESH_GRACE) but still inside the idle window.
    let stale_stamp = now_secs() - 120;
    let token = create_session_row_seen(&fx.db, id, now_secs() + 3600, stale_stamp, false).await;

    assert!(fx.identify_token(&token).await.is_some(), "still live");
    let seen = fx.session_row(&token).await.unwrap().last_seen_at;
    assert!(seen > stale_stamp, "last_seen_at must advance: {seen} vs {stale_stamp}");

    // But a *recent* stamp is left alone — identity is resolved once per gated model, so refreshing on
    // every read would turn one page render into several writes.
    let recent = now_secs() - 1;
    let token = create_session_row_seen(&fx.db, id, now_secs() + 3600, recent, false).await;
    assert!(fx.identify_token(&token).await.is_some());
    assert_eq!(
        fx.session_row(&token).await.unwrap().last_seen_at,
        recent,
        "a fresh stamp must not be rewritten"
    );
}

#[tokio::test]
async fn the_idle_clock_is_off_when_it_is_configured_off() {
    // `session_idle_secs(0)`: only the absolute deadline applies.
    let fx = Fx::with(|a| a.session_idle_secs(0)).await;
    let id = fx.user("alice").await;
    let ancient = create_session_row_seen(&fx.db, id, now_secs() + 3600, 0, false).await;
    assert!(
        fx.identify_token(&ancient).await.is_some(),
        "with no idle clock, an untouched session stays valid to its absolute deadline"
    );
}

#[tokio::test]
async fn prune_collects_idle_dead_sessions_and_spares_live_ones() {
    let fx = Fx::with(|a| a.session_idle_secs(600)).await;
    let id = fx.user("alice").await;
    let far = now_secs() + 7 * 24 * 3600;
    let idle = create_session_row_seen(&fx.db, id, far, now_secs() - 601, false).await;
    let live = create_session_row_seen(&fx.db, id, far, now_secs(), false).await;
    let expired = create_session_row(&fx.db, id, now_secs() - 1, false).await;

    fx.auth.prune().await.expect("prune");

    assert!(fx.session_row(&idle).await.is_none(), "idle-dead row collected");
    assert!(fx.session_row(&expired).await.is_none(), "absolutely-expired row collected");
    assert!(fx.session_row(&live).await.is_some(), "a live session must survive pruning");
}

#[tokio::test]
async fn half_authenticated_session_does_not_identify() {
    let fx = Fx::new().await;
    let id = fx.user("alice").await;
    let pending = create_session_row(&fx.db, id, now_secs() + 3600, true).await;
    assert!(
        fx.identify_token(&pending).await.is_none(),
        "a password-verified session awaiting TOTP must grant nothing"
    );
}

#[tokio::test]
async fn session_of_deactivated_or_deleted_user_does_not_identify() {
    let fx = Fx::new().await;
    let id = fx.user("alice").await;
    let token = fx.session_for("alice").await;
    assert!(fx.identify_token(&token).await.is_some(), "control: live session");

    fx.deactivate("alice").await;
    assert!(
        fx.identify_token(&token).await.is_none(),
        "deactivating a user must kill their live sessions"
    );

    user::Entity::delete_by_id(id).exec(&fx.db).await.unwrap();
    // Belt and braces: the row is gone by cascade (pinned below), and `identify` would refuse it
    // even if some other schema left it behind.
    assert!(fx.identify_token(&token).await.is_none(), "an orphaned session must not authenticate");
}

#[tokio::test]
async fn deleting_a_user_cascades_to_their_sessions_codes_and_memberships() {
    let fx = Fx::new().await;
    let alice = fx.user_in("alice", "editors").await;
    let bob = fx.user_in("bob", "editors").await;
    let alice_token = fx.session_for("alice").await;
    let bob_token = fx.session_for("bob").await;
    recovery::issue(&fx.db, alice).await.expect("issue codes");
    recovery::issue(&fx.db, bob).await.expect("issue codes");

    // Control: the delete below has to have something to remove, or the assertions are vacuous.
    assert!(fx.session_row(&alice_token).await.is_some(), "control: alice has a session");
    assert!(recovery_rows(&fx.db, alice).await > 0, "control: alice has recovery codes");
    assert_eq!(membership_rows(&fx.db, alice).await, 1, "control: alice is in a group");

    // The delete itself must succeed — with the constraint at its `NO ACTION` default, the
    // membership row alone makes this a 409 and an account can't be removed at all.
    user::Entity::delete_by_id(alice).exec(&fx.db).await.expect("delete a user with memberships");

    assert!(fx.session_row(&alice_token).await.is_none(), "sessions go with the account");
    assert_eq!(recovery_rows(&fx.db, alice).await, 0, "recovery codes go with the account");
    assert_eq!(membership_rows(&fx.db, alice).await, 0, "memberships go with the account");

    // And only that account's: a cascade that took the neighbours would be worse than the leak.
    assert!(fx.session_row(&bob_token).await.is_some(), "bob keeps his session");
    assert!(recovery_rows(&fx.db, bob).await > 0, "bob keeps his codes");
    assert_eq!(membership_rows(&fx.db, bob).await, 1, "bob keeps his membership");
}

#[tokio::test]
async fn deleting_a_group_cascades_to_its_memberships_and_leaves_the_users() {
    let fx = Fx::new().await;
    let alice = fx.user_in("alice", "editors").await;
    let group_id = group::Entity::find()
        .filter(group::Column::Name.eq("editors"))
        .one(&fx.db)
        .await
        .expect("query")
        .expect("group exists")
        .id;
    assert_eq!(membership_rows(&fx.db, alice).await, 1, "control: the membership exists");

    group::Entity::delete_by_id(group_id).exec(&fx.db).await.expect("delete group");

    assert_eq!(membership_rows(&fx.db, alice).await, 0, "the membership goes with the group");
    assert!(
        user::Entity::find_by_id(alice).one(&fx.db).await.expect("query").is_some(),
        "the user survives the group"
    );
}

async fn recovery_rows(db: &DatabaseConnection, user_id: i32) -> usize {
    recovery::entity::Entity::find()
        .filter(recovery::entity::Column::UserId.eq(user_id))
        .all(db)
        .await
        .expect("query recovery codes")
        .len()
}

async fn membership_rows(db: &DatabaseConnection, user_id: i32) -> usize {
    user_group::Entity::find()
        .filter(user_group::Column::UserId.eq(user_id))
        .all(db)
        .await
        .expect("query memberships")
        .len()
}

#[tokio::test]
async fn logout_revokes_the_session_row_so_a_copied_cookie_is_dead() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let token = fx.session_for("alice").await;

    let res = fx.get("/logout", Some(&fx.cookie(&token))).await;
    res.assert_redirect("/login");
    assert!(fx.session_row(&token).await.is_none(), "logout must delete the session row");
    // Not just cleared client-side: the token itself is worthless afterwards.
    assert!(fx.identify_token(&token).await.is_none());
    // A second (or anonymous) logout is a harmless no-op, not an error.
    fx.get("/logout", Some(&fx.cookie(&token))).await.assert_redirect("/login");
    fx.get("/logout", None).await.assert_redirect("/login");
}

// ===================== Login =====================

#[tokio::test]
async fn login_rejects_bad_credentials_without_creating_a_session() {
    let fx = Fx::new().await;
    fx.user("alice").await;

    let cases: [(&str, &str, &str); 5] = [
        ("alice", OTHER_PW, "wrong password"),
        ("alice", "", "empty password"),
        ("alice", &PW[..PW.len() - 1], "password prefix"),
        ("nobody", PW, "unknown user"),
        ("ALICE", PW, "username is not a password bypass"),
    ];
    for (username, password, what) in cases {
        let res = fx.post("/login", &form(&[("username", username), ("password", password)]), None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{what} must be rejected");
        assert!(
            res.session_token(fx.auth.session_cookie_name()).is_none(),
            "{what}: no session cookie may be issued"
        );
        assert!(res.body.contains("Invalid username or password"), "{what}: generic error only");
        assert_eq!(
            session::Entity::find().all(&fx.db).await.unwrap().len(),
            0,
            "{what}: no session row may be created"
        );
    }
}

/// What an [`ErrorObserver`](crate::observe::ErrorObserver) was handed: `(source, during)`.
#[derive(Default)]
struct Errors(std::sync::Mutex<Vec<(&'static str, &'static str)>>);

#[async_trait::async_trait]
impl crate::observe::ErrorObserver for Errors {
    async fn on_error(&self, ev: &crate::observe::ErrorEvent<'_>) {
        self.0.lock().unwrap().push((ev.source, ev.during));
    }
}

#[tokio::test]
async fn a_database_failure_at_login_looks_like_bad_credentials_and_is_reported() {
    let errors = Arc::new(Errors::default());
    let fx = Fx::with(|a| a.on_error(errors.clone())).await;
    fx.user("alice").await;
    fx.user("bob").await;
    let login = |user: &str, pw: &str| form(&[("username", user), ("password", pw)]);

    // Positive control: a wrong password is an ordinary failure — counted, and no error reported.
    let res = fx.post("/login", &login("alice", OTHER_PW), None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert!(fx.lockout_row("alice").await.is_some(), "a checked guess is counted");
    assert!(errors.0.lock().unwrap().is_empty(), "a wrong password is not an error");

    // The session insert fails after a correct password.
    fx.db.execute_unprepared("DROP TABLE auth_session").await.unwrap();
    let res = fx.post("/login", &login("bob", PW), None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "no 500 for a failed session insert");
    assert!(res.body.contains("Invalid username or password"), "the generic message only");
    assert!(res.session_token(fx.auth.session_cookie_name()).is_none());

    // The credential lookup itself fails: the right password, and still the generic rejection.
    fx.db.execute_unprepared("DROP TABLE auth_user").await.unwrap();
    let res = fx.post("/login", &login("bob", PW), None).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert!(res.body.contains("Invalid username or password"), "the generic message only");
    assert!(!res.body.contains("auth_user"), "nothing of the error reaches the page");
    assert!(res.session_token(fx.auth.session_cookie_name()).is_none());
    assert!(fx.lockout_row("bob").await.is_none(), "an outage is not a guess");

    assert_eq!(
        *errors.0.lock().unwrap(),
        [("auth-login", "session create"), ("auth-login", "credential lookup")],
        "each hidden failure reached the observer"
    );
}

#[tokio::test]
async fn login_rejects_inactive_and_sso_accounts() {
    let fx = Fx::new().await;
    fx.user("gone").await;
    fx.deactivate("gone").await;
    fx.user("federated").await;
    fx.make_sso("federated", "okta").await;

    for username in ["gone", "federated"] {
        let res = fx.post("/login", &form(&[("username", username), ("password", PW)]), None).await;
        assert_eq!(
            res.status,
            StatusCode::UNAUTHORIZED,
            "{username}: correct password must not be enough"
        );
        assert!(res.session_token(fx.auth.session_cookie_name()).is_none());
    }
    // Control: an ordinary active local account with the same password does log in.
    fx.user("alice").await;
    let ok = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    ok.assert_redirect("/");
    assert!(ok.session_token(fx.auth.session_cookie_name()).is_some());
}

#[tokio::test]
async fn login_with_2fa_yields_only_a_half_authenticated_session() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    fx.enable_totp("alice").await;

    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    res.assert_redirect("/login/totp");
    let token = res.session_token(fx.auth.session_cookie_name()).expect("pending session cookie");
    assert!(fx.session_row(&token).await.unwrap().awaiting_totp);
    assert!(
        fx.identify_token(&token).await.is_none(),
        "the password alone must not authenticate a 2FA account"
    );
    // …and it doesn't open the profile pages either.
    fx.get("/profile", Some(&fx.cookie(&token))).await.assert_redirect("/login");
}

#[tokio::test]
async fn session_cookie_is_httponly_samesite_strict_and_path_scoped() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let cookie = res
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(fx.auth.session_cookie_name()))
        .expect("session cookie")
        .to_string();
    assert!(cookie.contains("HttpOnly"), "not HttpOnly: {cookie}");
    assert!(cookie.contains("SameSite=Strict"), "not SameSite=Strict: {cookie}");
    assert!(cookie.contains("Path=/"), "not path-scoped: {cookie}");
    assert!(!cookie.contains("Secure"), "secure_cookies(false) was requested: {cookie}");

    // The default (and what production must use) is Secure.
    let secure = Fx::with(|a| a.secure_cookies(true)).await;
    secure.user("alice").await;
    let res =
        secure.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let cookie = res
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(secure.auth.session_cookie_name()))
        .expect("session cookie")
        .to_string();
    assert!(cookie.contains("Secure"), "secure_cookies(true) must set Secure: {cookie}");
}

#[tokio::test]
async fn session_tokens_are_unpredictable() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let mut seen = std::collections::HashSet::new();
    for _ in 0..16 {
        let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
        let token = res.session_token(fx.auth.session_cookie_name()).expect("cookie");
        assert_eq!(token.len(), 64, "256 bits of hex: {token}");
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(seen.insert(token), "session tokens must never repeat");
    }
}

// ===================== The TOTP second factor =====================

#[tokio::test]
async fn totp_step_needs_a_pending_session() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;
    let code = totp::current_code(&secret);
    let full = fx.session_for("alice").await; // already past the second factor
    let expired = create_session_row(&fx.db, fx.row("alice").await.id, now_secs() - 1, true).await;

    for cookie in [None, Some(fx.cookie("deadbeef")), Some(fx.cookie(&full)), Some(fx.cookie(&expired))] {
        let c = cookie.as_deref();
        fx.get("/login/totp", c).await.assert_redirect("/login");
        // A correct code is still worth nothing without a pending session to attach it to.
        fx.post("/login/totp", &form(&[("code", &code)]), c).await.assert_redirect("/login");
    }
}

#[tokio::test]
async fn totp_step_rejects_a_wrong_or_foreign_code() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    fx.user("mallory").await;
    fx.enable_totp("alice").await;
    let mallorys = fx.enable_totp("mallory").await;

    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let token = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let cookie = fx.cookie(&token);

    for code in ["", "000000", "12345", "abcdef", &totp::current_code(&mallorys)] {
        let res = fx.post("/login/totp", &form(&[("code", code)]), Some(&cookie)).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "code {code:?} must be rejected");
        assert!(
            fx.session_row(&token).await.unwrap().awaiting_totp,
            "code {code:?}: the session must stay half-authenticated"
        );
        assert!(fx.identify_token(&token).await.is_none(), "code {code:?}: still not logged in");
    }
    assert!(
        fx.row("alice").await.last_login_at.is_none(),
        "a failed second factor is not a login"
    );
}

#[tokio::test]
async fn totp_step_completes_the_session_on_the_right_code() {
    // The control for the two tests above: the same flow with the correct code does log in — and the
    // session it lands on is a **new** one (see the rotation test below).
    let fx = Fx::new().await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;

    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let res = fx
        .post(
            "/login/totp",
            &form(&[("code", &totp::current_code(&secret))]),
            Some(&fx.cookie(&pending)),
        )
        .await;
    res.assert_redirect("/");
    let token = res.session_token(fx.auth.session_cookie_name()).expect("a rotated session cookie");
    assert!(!fx.session_row(&token).await.unwrap().awaiting_totp);
    assert_eq!(fx.identify_token(&token).await.map(|w| w.username), Some("alice".into()));
}

#[tokio::test]
async fn completing_the_second_factor_rotates_the_session_id() {
    // Session fixation at the 2FA step: elevating the *same* id would let an attacker who knows the
    // password plant a half-authenticated cookie in the victim's browser and inherit the full session
    // when the victim types their code. Confirming the second factor mints a new id.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;

    // The attacker's half-authenticated session, obtained with the stolen password.
    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let planted = res.session_token(fx.auth.session_cookie_name()).unwrap();
    assert!(fx.session_row(&planted).await.unwrap().awaiting_totp, "half-authenticated as set up");

    // The victim, holding that planted cookie, completes their own second factor.
    let res = fx
        .post(
            "/login/totp",
            &form(&[("code", &totp::current_code(&secret))]),
            Some(&fx.cookie(&planted)),
        )
        .await;
    res.assert_redirect("/");

    // The planted token is gone, not elevated — the attacker's copy authenticates nothing.
    let issued = res.session_token(fx.auth.session_cookie_name()).expect("a new session cookie");
    assert_ne!(issued, planted, "the session id must change on privilege gain");
    assert!(fx.session_row(&planted).await.is_none(), "the planted row must be deleted");
    assert!(fx.identify_token(&planted).await.is_none(), "the planted token must be dead");
    // And the victim is properly logged in on the new one (so the negative isn't vacuous).
    assert_eq!(fx.identify_token(&issued).await.map(|w| w.username), Some("alice".into()));
}

#[tokio::test]
async fn a_totp_code_cannot_be_used_twice() {
    // The replay guard (RFC 6238 §5.2). A code stays valid for ±1 step — about 90 seconds — so without
    // this, anyone who observes a code the victim actually used (a shoulder-surf, a screen share, a code
    // read out on a support call) and who also has the password can log in on it before it ages out.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;
    let code = totp::current_code(&secret);

    // First use: accepted, and the spent step is recorded on the account.
    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let res =
        fx.post("/login/totp", &form(&[("code", &code)]), Some(&fx.cookie(&pending))).await;
    res.assert_redirect("/");
    let spent = fx.row("alice").await.totp_last_step.expect("the accepted step is recorded");

    // Second use of the *same* code, on a fresh half-authenticated session: refused, and refused with
    // the same wording as a wrong code — "already used" would confirm to a captor that they hold a
    // genuine code.
    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let replay = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let res = fx.post("/login/totp", &form(&[("code", &code)]), Some(&fx.cookie(&replay))).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "a replayed code must be refused");
    assert!(res.body.contains("Invalid code"), "and must not admit the code was real: {}", res.body);
    assert!(
        fx.session_row(&replay).await.unwrap().awaiting_totp,
        "the replaying session stays half-authenticated"
    );
    assert!(fx.identify_token(&replay).await.is_none(), "so it grants nothing");
    assert_eq!(fx.row("alice").await.totp_last_step, Some(spent), "the guard didn't move");
}

#[tokio::test]
async fn auth_pages_are_never_cached() {
    // A page showing a secret once (here the TOTP secret being enrolled) must not be kept by a cache or
    // the back button; every answer of the routes says so.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    for res in [fx.get("/login", None).await, fx.get("/profile/totp", Some(&cookie)).await] {
        assert_eq!(res.headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    }
}

#[tokio::test]
async fn closing_an_account_ends_its_sessions_so_reopening_it_does_not_revive_them() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    fx.user("bob").await;
    let alice = fx.session_for("alice").await;
    let bob = fx.session_for("bob").await;
    fx.deactivate("alice").await;
    fx.update_user("alice", |am| am.is_active = Set(true)).await;
    assert!(fx.identify_token(&alice).await.is_none(), "the session ended with the account");
    // Positive control: nobody else's session is touched, and an ordinary edit ends none.
    fx.update_user("bob", |am| am.is_active = Set(true)).await;
    assert!(fx.identify_token(&bob).await.is_some());
}

#[tokio::test]
async fn a_closed_account_cannot_finish_its_second_step() {
    // Closed between the password and the code: the half-finished sign-in can't be completed.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;
    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let pending = fx.cookie(&res.session_token(fx.auth.session_cookie_name()).unwrap());
    fx.deactivate("alice").await;
    let res = fx.post("/login/totp", &form(&[("code", &totp::current_code(&secret))]), Some(&pending)).await;
    res.assert_redirect("/login");
    assert!(res.session_token(fx.auth.session_cookie_name()).is_none(), "no session issued");
    assert!(fx.row("alice").await.totp_last_step.is_none(), "and the code isn't spent");
}

#[tokio::test]
async fn one_code_sent_twice_at_once_opens_one_session() {
    // The guard is spent in the database, not checked on a loaded row: two requests carrying the same
    // code at the same moment (an attacker racing the victim) must not both get in.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;
    let mut pending = Vec::new();
    for _ in 0..2 {
        let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
        pending.push(fx.cookie(&res.session_token(fx.auth.session_cookie_name()).unwrap()));
    }
    let code = totp::current_code(&secret);
    let body = form(&[("code", &code)]);
    let (a, b) = tokio::join!(
        fx.post("/login/totp", &body, Some(&pending[0])),
        fx.post("/login/totp", &body, Some(&pending[1])),
    );
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::SEE_OTHER, StatusCode::UNAUTHORIZED], "exactly one gets in");
}

#[tokio::test]
async fn disabling_2fa_clears_the_replay_guard() {
    // A stale step would outlive the secret and silently reject the first codes of a re-enrolment, for
    // as long as it took the clock to pass the old ceiling.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    // Spend a step through a real login so the guard is genuinely set.
    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();
    fx.post(
        "/login/totp",
        &form(&[("code", &totp::current_code(&secret))]),
        Some(&fx.cookie(&pending)),
    )
    .await;
    assert!(fx.row("alice").await.totp_last_step.is_some(), "guard set by the login");

    // The login spent the current code, so a recovery code confirms.
    let codes = recovery::issue(&fx.db, fx.row("alice").await.id).await.expect("issue codes");
    let res = fx.post("/profile/totp/disable", &form(&[("recovery_code", &codes[0])]), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::OK);
    let row = fx.row("alice").await;
    assert!(row.totp_secret.is_none(), "2FA off");
    assert!(row.totp_last_step.is_none(), "and the replay guard cleared with it");
}

#[tokio::test]
async fn totp_enrolment_only_activates_on_a_matching_code() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    // Starting enrolment stores a *pending* secret — 2FA is not on yet.
    let setup = fx.get("/profile/totp", Some(&cookie)).await;
    assert_eq!(setup.status, StatusCode::OK);
    let pending = fx.row("alice").await.totp_pending.expect("pending secret stored");
    assert!(fx.row("alice").await.totp_secret.is_none(), "enrolment must not activate on its own");

    // A wrong code re-shows the form and leaves 2FA off.
    let res = fx.post("/profile/totp", &reauth_form(&[("code", "000000")]), Some(&cookie)).await;
    assert!(res.body.contains("didn&#39;t match"), "expected the retry form: {}", res.body);
    let row = fx.row("alice").await;
    assert!(row.totp_secret.is_none(), "a wrong code must not enable 2FA");
    assert_eq!(row.totp_pending.as_deref(), Some(pending.as_str()), "same pending secret is kept");

    // Control: the matching code promotes it.
    let res = fx.post("/profile/totp", &reauth_form(&[("code", &totp::current_code(&pending))]), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::OK);
    let row = fx.row("alice").await;
    assert_eq!(row.totp_secret.as_deref(), Some(pending.as_str()));
    assert!(row.totp_pending.is_none(), "the pending secret is consumed");
}

#[tokio::test]
async fn totp_enrolment_post_without_a_pending_secret_does_nothing() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    let res = fx.post("/profile/totp", &reauth_form(&[("code", "000000")]), Some(&cookie)).await;
    res.assert_redirect("/profile");
    let row = fx.row("alice").await;
    assert!(row.totp_secret.is_none() && row.totp_pending.is_none());
}

#[tokio::test]
async fn enrolment_page_never_leaks_another_users_secret() {
    // /profile/totp mints a secret for *the caller*; the QR/otpauth URL must be bound to their name.
    let fx = Fx::new().await;
    fx.user("alice").await;
    fx.user("mallory").await;
    let mallorys = fx.enable_totp("mallory").await;

    let res = fx.get("/profile/totp", Some(&fx.cookie(&fx.session_for("alice").await))).await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(!res.body.contains(&mallorys), "another user's secret must never be rendered");
    assert!(res.body.contains("alice"), "the otpauth URL is for the caller");
}

// ===================== Profile pages =====================

/// Every profile route, with a body where one is needed. Used to sweep the anonymous case.
fn profile_routes(other_id: i32) -> Vec<(&'static str, String, String)> {
    vec![
        ("GET", "/profile".into(), String::new()),
        ("POST", "/profile".into(), form(&[
            ("current_password", PW),
            ("new_password", OTHER_PW),
            ("confirm_password", OTHER_PW),
        ])),
        ("GET", "/profile/totp".into(), String::new()),
        ("POST", "/profile/totp".into(), form(&[("code", "000000")])),
        ("POST", "/profile/totp/disable".into(), String::new()),
        ("GET", format!("/profile/{other_id}"), String::new()),
        ("POST", format!("/profile/{other_id}"), form(&[
            ("new_password", OTHER_PW),
            ("confirm_password", OTHER_PW),
        ])),
        ("POST", format!("/profile/{other_id}/totp/disable"), String::new()),
    ]
}

/// `(source, actor, what identify(headers) finds)` for one event.
type Seen = (&'static str, Option<String>, Option<String>);

#[derive(Default)]
struct Actors {
    auth: std::sync::OnceLock<Auth>,
    seen: std::sync::Mutex<Vec<Seen>>,
}

#[async_trait::async_trait]
impl crate::observe::WriteObserver for Actors {
    async fn on_write(&self, ev: &crate::observe::WriteEvent<'_>) {
        let identified = match self.auth.get() {
            Some(auth) => auth.identify(ev.headers).await.map(|i| i.username),
            None => None,
        };
        self.seen.lock().unwrap().push((ev.source, ev.actor.map(str::to_string), identified));
    }
}

#[tokio::test]
async fn an_auth_event_names_its_actor_even_after_the_session_rotated() {
    let actors = Arc::new(Actors::default());
    let fx = Fx::with(|a| a.on_write(actors.clone())).await;
    let _ = actors.auth.set(fx.auth.clone());
    fx.user("alice").await;
    let bob = fx.user("bob").await;
    fx.user_in("admin", "admin").await;

    // A self-service password change: the session rotates before the event fires.
    let alice = fx.cookie(&fx.session_for("alice").await);
    let change = form(&[
        ("current_password", PW),
        ("new_password", OTHER_PW),
        ("confirm_password", OTHER_PW),
    ]);
    fx.post("/profile", &change, Some(&alice)).await;
    // A manager's reset of someone else.
    let admin = fx.cookie(&fx.session_for("admin").await);
    let reset = form(&[
        ("current_password", PW),
        ("new_password", OTHER_PW),
        ("confirm_password", OTHER_PW),
    ]);
    fx.post(&format!("/profile/{bob}"), &reset, Some(&admin)).await;

    let seen = actors.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "both writes fired an event: {seen:?}");
    let (source, actor, identified) = &seen[0];
    assert_eq!((*source, actor.as_deref()), ("auth-profile", Some("alice")));
    // Why the field exists: the headers no longer resolve to anyone.
    assert_eq!(identified.as_deref(), None, "the rotated cookie identifies nobody");
    // The positive control: an event whose session survives resolves the same name both ways.
    let (source, actor, identified) = &seen[1];
    assert_eq!((*source, actor.as_deref()), ("auth-admin", Some("admin")));
    assert_eq!(identified.as_deref(), Some("admin"));
    assert!(fx.password_works("alice", OTHER_PW).await && fx.password_works("bob", OTHER_PW).await);
}

#[tokio::test]
async fn anonymous_and_bogus_sessions_reach_no_profile_route() {
    let fx = Fx::new().await;
    let victim = fx.user("victim").await;
    let victim_secret = fx.enable_totp("victim").await;
    let expired = create_session_row(&fx.db, victim, now_secs() - 1, false).await;
    let pending = create_session_row(&fx.db, victim, now_secs() + 60, true).await;

    for cookie in [None, Some(fx.cookie("deadbeef")), Some(fx.cookie(&expired)), Some(fx.cookie(&pending))] {
        let c = cookie.as_deref();
        for (method, path, body) in profile_routes(victim) {
            let res = match method {
                "GET" => fx.get(&path, c).await,
                _ => fx.post(&path, &body, c).await,
            };
            assert!(
                res.status.is_redirection() && res.location() == Some("/login"),
                "{method} {path} with cookie {cookie:?} must redirect to the login page, got {}",
                res.status
            );
        }
    }
    // Nothing was touched along the way.
    let row = fx.row("victim").await;
    assert!(fx.password_works("victim", PW).await, "victim's password must be unchanged");
    assert_eq!(row.totp_secret.as_deref(), Some(victim_secret.as_str()), "2FA still enabled");
}

#[tokio::test]
async fn password_change_requires_the_current_password() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    for (current, what) in [("", "empty"), (OTHER_PW, "wrong"), (&PW.to_uppercase(), "wrong case")] {
        let res = fx
            .post(
                "/profile",
                &form(&[
                    ("current_password", current),
                    ("new_password", OTHER_PW),
                    ("confirm_password", OTHER_PW),
                ]),
                Some(&cookie),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{what} current password must be rejected");
        assert!(res.body.contains("Current password is incorrect"));
        assert!(fx.password_works("alice", PW).await, "{what}: the old password must still work");
        assert!(!fx.password_works("alice", OTHER_PW).await, "{what}: the new one must not be set");
    }
}

#[tokio::test]
async fn password_change_rejects_an_empty_or_mismatched_new_password() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    for (new, confirm, what) in
        [("", "", "empty"), ("", OTHER_PW, "empty with confirm"), (OTHER_PW, "typo", "mismatch")]
    {
        let res = fx
            .post(
                "/profile",
                &form(&[
                    ("current_password", PW),
                    ("new_password", new),
                    ("confirm_password", confirm),
                ]),
                Some(&cookie),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{what} must be rejected");
        assert!(fx.password_works("alice", PW).await, "{what}: password unchanged");
        assert!(
            !fx.row("alice").await.password_hash.is_empty(),
            "{what}: the hash must never be blanked (an empty hash verifies nothing but is a footgun)"
        );
    }
    // Control: a valid pair does change it.
    let res = fx
        .post(
            "/profile",
            &form(&[
                ("current_password", PW),
                ("new_password", OTHER_PW),
                ("confirm_password", OTHER_PW),
            ]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(fx.password_works("alice", OTHER_PW).await);
    assert!(!fx.password_works("alice", PW).await, "the old password must stop working");
}

/// Enrol `username` in 2FA through the real pages and return `(active secret, recovery codes)` — the
/// only way to obtain the codes, since they're shown once and hashed on the way in.
/// Enrol `username` in 2FA through the profile and return its secret and recovery codes. Enrolling
/// steps the session up (§5m), which rotates it: `cookie` is updated to the new session's.
async fn enrol_with_codes(fx: &Fx, username: &str, cookie: &mut String) -> (String, Vec<String>) {
    assert_eq!(fx.get("/profile/totp", Some(cookie)).await.status, StatusCode::OK);
    let pending = fx.row(username).await.totp_pending.expect("pending secret");
    let res = fx
        .post("/profile/totp", &reauth_form(&[("code", &totp::current_code(&pending))]), Some(cookie))
        .await;
    assert_eq!(res.status, StatusCode::OK, "enrolment: {}", res.body);
    let token = res.session_token(fx.auth.session_cookie_name()).expect("the session steps up");
    *cookie = fx.cookie(&token);
    // Scrape the displayed codes out of the one page that ever shows them.
    let codes: Vec<String> = res
        .body
        .split("<code>")
        .skip(1)
        .filter_map(|s| s.split("</code>").next())
        .map(recovery::normalize)
        .filter(|c| c.len() == 10)
        .collect();
    assert_eq!(codes.len(), recovery::SET_SIZE, "a full set is shown once: {}", res.body);
    (pending, codes)
}

#[tokio::test]
async fn the_csrf_layer_finds_the_token_in_an_upload() {
    // The token lives *in* a multipart body, so the layer has to look inside one — otherwise adding
    // `csrf::enforce` to a route that accepts a file silently breaks every upload.
    use axum::routing::post;
    let csrf = crate::csrf::Csrf::new().secure(false);
    let (token, _) = csrf.issue();
    let cookie = format!("{}={token}", csrf.cookie());

    let app = axum::Router::new()
        .route("/upload", post(|body: axum::body::Bytes| async move { format!("got:{}", body.len()) }))
        .layer(axum::middleware::from_fn_with_state(csrf.clone(), crate::csrf::enforce));

    // A body shaped the way a browser posts a form with a hidden token and a file.
    let upload = |token: &str, file: &[u8]| {
        let mut body = Vec::new();
        body.extend(format!("------B\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n{token}\r\n").as_bytes());
        body.extend(
            b"------B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"rows.csv\"\r\n\r\n",
        );
        body.extend(file);
        body.extend(b"\r\n------B--\r\n");
        body
    };
    let send = |body: Vec<u8>, jar: bool| {
        let app = app.clone();
        let cookie = cookie.clone();
        async move {
            let mut b = Request::builder()
                .method("POST")
                .uri("/upload")
                .header(header::CONTENT_TYPE, "multipart/form-data; boundary=----B");
            if jar {
                b = b.header(header::COOKIE, cookie);
            }
            let res = app.oneshot(b.body(Body::from(body)).unwrap()).await.expect("response");
            let status = res.status();
            let out = axum::body::to_bytes(res.into_body(), 1 << 20).await.expect("body");
            (status, String::from_utf8_lossy(&out).into_owned())
        }
    };

    let file = b"title,slug\nalpha,a\n";
    let good = upload(&token, file);
    let length = good.len();
    let (status, body) = send(good, true).await;
    assert_eq!(status, StatusCode::OK, "a matching token in a part must pass");
    assert_eq!(body, format!("got:{length}"), "and the whole upload reaches the handler");

    // The refusals: a wrong token, no cookie to match it against, and a body we can't read.
    for (what, body, jar) in [
        ("a forged token", upload(&"d".repeat(64), file), true),
        ("no cookie", upload(&token, file), false),
        ("a malformed body", b"not multipart at all".to_vec(), true),
        ("no token part", {
            let mut b = Vec::new();
            b.extend(b"------B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"x\"\r\n\r\nz\r\n------B--\r\n");
            b
        }, true),
    ] {
        let (status, _) = send(body, jar).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what} must be refused");
    }

    // And a body larger than the configured cap is refused rather than read into memory.
    let small = crate::csrf::Csrf::new().secure(false).max_upload(256);
    let (token2, _) = small.issue();
    let tight = axum::Router::new()
        .route("/upload", post(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(small.clone(), crate::csrf::enforce));
    let req = Request::builder()
        .method("POST")
        .uri("/upload")
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=----B")
        .header(header::COOKIE, format!("{}={token2}", small.cookie()))
        .body(Body::from(upload(&token2, &vec![b'x'; 4096])))
        .unwrap();
    let res = tight.oneshot(req).await.expect("response");
    assert_eq!(res.status(), StatusCode::FORBIDDEN, "over the cap: refused, not buffered");
}

#[tokio::test]
async fn the_csrf_layer_guards_an_apps_own_routes() {
    // `csrf::enforce` is how an app stops writing `Csrf::verify` in every handler. Driven here over a
    // router that isn't ours, because that's the whole point of it.
    use axum::routing::{get, post};
    let csrf = crate::csrf::Csrf::new().secure(false);
    let (token, _) = csrf.issue();
    let cookie = format!("{}={token}", csrf.cookie());

    // The handler echoes its body, so a buffered-and-rebuilt request is visibly still intact.
    let app = axum::Router::new()
        .route("/safe", get(|| async { "read" }))
        .route("/write", post(|body: String| async move { format!("wrote:{body}") }))
        .layer(axum::middleware::from_fn_with_state(csrf.clone(), crate::csrf::enforce));

    let send = |req: Request<Body>| {
        let app = app.clone();
        async move {
            let res = app.oneshot(req).await.expect("response");
            let status = res.status();
            let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.expect("body");
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    };
    let post_req = |body: &str, extra: Vec<(&'static str, String)>| {
        let mut b = Request::builder()
            .method("POST")
            .uri("/write")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        for (k, v) in extra {
            b = b.header(k, v);
        }
        b.body(Body::from(body.to_string())).unwrap()
    };

    // A safe method is never challenged — there is nothing to protect.
    let (status, body) = send(Request::builder().uri("/safe").body(Body::empty()).unwrap()).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "read"));

    // The header form, for a `fetch` client.
    let (status, body) = send(post_req(
        "a=1",
        vec![("cookie", cookie.clone()), ("x-csrf-token", token.clone())],
    ))
    .await;
    assert_eq!(status, StatusCode::OK, "matching header must pass");
    assert_eq!(body, "wrote:a=1", "and the body must reach the handler untouched");

    // The form-field form, for a plain MPA `<form>` — the case that needs the body buffered *and* handed
    // on. If the rebuild were wrong, the handler would see an empty body and this would catch it.
    let form_body = format!("name=alice&_csrf={token}&note=hi+there");
    let (status, body) = send(post_req(&form_body, vec![("cookie", cookie.clone())])).await;
    assert_eq!(status, StatusCode::OK, "matching _csrf field must pass");
    assert_eq!(body, format!("wrote:{form_body}"), "the whole body survives the check");

    // The refusals.
    for (what, body, headers) in [
        ("no token at all", "a=1".to_string(), vec![("cookie", cookie.clone())]),
        ("no cookie", "a=1".to_string(), vec![("x-csrf-token", token.clone())]),
        (
            "a mismatched header",
            "a=1".to_string(),
            vec![("cookie", cookie.clone()), ("x-csrf-token", "b".repeat(64))],
        ),
        ("a mismatched field", format!("_csrf={}", "b".repeat(64)), vec![("cookie", cookie.clone())]),
        ("an empty field", "_csrf=".to_string(), vec![("cookie", cookie.clone())]),
    ] {
        let (status, _) = send(post_req(&body, headers)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{what} must be refused");
    }

    // A Bearer request is exempt: an API credential isn't ambient, so there is nothing to borrow.
    let (status, _) =
        send(post_req("a=1", vec![("authorization", "Bearer abc".into())])).await;
    assert_eq!(status, StatusCode::OK, "a Bearer client needs no token");

    // A body the layer won't buffer (multipart) can still use the header, but not a field.
    let multipart = Request::builder()
        .method("POST")
        .uri("/write")
        .header(header::CONTENT_TYPE, "multipart/form-data; boundary=xyz")
        .header("cookie", cookie.clone())
        .body(Body::from(format!("--xyz\r\n_csrf={token}\r\n--xyz--")))
        .unwrap();
    let (status, _) = send(multipart).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "multipart is not parsed for a token");

    // Over the buffering cap: refused rather than read into memory.
    let huge = format!("_csrf={token}&pad={}", "x".repeat(70 * 1024));
    let (status, _) = send(post_req(&huge, vec![("cookie", cookie.clone())])).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "an oversized form body must not be buffered");

    // And the app's own rejection page is used when it set one.
    let custom = crate::csrf::Csrf::new()
        .secure(false)
        .on_reject(|req| {
            (StatusCode::FORBIDDEN, format!("my own shell at {}", req.uri.path())).into_response()
        });
    let app = axum::Router::new()
        .route("/write", post(|| async { "ok" }))
        .layer(axum::middleware::from_fn_with_state(custom, crate::csrf::enforce));
    let res = app
        .oneshot(Request::builder().method("POST").uri("/write").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let body = axum::body::to_bytes(res.into_body(), 1 << 16).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&body), "my own shell at /write", "the hook renders the refusal");
}

#[tokio::test]
async fn the_rejection_hook_covers_the_modules_own_forms() {
    // One closure, both surfaces: an app that styles its 403 shouldn't have to do it twice.
    let fx = Fx::with(|a| {
        a.csrf_rejection(|req| {
            let page = format!("<main>app-styled refusal at {}</main>", req.uri.path());
            (StatusCode::FORBIDDEN, Html(page)).into_response()
        })
    })
    .await;
    fx.user("alice").await;

    // A post with no token to one of *our* routes now renders the app's page, not the built-in one.
    let res = fx.post_raw("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(res.body.contains("app-styled refusal at /login"), "expected the app's page: {}", res.body);
    assert!(!res.body.contains("Security check failed"), "not the built-in one");
    // Still a no-op: a refused login must not have created anything.
    assert_eq!(session::Entity::find().all(&fx.db).await.unwrap().len(), 0, "no session created");
    assert!(fx.lockout_row("alice").await.is_none(), "and must not spend the attempt budget");

    // The same handle is what `csrf::enforce` would use, so the app's page reaches its own routes too.
    assert!(fx.auth.csrf().reject.is_some());
}

#[tokio::test]
async fn enrolment_issues_recovery_codes_shown_once_and_stored_hashed() {
    let fx = Fx::new().await;
    let id = fx.user("alice").await;
    let mut cookie = fx.cookie(&fx.session_for("alice").await);
    let (_secret, codes) = enrol_with_codes(&fx, "alice", &mut cookie).await;

    assert_eq!(recovery::remaining(&fx.db, id).await, recovery::SET_SIZE as u64);
    // Stored hashed: no row contains a code, so a database read is not a way in.
    let rows = recovery::entity::Entity::find().all(&fx.db).await.expect("query");
    assert_eq!(rows.len(), recovery::SET_SIZE);
    for row in &rows {
        assert_eq!(row.code_hash.len(), 64, "sha-256 hex");
        assert!(row.used_at.is_none(), "a fresh set is unused");
        assert!(!codes.iter().any(|c| row.code_hash.contains(c)), "no plaintext in the row");
    }
    // Revisiting the profile shows the count, never the codes again.
    let page = fx.get("/profile", Some(&cookie)).await;
    assert!(page.body.contains("Recovery codes"), "the section is there");
    assert!(page.body.contains("10 unused codes"), "with a count: {}", page.body);
    for c in &codes {
        assert!(!page.body.contains(c), "a code must never be shown twice");
    }
}

#[tokio::test]
async fn a_recovery_code_completes_a_login_once() {
    // The whole point: the authenticator is gone, and this is the way back in.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let mut cookie = fx.cookie(&fx.session_for("alice").await);
    let (_secret, codes) = enrol_with_codes(&fx, "alice", &mut cookie).await;

    // Password gets you to the second-factor step, as usual.
    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    res.assert_redirect("/login/totp");
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();

    // A recovery code completes it — landing on the profile, since re-enrolling is the next thing they
    // need — and the session id rotates just as it does for a code.
    let res = fx
        .post(
            "/login/totp",
            &form(&[("recovery_code", &recovery::display(&codes[0]))]),
            Some(&fx.cookie(&pending)),
        )
        .await;
    res.assert_redirect("/profile");
    let token = res.session_token(fx.auth.session_cookie_name()).expect("a session cookie");
    assert_ne!(token, pending, "the session id must still rotate");
    assert_eq!(fx.identify_token(&token).await.map(|w| w.username), Some("alice".into()));
    assert_eq!(recovery::remaining(&fx.db, fx.row("alice").await.id).await, 9, "one spent");

    // The same code a second time is refused, and 2FA stays on.
    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let res = fx
        .post("/login/totp", &form(&[("recovery_code", &codes[0])]), Some(&fx.cookie(&pending)))
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "a spent code must not work twice");
    assert!(fx.identify_token(&pending).await.is_none(), "and grants nothing");
    assert!(fx.row("alice").await.has_totp(), "using a code does not turn 2FA off");
    assert_eq!(recovery::remaining(&fx.db, fx.row("alice").await.id).await, 9, "no further spend");
}

#[tokio::test]
async fn a_wrong_recovery_code_is_refused_and_costs_an_attempt() {
    // A recovery code is a credential, so guessing at one has to be braked like guessing a password.
    let fx = Fx::with_lockout(Lockout { username_after: 3, ..Lockout::default() }).await;
    fx.user("alice").await;
    let mut cookie = fx.cookie(&fx.session_for("alice").await);
    let (_secret, codes) = enrol_with_codes(&fx, "alice", &mut cookie).await;

    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();

    // An **empty** submission presents no credential, so it is refused *without* costing an attempt —
    // otherwise a stray double-submit, or a forged post carrying a token, would grief the real user.
    for empty in ["", "----", "  "] {
        let res = fx
            .post("/login/totp", &form(&[("recovery_code", empty)]), Some(&fx.cookie(&pending)))
            .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{empty:?} is refused");
        assert!(fx.lockout_row("alice").await.is_none(), "{empty:?} must not be counted");
    }

    // Three *actual* wrong guesses, which is the configured limit.
    for bad in ["not-a-code", "abcde-fghij", "zzzzz-zzzzz"] {
        let res = fx
            .post("/login/totp", &form(&[("recovery_code", bad)]), Some(&fx.cookie(&pending)))
            .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{bad:?} must be refused");
        assert!(fx.identify_token(&pending).await.is_none());
    }
    // Those attempts were counted, so the account is now locked — even against a *valid* code.
    let res = fx
        .post("/login/totp", &form(&[("recovery_code", &codes[0])]), Some(&fx.cookie(&pending)))
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "guessing must be braked: {}", res.body);
    assert_eq!(
        recovery::remaining(&fx.db, fx.row("alice").await.id).await,
        recovery::SET_SIZE as u64,
        "and a locked-out attempt must not spend a code"
    );
}

#[tokio::test]
async fn recovery_codes_are_bound_to_one_account() {
    // The stored hash is domain-separated by user id, so a code (or a lifted row) can't be replayed
    // against a different account.
    let fx = Fx::new().await;
    fx.user("alice").await;
    fx.user("bob").await;
    let mut alice_cookie = fx.cookie(&fx.session_for("alice").await);
    let mut bob_cookie = fx.cookie(&fx.session_for("bob").await);
    let (_, alice_codes) = enrol_with_codes(&fx, "alice", &mut alice_cookie).await;
    let (_, bob_codes) = enrol_with_codes(&fx, "bob", &mut bob_cookie).await;
    assert!(alice_codes.iter().all(|c| !bob_codes.contains(c)), "different sets");

    // Bob's second-factor step, with one of Alice's codes.
    let res = fx.post("/login", &form(&[("username", "bob"), ("password", PW)]), None).await;
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let res = fx
        .post("/login/totp", &form(&[("recovery_code", &alice_codes[0])]), Some(&fx.cookie(&pending)))
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "another account's code must not work");
    let alice_id = fx.row("alice").await.id;
    assert_eq!(recovery::remaining(&fx.db, alice_id).await, 10, "and must not be spent");
}

#[tokio::test]
async fn regenerating_replaces_the_set_and_needs_re_authentication() {
    let fx = Fx::new().await;
    let id = fx.user("alice").await;
    let mut cookie = fx.cookie(&fx.session_for("alice").await);
    let (_secret, old) = enrol_with_codes(&fx, "alice", &mut cookie).await;

    // A new set is a new way in, so an intruder holding the session must not be able to mint one.
    for (body, what) in [(form(&[]), "no confirmation"), (form(&[("current_password", "nope")]), "a wrong one")] {
        let res = fx.post("/profile/totp/recovery", &body, Some(&cookie)).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "regenerating with {what} must be refused");
    }
    // The old set is untouched by those refusals.
    assert_eq!(recovery::remaining(&fx.db, id).await, 10);

    let res = fx.post("/profile/totp/recovery", &reauth_form(&[]), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let new: Vec<String> = res
        .body
        .split("<code>")
        .skip(1)
        .filter_map(|s| s.split("</code>").next())
        .map(recovery::normalize)
        .filter(|c| c.len() == 10)
        .collect();
    assert_eq!(new.len(), recovery::SET_SIZE, "a full new set");
    assert!(new.iter().all(|c| !old.contains(c)), "a different set");
    assert_eq!(recovery::remaining(&fx.db, id).await, 10, "exactly one set exists");

    // An old code is dead — which is the point of regenerating when you think they leaked.
    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let res = fx
        .post("/login/totp", &form(&[("recovery_code", &old[0])]), Some(&fx.cookie(&pending)))
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "a superseded code must not work");
    // …and a new one is alive.
    let res = fx
        .post("/login/totp", &form(&[("recovery_code", &new[0])]), Some(&fx.cookie(&pending)))
        .await;
    res.assert_redirect("/profile");
}

#[tokio::test]
async fn turning_2fa_off_destroys_the_recovery_codes() {
    // They are a way past a second factor; with no second factor they are just a second password, and a
    // later re-enrolment must not inherit a set the user threw away with their old phone.
    let fx = Fx::new().await;
    let id = fx.user("alice").await;
    let mut cookie = fx.cookie(&fx.session_for("alice").await);
    let (_secret, codes) = enrol_with_codes(&fx, "alice", &mut cookie).await;

    let res = fx.post("/profile/totp/disable", &form(&[("recovery_code", &codes[0])]), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(recovery::remaining(&fx.db, id).await, 0, "the set is gone, not only the code spent");
    assert!(
        recovery::entity::Entity::find().all(&fx.db).await.unwrap().is_empty(),
        "rows deleted, not merely marked"
    );
    // A manager's disable clears them too.
    let fx2 = Fx::with(|a| a.profile_managers(["admin"])).await;
    fx2.user_in("boss", "admin").await;
    let victim = fx2.user("victim").await;
    let mut vcookie = fx2.cookie(&fx2.session_for("victim").await);
    enrol_with_codes(&fx2, "victim", &mut vcookie).await;
    let bcookie = fx2.cookie(&fx2.session_for("boss").await);
    let res = fx2
        .post(&format!("/profile/{victim}/totp/disable"), &reauth_form(&[]), Some(&bcookie))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(recovery::remaining(&fx2.db, victim).await, 0, "cleared by the manager path too");
}

#[tokio::test]
async fn a_recovery_code_confirms_only_removing_or_replacing_the_second_factor() {
    // §5i: a recovery code gets you *in*, and stands in for the lost authenticator where the
    // authenticator is what's asked for: turning 2FA off and re-enrolling, where the password alone is
    // not enough (§5h). Anything else it doesn't confirm — a leaked code must not mint API keys or a
    // fresh set of codes.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let mut cookie = fx.cookie(&fx.session_for("alice").await);
    let (_secret, codes) = enrol_with_codes(&fx, "alice", &mut cookie).await;
    let id = fx.row("alice").await.id;

    // In the wrong field, it is not a code or a password.
    for field in ["totp_code", "current_password"] {
        let res = fx
            .post("/profile/totp/disable", &form(&[(field, &codes[0])]), Some(&cookie))
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "a recovery code in {field} must not confirm");
        assert!(fx.row("alice").await.has_totp(), "2FA still on");
    }
    // Another re-authenticated action ignores it.
    let res = fx
        .post("/profile/totp/recovery", &form(&[("recovery_code", &codes[0])]), Some(&cookie))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "a recovery code doesn't confirm new codes");
    // One that isn't in the set confirms nothing.
    let res = fx
        .post("/profile/totp/disable", &form(&[("recovery_code", "abcde-fghjk")]), Some(&cookie))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "an unknown recovery code must not confirm");
    assert!(fx.row("alice").await.has_totp(), "2FA still on");
    assert_eq!(
        recovery::remaining(&fx.db, id).await,
        recovery::SET_SIZE as u64,
        "and no code was consumed by the attempts"
    );

    // Re-enrolling: a mistyped new code spends nothing — the new code is checked first.
    fx.get("/profile/totp", Some(&cookie)).await;
    let pending = fx.row("alice").await.totp_pending.expect("pending secret");
    let res = fx
        .post("/profile/totp", &form(&[("code", "000000"), ("recovery_code", &codes[0])]), Some(&cookie))
        .await;
    assert!(res.body.contains("didn&#39;t match"), "the retry form: {}", res.body);
    assert_eq!(recovery::remaining(&fx.db, id).await, recovery::SET_SIZE as u64, "nothing spent");
    // Control: it confirms a re-enrolment, and is spent doing so.
    let new_code = totp::current_code(&pending);
    let res = fx
        .post("/profile/totp", &form(&[("code", &new_code), ("recovery_code", &codes[0])]), Some(&cookie))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(fx.row("alice").await.totp_secret.as_deref(), Some(pending.as_str()), "re-enrolled");
    // Re-enrolment issues a fresh set, so the spent code is gone with the old ones.
    let token = res.session_token(fx.auth.session_cookie_name());
    let cookie = token.map(|t| fx.cookie(&t)).unwrap_or(cookie);
    let res = fx
        .post("/profile/totp/disable", &form(&[("recovery_code", &codes[1])]), Some(&cookie))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "the old set went with the old authenticator");
    assert!(fx.row("alice").await.has_totp());
}

#[tokio::test]
async fn re_enrolling_over_2fa_needs_the_second_factor_not_the_password() {
    // Replacing the authenticator is as good as removing it — and worse, it locks the owner out — so a
    // password alone, perhaps filled in by the browser for whoever holds the session, doesn't do.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    fx.get("/profile/totp", Some(&cookie)).await;
    let pending = fx.row("alice").await.totp_pending.expect("pending secret");
    let new_code = totp::current_code(&pending);

    let res = fx.post("/profile/totp", &reauth_form(&[("code", &new_code)]), Some(&cookie)).await;
    assert!(res.body.contains("password alone is not enough"), "the password alone: {}", res.body);
    assert_eq!(fx.row("alice").await.totp_secret.as_deref(), Some(secret.as_str()), "unchanged");
    // The page offers no password field for it, but the recovery code.
    assert!(!res.body.contains("name=\"current_password\""), "{}", res.body);
    assert!(res.body.contains("name=\"recovery_code\""), "{}", res.body);

    // Control: a code from the outgoing authenticator, the password still sent alongside.
    let res = fx
        .post(
            "/profile/totp",
            &reauth_form(&[("code", &new_code), ("totp_code", &totp::current_code(&secret))]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert_eq!(fx.row("alice").await.totp_secret.as_deref(), Some(pending.as_str()));
}

#[tokio::test]
async fn disabling_your_own_2fa_needs_re_authentication() {
    // The first thing an intruder holding a stolen session does is remove the second factor. A live
    // session is not evidence that its owner is at the keyboard, so this asks again.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    for (body, what) in [
        (form(&[]), "nothing offered"),
        (form(&[("current_password", "")]), "an empty password"),
        (form(&[("current_password", OTHER_PW)]), "the wrong password"),
        (form(&[("totp_code", "000000")]), "a wrong code"),
        (form(&[("totp_code", "")]), "an empty code"),
        // The factor being removed is what is asked for (§5h): a password typed for whoever holds
        // the session must not strip it.
        (reauth_form(&[]), "the right password alone"),
        (reauth_form(&[("totp_code", "000000")]), "the right password with a wrong code"),
    ] {
        let res = fx.post("/profile/totp/disable", &body, Some(&cookie)).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{what} must not disable 2FA");
        assert!(fx.row("alice").await.has_totp(), "{what}: 2FA must still be on");
    }
    // The page offers no password for it: a code, and a recovery code.
    let page = fx.get("/profile", Some(&cookie)).await;
    let card = page.body.split("/profile/totp/disable").nth(1).expect("the disable form");
    let card = card.split("</form>").next().unwrap();
    assert!(!card.contains("current_password") && card.contains("totp_code"), "{card}");
    assert!(card.contains("recovery_code"), "{card}");
    // Control: a code from the authenticator does it.
    let body = form(&[("totp_code", &totp::current_code(&secret))]);
    let res = fx.post("/profile/totp/disable", &body, Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(!fx.row("alice").await.has_totp(), "2FA is off");
}

#[tokio::test]
async fn a_fresh_totp_code_re_authenticates_and_is_spent_doing_so() {
    // A code is *better* evidence than a password — a browser may have filled the password in for
    // whoever is sitting there. It must be single-use here too, or one captured code would wave through
    // both a sensitive action and a login.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    let code = totp::current_code(&secret);

    // Enrol over the top of the existing 2FA, confirming with a code from the *outgoing* authenticator.
    let setup = fx.get("/profile/totp", Some(&cookie)).await;
    assert_eq!(setup.status, StatusCode::OK);
    let pending = fx.row("alice").await.totp_pending.expect("pending secret");
    let res = fx
        .post(
            "/profile/totp",
            &form(&[("code", &totp::current_code(&pending)), ("totp_code", &code)]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "a code re-authenticates: {}", res.body);
    assert_eq!(fx.row("alice").await.totp_key(), Some(pending.as_str()), "the new secret is active");
    // Enrolling stepped the session up, so the next request carries its new cookie.
    let cookie = fx.cookie(&res.session_token(fx.auth.session_cookie_name()).expect("stepped up"));

    // That code is now spent: it can't re-authenticate a second action…
    let res = fx.post("/profile/totp/disable", &form(&[("totp_code", &code)]), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "a spent code must not confirm again");
    assert!(fx.row("alice").await.has_totp(), "2FA still on");
    // …and the guard has moved past it, which is what makes that true.
    assert!(fx.row("alice").await.totp_last_step.is_some(), "the step was recorded");
}

#[tokio::test]
async fn enrolling_2fa_needs_re_authentication() {
    // Otherwise an intruder enrols *their own* authenticator, which doesn't merely persist their access
    // — it locks the real user out, because login then demands a code only the intruder can produce.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    assert_eq!(fx.get("/profile/totp", Some(&cookie)).await.status, StatusCode::OK);
    let pending = fx.row("alice").await.totp_pending.expect("pending secret");

    // A correct code for the pending secret proves possession of a device — not that the account is
    // theirs. Without the password it isn't enough.
    let res = fx
        .post("/profile/totp", &form(&[("code", &totp::current_code(&pending))]), Some(&cookie))
        .await;
    assert!(res.body.contains("Confirm"), "expected the confirm prompt: {}", res.body);
    assert!(fx.row("alice").await.totp_secret.is_none(), "2FA must not be enabled");
    assert_eq!(
        fx.row("alice").await.totp_pending.as_deref(),
        Some(pending.as_str()),
        "the same enrolment is still pending, so the user can finish it"
    );

    // Control: same code, with the password.
    let res = fx
        .post(
            "/profile/totp",
            &reauth_form(&[("code", &totp::current_code(&pending))]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(fx.row("alice").await.has_totp(), "2FA is on");
}

#[tokio::test]
async fn manager_actions_need_the_managers_own_re_authentication() {
    // These two are what a stolen *manager* session is worth: reset any password (and then log in as
    // that user), or strip anyone's second factor. Both now ask the manager to prove they're present.
    let fx = Fx::with(|a| a.profile_managers(["admin"])).await;
    fx.user_in("boss", "admin").await;
    let victim = fx.user("victim").await;
    fx.enable_totp("victim").await;
    let cookie = fx.cookie(&fx.session_for("boss").await);

    for (body, what) in [
        (form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]), "no confirmation"),
        (
            form(&[
                ("new_password", OTHER_PW),
                ("confirm_password", OTHER_PW),
                ("current_password", "wrong-one"),
            ]),
            "a wrong confirmation",
        ),
    ] {
        let res = fx.post(&format!("/profile/{victim}"), &body, Some(&cookie)).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "reset with {what} must be refused");
        assert!(fx.password_works("victim", PW).await, "{what}: the old password still works");
        assert!(!fx.password_works("victim", OTHER_PW).await, "{what}: the new one wasn't set");
    }
    for (body, what) in [(form(&[]), "no confirmation"), (form(&[("current_password", "x")]), "a wrong one")] {
        let res = fx.post(&format!("/profile/{victim}/totp/disable"), &body, Some(&cookie)).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "2FA disable with {what} must be refused");
        assert!(fx.row("victim").await.has_totp(), "{what}: the victim keeps their second factor");
    }
    // Controls: with the manager's own password, both go through.
    let res = fx
        .post(
            &format!("/profile/{victim}/totp/disable"),
            &reauth_form(&[]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(!fx.row("victim").await.has_totp());
    let res = fx
        .post(
            &format!("/profile/{victim}"),
            &reauth_form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(fx.password_works("victim", OTHER_PW).await);
}

/// What the SSO provider's callback leaves on a session that confirmed (§5h): `sso_tests.rs` drives the
/// round trip itself; these tests start from its result.
async fn confirm_at_provider(fx: &Fx, token: &str) {
    let mut am: session::ActiveModel = fx.session_row(token).await.expect("session").into();
    am.reauth_until = Set(Some(now_secs() + 300));
    am.update(&fx.db).await.expect("confirm");
}

#[tokio::test]
async fn an_sso_account_confirms_at_its_provider_before_a_sensitive_change() {
    // An SSO account confirms at its provider (§5h); passing it for want of a local factor would let a
    // stolen session of an SSO manager reset anyone's password. No provider is mounted here, so it is
    // refused.
    let fx = Fx::with(|a| a.profile_managers(["admin"])).await;
    fx.user_in("boss", "admin").await;
    fx.make_sso("boss", "okta").await;
    // An SSO account's password hash is what `create_user` left; blank it, as a real SSO account has.
    fx.update_user("boss", |am| am.password_hash = Set(String::new())).await;
    let victim = fx.user("victim").await;
    let token = fx.session_for("boss").await;
    let cookie = fx.cookie(&token);
    let reset = form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]);

    let res = fx.post(&format!("/profile/{victim}"), &reset, Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "unconfirmed: {}", res.body);
    assert!(!fx.password_works("victim", OTHER_PW).await, "and nothing was written");

    // Confirmed at the provider: one reset goes through, and the confirmation is spent by it.
    confirm_at_provider(&fx, &token).await;
    let res = fx.post(&format!("/profile/{victim}"), &reset, Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::OK, "confirmed: {}", res.body);
    assert!(fx.password_works("victim", OTHER_PW).await);
    let again = form(&[("new_password", PW), ("confirm_password", PW)]);
    let res = fx.post(&format!("/profile/{victim}"), &again, Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "a second change needs a second confirmation");

    // The public API agrees, which is what an app keys its own UI hint off.
    let who = fx.identify_token(&token).await.expect("identity");
    assert!(fx.auth.can_reauthenticate(&who).await, "an SSO account is challenged");
    assert!(fx.auth.reauthenticate_with(&who, &ReauthInput::default()).await.is_err());

    // A local account with no factor at all still passes: it has nothing to be asked for.
    fx.user("bare").await;
    fx.update_user("bare", |am| am.password_hash = Set(String::new())).await;
    let who = fx.identify_token(&fx.session_for("bare").await).await.expect("identity");
    assert!(!fx.auth.can_reauthenticate(&who).await);
    assert!(fx.auth.reauthenticate_with(&who, &ReauthInput::default()).await.is_ok());
}

#[tokio::test]
async fn the_reauthenticate_api_accepts_a_password_or_a_code_and_nothing_else() {
    // The surface an app gates its *own* sensitive routes with (`examples/auth` uses it for one).
    let fx = Fx::new().await;
    fx.user("alice").await;
    let who = fx.identify_token(&fx.session_for("alice").await).await.expect("identity");

    assert!(fx.auth.can_reauthenticate(&who).await, "a local account can be challenged");
    assert!(fx.auth.reauthenticate_with(&who, &ReauthInput::password_or_code(PW, "")).await.is_ok(), "the current password");
    for (pw, code, what) in [
        ("", "", "nothing"),
        (OTHER_PW, "", "the wrong password"),
        (&PW.to_uppercase(), "", "the right password in the wrong case"),
        ("", "000000", "a code when the account has no 2FA"),
    ] {
        assert!(
            fx.auth.reauthenticate_with(&who, &ReauthInput::password_or_code(pw, code)).await.is_err(),
            "{what} must not re-authenticate"
        );
    }

    // With 2FA on, a current code works and a stale one doesn't.
    let secret = fx.enable_totp("alice").await;
    assert!(fx.auth.reauthenticate_with(&who, &ReauthInput::password_or_code("", &totp::current_code(&secret))).await.is_ok());
    assert!(
        fx.auth.reauthenticate_with(&who, &ReauthInput::password_or_code("", &totp::current_code(&secret))).await.is_err(),
        "the same code twice is a replay, even here"
    );
    assert!(fx.auth.reauthenticate_with(&who, &ReauthInput::password_or_code(PW, "")).await.is_ok(), "the password still works");
}

#[tokio::test]
async fn the_password_policy_applies_to_the_self_service_page() {
    // On by default: a weak password is refused, and refused *without writing* — the old one still works.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    for (weak, why) in [
        (WEAK_PW, "too short and a common value"),
        ("shortish", "under twelve characters"),
        ("passwordpassword", "a common value doubled"),
        ("abcdef-quintessence", "contains a run"),
        ("alice-in-wonderland", "contains the username"),
    ] {
        let res = fx
            .post(
                "/profile",
                &form(&[
                    ("current_password", PW),
                    ("new_password", weak),
                    ("confirm_password", weak),
                ]),
                Some(&cookie),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{weak:?} ({why}) must be refused");
        assert!(fx.password_works("alice", PW).await, "{weak:?}: the old password must still work");
        assert!(!fx.password_works("alice", weak).await, "{weak:?}: must not be stored");
    }
    // Control: an acceptable password still goes through, so the policy isn't refusing everything.
    let res = fx
        .post(
            "/profile",
            &form(&[
                ("current_password", PW),
                ("new_password", OTHER_PW),
                ("confirm_password", OTHER_PW),
            ]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(fx.password_works("alice", OTHER_PW).await);
}

#[tokio::test]
async fn the_password_policy_applies_to_a_managers_reset_too() {
    // Otherwise the reset route is the way around the rule the user has to satisfy — and it's the route
    // with *no* current-password check, so it would be the easier way.
    let fx = Fx::with(|a| a.profile_managers(["admin"])).await;
    fx.user_in("boss", "admin").await;
    let victim = fx.user("victim").await;
    let cookie = fx.cookie(&fx.session_for("boss").await);

    for weak in [WEAK_PW, "victim-of-fashion"] {
        let res = fx
            .post(
                &format!("/profile/{victim}"),
                &reauth_form(&[("new_password", weak), ("confirm_password", weak)]),
                Some(&cookie),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{weak:?} must be refused");
        assert!(!fx.password_works("victim", weak).await, "{weak:?}: must not be stored");
    }
    // …including the username check, which uses the **target's** name, not the manager's.
    let res = fx
        .post(
            &format!("/profile/{victim}"),
            &reauth_form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "control: a good password is accepted");
    assert!(fx.password_works("victim", OTHER_PW).await);
}

/// A refused new password doesn't spend the factor that confirmed the change: the password is
/// checked first, so the same code still confirms the corrected submit. (A spent code is refused when
/// replayed, which is what would fail here.)
#[tokio::test]
async fn a_refused_new_password_does_not_spend_the_confirmation() {
    let fx = Fx::with(|a| a.profile_managers(["admin"])).await;
    fx.user_in("boss", "admin").await;
    let victim = fx.user("victim").await;
    let secret = fx.enable_totp("boss").await;
    let cookie = fx.cookie(&fx.session_for("boss").await);
    let code = totp::current_code(&secret);
    let reset = |pw: &'static str| {
        let code = code.clone();
        let (fx, cookie) = (&fx, &cookie);
        async move {
            let body = form(&[("totp_code", &code), ("new_password", pw), ("confirm_password", pw)]);
            fx.post(&format!("/profile/{victim}"), &body, Some(cookie)).await
        }
    };
    assert_eq!(reset(WEAK_PW).await.status, StatusCode::BAD_REQUEST, "the policy refuses");
    let res = reset(OTHER_PW).await;
    assert_eq!(res.status, StatusCode::OK, "the same code still confirms: {}", res.body);
    assert!(fx.password_works("victim", OTHER_PW).await);
    // Control: once spent on a change, the code is refused.
    assert_eq!(reset(OTHER_PW).await.status, StatusCode::FORBIDDEN, "a spent code is refused");
}

#[tokio::test]
async fn the_password_policy_can_be_loosened_replaced_or_switched_off() {
    // A library shouldn't dictate this, so all three ways out have to actually work.
    //
    // Each part checks its **rejections first and its acceptance last**: a successful change rotates the
    // caller's session (see `changing_your_password_signs_out_every_other_session`), so a POST made after
    // one with the same cookie would be answered as anonymous — a redirect, not the verdict under test.
    //
    // 1. Off entirely — `hunter2` is accepted, which is the app's choice to make.
    let fx = Fx::with(|a| a.password_policy(None)).await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    // The pair check is *not* part of the policy, so it still applies with the policy off.
    let res = fx
        .post(
            "/profile",
            &form(&[("current_password", PW), ("new_password", "a"), ("confirm_password", "b")]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "mismatched pair is still refused");
    let res = fx
        .post(
            "/profile",
            &form(&[
                ("current_password", PW),
                ("new_password", WEAK_PW),
                ("confirm_password", WEAK_PW),
            ]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "policy off: {}", res.body);
    assert!(fx.password_works("alice", WEAK_PW).await);

    // 2. A looser preset: eight characters, still screened for common values.
    let fx = Fx::with(|a| a.password_policy(PasswordPolicy::nist_minimum())).await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    // The screening survives the looser length…
    let res = fx
        .post(
            "/profile",
            &form(&[
                ("current_password", PW),
                ("new_password", "password1"),
                ("confirm_password", "password1"),
            ]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "a common value is still refused");
    // …while ten characters, which the default would refuse, is now fine.
    let mid = "mangosteen";
    let res = fx
        .post(
            "/profile",
            &form(&[("current_password", PW), ("new_password", mid), ("confirm_password", mid)]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "nist_minimum accepts ten characters: {}", res.body);
    assert!(fx.password_works("alice", mid).await);

    // 3. An app's own predicate, replacing the policy outright — and it sees the username.
    let fx = Fx::with(|a| {
        a.password_policy(PasswordCheck::new(|pw, username| {
            if pw.contains(username) {
                Err("must not contain your name".into())
            } else if pw.len() < 4 {
                Err("must be at least 4 characters".into())
            } else {
                Ok(())
            }
        }))
    })
    .await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    for (pw, ok) in [("xy", false), ("alice1234", false), ("wxyz", true)] {
        let res = fx
            .post(
                "/profile",
                &form(&[("current_password", PW), ("new_password", pw), ("confirm_password", pw)]),
                Some(&cookie),
            )
            .await;
        let expected = if ok { StatusCode::OK } else { StatusCode::BAD_REQUEST };
        assert_eq!(res.status, expected, "custom check on {pw:?}: {}", res.body);
        if ok {
            assert!(fx.password_works("alice", pw).await, "{pw:?} should have been stored");
        }
    }
}

/// An app's own password form screens with `Auth::check_password`: the setting the module's pages
/// apply, a custom rule and the username included, so that form is no way around it.
#[tokio::test]
async fn an_apps_own_form_screens_with_the_policy_given_to_auth() {
    let fx = Fx::with(|a| a).await;
    assert!(fx.auth.check_password(WEAK_PW, "alice").is_err(), "the default policy refuses");
    assert!(fx.auth.check_password("alice-in-wonderland-1", "alice").is_err(), "the username too");
    assert!(fx.auth.check_password("a decent passphrase", "alice").is_ok(), "positive control");

    let fx = Fx::with(|a| {
        a.password_policy(PasswordCheck::new(|pw, _| {
            if pw.starts_with('x') { Ok(()) } else { Err("must start with x".into()) }
        }))
    })
    .await;
    assert_eq!(fx.auth.check_password("abc", "alice"), Err("must start with x".into()));
    assert!(fx.auth.check_password("xyz", "alice").is_ok(), "a custom rule is the one applied");

    let fx = Fx::with(|a| a.password_policy(None)).await;
    assert!(fx.auth.check_password(WEAK_PW, "alice").is_ok(), "off is off");
}

#[tokio::test]
async fn the_password_policy_does_not_govern_the_library_helpers() {
    // `create_user` / `set_password` / `make_admin` are called by the app's own code — a seeder, a
    // break-glass CLI — not by a person typing into a form. The policy governs typed input; if it
    // governed these, a deployment could be left with no way to set a password at all.
    let fx = Fx::new().await;
    create_user(&fx.db, "seeded", WEAK_PW).await.expect("create_user ignores the policy");
    assert!(fx.password_works("seeded", WEAK_PW).await);
    set_password(&fx.db, "seeded", "short").await.expect("set_password ignores the policy");
    assert!(fx.password_works("seeded", "short").await);
    // And the account really can log in with it, so this isn't a write that produces a dead credential.
    let res = fx.post("/login", &form(&[("username", "seeded"), ("password", "short")]), None).await;
    res.assert_redirect("/");
}

#[tokio::test]
async fn changing_your_password_signs_out_every_other_session() {
    // The most common reason to change a password is "I think someone else is in my account", and a
    // cookie that outlives the credential that produced it defeats exactly that. So: the other sessions
    // die, and the caller's own id is rotated (their old cookie was one of the ones that might be copied).
    let fx = Fx::new().await;
    let id = fx.user("alice").await;
    let mine = fx.session_for("alice").await;
    let elsewhere = fx.session_for("alice").await; // a laptop, or the intruder
    let other_user = fx.user("bob").await;
    let bobs = fx.session_for("bob").await;

    let res = fx
        .post(
            "/profile",
            &form(&[
                ("current_password", PW),
                ("new_password", OTHER_PW),
                ("confirm_password", OTHER_PW),
            ]),
            Some(&fx.cookie(&mine)),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(fx.password_works("alice", OTHER_PW).await, "control: the password did change");

    assert!(fx.session_row(&elsewhere).await.is_none(), "the other session must be deleted");
    assert!(fx.identify_token(&elsewhere).await.is_none(), "and must authenticate nothing");
    assert!(fx.session_row(&mine).await.is_none(), "the caller's old id is rotated away too");
    // The caller is handed a working replacement, so they aren't logged out mid-page.
    let issued = res.session_token(fx.auth.session_cookie_name()).expect("a replacement cookie");
    assert_ne!(issued, mine);
    assert_eq!(fx.identify_token(&issued).await.map(|w| w.username), Some("alice".into()));
    // Nobody else is touched.
    assert!(fx.identify_token(&bobs).await.is_some(), "another user's session must be untouched");
    let _ = (id, other_user);
}

#[tokio::test]
async fn a_manager_reset_signs_the_target_out_everywhere() {
    // The other half: a manager resetting a password for a suspected-compromised account must not leave
    // the intruder's session live. Here there is no session to spare — all of the target's go.
    let fx = Fx::with(|a| a.profile_managers(["admin"])).await;
    fx.user_in("boss", "admin").await;
    let victim = fx.user("victim").await;
    let victims = fx.session_for("victim").await;
    let bosses = fx.session_for("boss").await;

    let res = fx
        .post(
            &format!("/profile/{victim}"),
            &reauth_form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]),
            Some(&fx.cookie(&bosses)),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(fx.password_works("victim", OTHER_PW).await, "control: the reset happened");
    assert!(fx.session_row(&victims).await.is_none(), "the target's session must be deleted");
    assert!(fx.identify_token(&victims).await.is_none());
    assert!(fx.identify_token(&bosses).await.is_some(), "the manager stays signed in");
}

#[tokio::test]
async fn sign_out_other_sessions_keeps_the_caller_and_needs_a_csrf_token() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let mine = fx.session_for("alice").await;
    let elsewhere = fx.session_for("alice").await;
    fx.user("bob").await;
    let bobs = fx.session_for("bob").await;

    // The control that the feature is actually reachable: the profile page renders the form.
    let page = fx.get("/profile", Some(&fx.cookie(&mine))).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("/profile/sessions/revoke"), "the profile page must offer it");
    assert!(page.body.contains("Sign out other sessions"), "with a label: {}", page.body);

    // A state-changing route, so it is CSRF-checked like every other one — a cross-site post must not
    // be able to sign someone out of their devices.
    let res = fx.post_raw("/profile/sessions/revoke", "", Some(&fx.cookie(&mine))).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "no token, no revocation");
    assert!(fx.session_row(&elsewhere).await.is_some(), "and nothing was deleted");

    let res = fx.post("/profile/sessions/revoke", &form(&[]), Some(&fx.cookie(&mine))).await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(fx.session_row(&elsewhere).await.is_none(), "the other session goes");
    assert!(fx.session_row(&mine).await.is_some(), "the caller's own session stays");
    assert!(fx.identify_token(&mine).await.is_some(), "so the page they're on keeps working");
    assert!(fx.identify_token(&bobs).await.is_some(), "another user is untouched");
}

#[tokio::test]
async fn a_plain_user_cannot_reset_another_users_password_or_2fa() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let victim = fx.user("victim").await;
    let victim_secret = fx.enable_totp("victim").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    for (method, path) in [
        ("GET", format!("/profile/{victim}")),
        ("POST", format!("/profile/{victim}")),
        ("POST", format!("/profile/{victim}/totp/disable")),
    ] {
        let body = form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]);
        let res = match method {
            "GET" => fx.get(&path, Some(&cookie)).await,
            _ => fx.post(&path, &body, Some(&cookie)).await,
        };
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{method} {path} must be forbidden");
    }
    let row = fx.row("victim").await;
    assert!(fx.password_works("victim", PW).await, "victim's password must be unchanged");
    assert!(!fx.password_works("victim", OTHER_PW).await);
    assert_eq!(row.totp_secret.as_deref(), Some(victim_secret.as_str()), "2FA must stay enabled");
}

#[tokio::test]
async fn group_membership_alone_is_not_manager_rights() {
    // profile_managers(["superadmin"]) — a member of some *other* group (even the admin group) is
    // not a profile manager once the manager set has been narrowed.
    let fx = Fx::with(|a| a.profile_managers(["superadmin"])).await;
    fx.user_in("editor", "editors").await;
    fx.user_in("admin", "admin").await;
    let victim = fx.user("victim").await;

    for who in ["editor", "admin"] {
        let token = fx.session_for(who).await;
        let res = fx.get(&format!("/profile/{victim}"), Some(&fx.cookie(&token))).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{who} must not manage other profiles");
        let identity = fx.identify_token(&token).await.unwrap();
        assert!(
            !fx.auth.can_manage_others(&identity),
            "{who}: can_manage_others must agree with the route"
        );
    }
    // Control: a member of the configured manager group may.
    fx.user_in("root", "superadmin").await;
    let cookie = fx.cookie(&fx.session_for("root").await);
    let res = fx.get(&format!("/profile/{victim}"), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::OK);
}

#[tokio::test]
async fn manager_reset_of_an_unknown_user_is_a_404() {
    let fx = Fx::new().await;
    fx.user_in("admin", "admin").await;
    let cookie = fx.cookie(&fx.session_for("admin").await);
    let body = form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]);

    for id in ["9999", "not-a-number", "1e3", "-1"] {
        assert_eq!(
            fx.get(&format!("/profile/{id}"), Some(&cookie)).await.status,
            StatusCode::NOT_FOUND,
            "GET /profile/{id}"
        );
        assert_eq!(
            fx.post(&format!("/profile/{id}"), &body, Some(&cookie)).await.status,
            StatusCode::NOT_FOUND,
            "POST /profile/{id}"
        );
        assert_eq!(
            fx.post(&format!("/profile/{id}/totp/disable"), "", Some(&cookie)).await.status,
            StatusCode::NOT_FOUND,
            "POST /profile/{id}/totp/disable"
        );
    }
}

#[tokio::test]
async fn the_manager_route_is_not_a_way_around_your_own_current_password() {
    // A manager pointing the no-current-password reset form at *themselves* is bounced to /profile,
    // so the current-password check can't be skipped (and a stolen session can't rotate the password).
    let fx = Fx::new().await;
    let admin = fx.user_in("admin", "admin").await;
    let cookie = fx.cookie(&fx.session_for("admin").await);

    let res = fx
        .post(
            &format!("/profile/{admin}"),
            &reauth_form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]),
            Some(&cookie),
        )
        .await;
    res.assert_redirect("/profile");
    assert!(fx.password_works("admin", PW).await, "password must be unchanged");
    assert!(!fx.password_works("admin", OTHER_PW).await);

    // Nor by spelling the same id another way: the route compares the account, not the URL's text.
    for alias in [format!("0{admin}"), format!("+{admin}")] {
        let res = fx
            .post(
                &format!("/profile/{alias}"),
                &reauth_form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]),
                Some(&cookie),
            )
            .await;
        res.assert_redirect("/profile");
        assert!(fx.password_works("admin", PW).await, "{alias}: password must be unchanged");
    }
    // Positive control: the same form at another account's id is a manager's reset.
    let bob = fx.user("bob").await;
    let res = fx
        .post(
            &format!("/profile/{bob}"),
            &reauth_form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(fx.password_works("bob", OTHER_PW).await);
}

#[tokio::test]
async fn a_password_reset_does_not_re_enable_a_disabled_account() {
    // `set_password` writes only the hash: the new password is stored, but a closed account stays
    // closed — a reset must not be a back door to re-activation.
    let fx = Fx::new().await;
    fx.user_in("admin", "admin").await;
    let disabled = fx.user("disabled").await;
    fx.deactivate("disabled").await;
    let cookie = fx.cookie(&fx.session_for("admin").await);

    let res = fx
        .post(
            &format!("/profile/{disabled}"),
            &reauth_form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let row = fx.row("disabled").await;
    assert!(verify_password(&row.password_hash, OTHER_PW), "the new password is stored");
    assert!(!row.is_active, "the account must stay disabled");

    // …and it still can't log in with either password.
    for password in [PW, OTHER_PW] {
        let res =
            fx.post("/login", &form(&[("username", "disabled"), ("password", password)]), None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "a disabled account never logs in");
    }
    // The same holds for the boot-time seeder.
    make_admin(&fx.db, "admin", "disabled", PW).await.unwrap();
    assert!(!fx.row("disabled").await.is_active, "make_admin must not re-activate either");
}

#[tokio::test]
async fn set_password_refuses_an_unknown_user_instead_of_creating_one() {
    // A typo'd username must not silently become a new login.
    let fx = Fx::new().await;
    assert!(set_password(&fx.db, "nobody", PW).await.is_err());
    assert_eq!(user::Entity::find().all(&fx.db).await.unwrap().len(), 0, "no account was created");
    // Control: it does reset an existing user.
    fx.user("alice").await;
    set_password(&fx.db, "alice", OTHER_PW).await.unwrap();
    assert!(fx.password_works("alice", OTHER_PW).await);
}

#[tokio::test]
async fn the_seeder_leaves_an_existing_admins_2fa_alone() {
    // `make_admin` runs on every start in the examples: it must never strip an enrolled authenticator.
    let fx = Fx::new().await;
    fx.user("admin").await;
    let secret = fx.enable_totp("admin").await;

    make_admin(&fx.db, "admin", "admin", PW).await.unwrap();
    let row = fx.row("admin").await;
    assert_eq!(row.totp_secret.as_deref(), Some(secret.as_str()), "2FA must survive re-seeding");
    let who = fx.identify_token(&fx.session_for("admin").await).await.unwrap();
    assert!(who.in_group("admin"), "group membership is ensured");
}

#[tokio::test]
async fn break_glass_reopens_a_locked_out_admin_but_refuses_sso_accounts() {
    let fx = Fx::new().await;
    fx.user("admin").await;
    fx.enable_totp("admin").await;
    fx.deactivate("admin").await; // disabled *and* holding an authenticator nobody has
    let intruder = fx.session_for("admin").await; // whoever the account is being taken back from

    reset_admin_access(&fx.db, "admin", "admin", OTHER_PW).await.unwrap();
    let row = fx.row("admin").await;
    assert!(row.is_active, "break-glass re-activates");
    assert!(fx.session_row(&intruder).await.is_none(), "and ends the sessions the account had");
    assert!(row.totp_secret.is_none() && row.totp_pending.is_none(), "break-glass clears 2FA");

    // The point of it: the admin can log in with the new password, with no second-factor step.
    let res = fx.post("/login", &form(&[("username", "admin"), ("password", OTHER_PW)]), None).await;
    res.assert_redirect("/"); // not /login/totp
    let token = res.session_token(fx.auth.session_cookie_name()).expect("session cookie");
    let who = fx.identify_token(&token).await.expect("logged in");
    assert!(who.in_group("admin"), "and lands in the admin group");
    assert!(!fx.password_works("admin", PW).await, "the old password is gone");

    // It refuses to graft a local password onto an SSO account (that would take it out of the IdP's
    // hands), and leaves the account untouched.
    fx.user("federated").await;
    fx.make_sso("federated", "okta").await;
    let err = reset_admin_access(&fx.db, "admin", "federated", OTHER_PW).await.unwrap_err();
    assert!(format!("{err}").contains("okta"), "the error names the provider: {err}");
    let row = fx.row("federated").await;
    assert!(row.is_sso() && fx.password_works("federated", PW).await, "untouched");
    assert_eq!(
        fx.post("/login", &form(&[("username", "federated"), ("password", OTHER_PW)]), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn break_glass_clears_the_recovery_codes_and_the_replay_guard() {
    // Break-glass discards the second factor, so it must discard the ways past it too: a recovery code
    // surviving it would open the next enrolment, and a stale `totp_last_step` would refuse its codes.
    let fx = Fx::new().await;
    let id = fx.user("alice").await;
    let mut cookie = fx.cookie(&fx.session_for("alice").await);
    let (_secret, codes) = enrol_with_codes(&fx, "alice", &mut cookie).await;
    let recover = |code: String| {
        let fx = &fx;
        async move {
            let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
            res.assert_redirect("/login/totp");
            let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();
            fx.post("/login/totp", &form(&[("recovery_code", &code)]), Some(&fx.cookie(&pending))).await
        }
    };
    // Control: before break-glass a code gets in.
    recover(codes[0].clone()).await.assert_redirect("/profile");
    assert!(fx.row("alice").await.totp_last_step.is_some(), "enrolment spent its step");

    reset_admin_access(&fx.db, "admin", "alice", PW).await.unwrap();
    let row = fx.row("alice").await;
    assert!(!row.has_totp() && row.totp_last_step.is_none(), "secret and replay guard cleared");
    assert_eq!(recovery::remaining(&fx.db, id).await, 0, "the codes are gone");
    // Re-enrolled (an authenticator of whoever holds the account now), an old code opens nothing.
    fx.enable_totp("alice").await;
    let res = recover(codes[1].clone()).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "an old code must not survive break-glass");
}

#[tokio::test]
async fn break_glass_creates_the_admin_when_there_is_none() {
    // A fresh database: the flag has to bootstrap the account, not just reset it.
    let fx = Fx::new().await;
    reset_admin_access(&fx.db, "admin", "root", PW).await.unwrap();
    let row = fx.row("root").await;
    assert!(row.is_active && row.totp_secret.is_none());
    let res = fx.post("/login", &form(&[("username", "root"), ("password", PW)]), None).await;
    res.assert_redirect("/");
    let who = fx.identify_token(&res.session_token(fx.auth.session_cookie_name()).unwrap()).await;
    assert!(who.expect("logged in").in_group("admin"));
}

#[tokio::test]
async fn an_sso_account_cannot_set_a_local_password_but_may_enrol_totp() {
    let fx = Fx::new().await;
    fx.user("federated").await;
    fx.make_sso("federated", "okta").await;
    let cookie = fx.cookie(&fx.session_for("federated").await);

    // The profile page has no password form…
    let res = fx.get("/profile", Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.body.contains("single"), "expected the SSO notice: {}", res.body);
    assert!(!res.body.contains("current_password"), "no password form for an SSO account");

    // …and the write routes are refused, not just hidden.
    let res = fx
        .post(
            "/profile",
            &form(&[
                ("current_password", PW),
                ("new_password", OTHER_PW),
                ("confirm_password", OTHER_PW),
            ]),
            Some(&cookie),
        )
        .await;
    res.assert_redirect("/profile");
    assert!(fx.password_works("federated", PW).await, "the local hash must not be rewritten");
    assert!(!fx.password_works("federated", OTHER_PW).await);

    // …but this site's TOTP may be added (§5m: a site that distrusts its IdP asks for its own), once the
    // account has confirmed at its provider (§5h). Each attempt spends a confirmation, as it would a code.
    assert_eq!(fx.get("/profile/totp", Some(&cookie)).await.status, StatusCode::OK);
    let pending = fx.row("federated").await.totp_pending.expect("enrolment started");
    let code = totp::current_code(&pending);
    let res = fx.post("/profile/totp", &form(&[("code", &code)]), Some(&cookie)).await;
    assert!(res.body.contains("alert-danger") && !res.body.contains("didn&#39;t match"), "unconfirmed, refused before the code: {}", res.body);
    assert!(fx.row("federated").await.totp_secret.is_none());
    let token = cookie.split('=').nth(1).unwrap().to_string();
    confirm_at_provider(&fx, &token).await;
    let res = fx.post("/profile/totp", &form(&[("code", "000000")]), Some(&cookie)).await;
    assert!(res.body.contains("didn&#39;t match"), "a wrong code is refused: {}", res.body);
    assert!(fx.row("federated").await.totp_secret.is_none());
    confirm_at_provider(&fx, &token).await;
    let res = fx.post("/profile/totp", &form(&[("code", &code)]), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(fx.row("federated").await.has_totp(), "control: the right code enrols it");
}

#[tokio::test]
async fn a_manager_reset_cannot_turn_an_sso_account_into_a_password_login() {
    // A manager's reset is **refused** for an SSO target, the way the self-service page refuses itself:
    // there is no local password to set, so storing a hash would only leave a dead credential in the row
    // that reads like a real one. And the defence behind it must hold regardless — `verify_credentials`
    // refuses a password login for any `sso_provider` account — so even a hash written some other way
    // (an admin-panel edit, a CSV import) can't become a bypass.
    let fx = Fx::new().await;
    let sso = fx.user("federated").await;
    let before = fx.row("federated").await.password_hash;
    fx.make_sso("federated", "okta").await;
    fx.user_in("admin", "admin").await;
    let cookie = fx.cookie(&fx.session_for("admin").await);

    // The GET offers a notice, not a reset form — a form here could only ever error.
    let page = fx.get(&format!("/profile/{sso}"), Some(&cookie)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("okta"), "the provider is named: {}", page.body);
    assert!(!page.body.contains("new_password"), "no reset form for an SSO account: {}", page.body);

    let res = fx
        .post(
            &format!("/profile/{sso}"),
            &reauth_form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "the reset must be refused");
    assert!(res.body.contains("single sign-on"), "and say why: {}", res.body);
    let row = fx.row("federated").await;
    assert!(row.is_sso(), "the account stays external");
    assert_eq!(row.password_hash, before, "and its stored hash is untouched");

    for password in [PW, OTHER_PW] {
        let res =
            fx.post("/login", &form(&[("username", "federated"), ("password", password)]), None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "SSO accounts never log in by password");
        assert!(res.session_token(fx.auth.session_cookie_name()).is_none());
    }

    // Control: a *local* target is still resettable through the same route.
    let local = fx.user("local").await;
    let res = fx
        .post(
            &format!("/profile/{local}"),
            &reauth_form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(fx.password_works("local", OTHER_PW).await, "the guard didn't break the normal path");
}

#[tokio::test]
async fn a_blank_totp_secret_is_no_second_factor() {
    // Same trap as a blank `sso_provider`, with a worse outcome: treating `Some("")` as "2FA on" would
    // demand a login code that no authenticator can produce — the account could never log in again.
    let fx = Fx::new().await;
    fx.user("alice").await;
    fx.update_user("alice", |am| {
        am.totp_secret = Set(Some(String::new()));
        am.totp_pending = Set(Some("   ".into()));
    })
    .await;
    let row = fx.row("alice").await;
    assert!(!row.has_totp(), "blank is not an active secret");
    assert_eq!(row.totp_key(), None);
    assert_eq!(row.pending_totp_key(), None, "blank is not an enrolment in progress");

    // Login completes in one step — no second factor demanded, no half-authenticated session.
    let res = fx.try_login("alice").await;
    res.assert_redirect("/");
    let token = res.session_token(fx.auth.session_cookie_name()).expect("logged in");
    assert!(!fx.session_row(&token).await.unwrap().awaiting_totp);
    assert!(fx.identify_token(&token).await.is_some());

    // The profile page offers to *set up* 2FA rather than to disable it…
    let page = fx.get("/profile", Some(&fx.cookie(&token))).await;
    assert!(page.body.contains("Set up 2FA"), "2FA reads as off: {}", page.body);
    assert!(!page.body.contains("Disable 2FA"));
    // …and a code posted against the blank pending secret can't activate anything.
    let res = fx.post("/profile/totp", &form(&[("code", "000000")]), Some(&fx.cookie(&token))).await;
    res.assert_redirect("/profile"); // "nothing in progress"
    assert!(!fx.row("alice").await.has_totp());

    // Control: a real secret does demand the second factor.
    let secret = fx.enable_totp("alice").await;
    assert_eq!(fx.row("alice").await.totp_key(), Some(secret.as_str()));
    fx.try_login("alice").await.assert_redirect("/login/totp");
}

#[tokio::test]
async fn a_blank_sso_provider_is_a_local_account() {
    // An admin form that leaves the nullable `sso_provider` column empty writes `""` — the account it
    // creates must still be an ordinary local one. Treating `Some("")` as "external" silently produced
    // accounts that could never log in and whose profile page offered nothing to change.
    let fx = Fx::new().await;
    fx.user("alice").await;
    fx.update_user("alice", |am| am.sso_provider = Set(Some(String::new()))).await;
    let row = fx.row("alice").await;
    assert!(!row.is_sso(), "blank is not a provider");
    assert_eq!(row.sso_key(), None);

    // …so password login works,
    let res = fx.try_login("alice").await;
    res.assert_redirect("/");
    let token = res.session_token(fx.auth.session_cookie_name()).expect("logged in");
    // …the profile page offers the password form rather than the read-only SSO notice,
    let page = fx.get("/profile", Some(&fx.cookie(&token))).await;
    assert!(page.body.contains("current_password"), "local password form: {}", page.body);
    assert!(!page.body.contains("single sign-on"));
    // …2FA enrolment is available,
    assert_eq!(fx.get("/profile/totp", Some(&fx.cookie(&token))).await.status, StatusCode::OK);
    // …and break-glass doesn't refuse it as an external account.
    reset_admin_access(&fx.db, "admin", "alice", OTHER_PW).await.unwrap();
    assert!(fx.password_works("alice", OTHER_PW).await);

    // Whitespace-only is blank too; a real key still means SSO.
    fx.update_user("alice", |am| am.sso_provider = Set(Some("   ".into()))).await;
    assert!(!fx.row("alice").await.is_sso(), "whitespace is not a provider");
    fx.update_user("alice", |am| am.sso_provider = Set(Some("okta".into()))).await;
    let row = fx.row("alice").await;
    assert!(row.is_sso() && row.sso_key() == Some("okta"));
    assert_eq!(
        fx.post("/login", &form(&[("username", "alice"), ("password", OTHER_PW)]), None).await.status,
        StatusCode::UNAUTHORIZED,
        "a real provider still refuses password login"
    );
}

// ===================== Attempt limiting (brute-force brake) =====================

impl Resp {
    /// The `Retry-After` value, which every 429 must carry.
    fn retry_after(&self) -> i64 {
        self.headers
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("a 429 must carry Retry-After: {:?}", self.headers))
    }

    /// Assert this is a lockout response: 429, a sane `Retry-After`, a message that says to come back
    /// later — and nothing that reveals whether the account exists.
    fn assert_locked_out(&self, window: i64) {
        assert_eq!(self.status, StatusCode::TOO_MANY_REQUESTS, "expected a lockout: {}", self.body);
        let retry = self.retry_after();
        assert!(retry >= 1 && retry <= window, "Retry-After {retry} outside 1..={window}");
        assert!(self.body.contains("Too many failed attempts"), "{}", self.body);
        assert!(!self.body.to_lowercase().contains("no such"), "no enumeration hint");
    }
}

/// A policy that locks an account after `after` failures for `secs`, with the address counter off —
/// so a test about accounts isn't also tripping the address budget.
fn by_account(after: u32, secs: i64) -> Lockout {
    Lockout { username_after: after, username_duration_secs: secs, ip_after: 0, ..Lockout::default() }
}

#[tokio::test]
async fn login_locks_the_account_after_the_configured_failures() {
    let fx = Fx::with_lockout(by_account(3, 900)).await;
    fx.user("alice").await;

    for i in 1..=3 {
        let res = fx.fail_login("alice", 1).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "failure {i} is a plain 401");
    }
    // The 4th attempt is refused *with the correct password* — the secret is never looked at.
    let res = fx.try_login("alice").await;
    res.assert_locked_out(900);
    assert!(res.session_token(fx.auth.session_cookie_name()).is_none(), "no session cookie");
    assert_eq!(session::Entity::find().all(&fx.db).await.unwrap().len(), 0, "no session row");
    assert!(fx.password_works("alice", PW).await, "and the account is otherwise untouched");
}

#[tokio::test]
async fn a_locked_key_ignores_further_failures_and_an_expired_one_starts_over() {
    // A locked key records nothing more: counting on would push its expiry out with every attempt,
    // so an attacker could keep an account locked for ever. An expired count starts over.
    use lockout::{ip_entity, username_entity, IpLockout, UsernameLockout};
    let fx = Fx::new().await;
    let (users, ips) = (UsernameLockout::new(fx.db.clone(), 2, 900), IpLockout::new(fx.db.clone(), 2, 900, vec![]));
    let ip: std::net::IpAddr = "192.0.2.7".parse().unwrap();
    assert!(!users.record_failure("alice").await && users.record_failure("alice").await, "locks on the 2nd");
    assert!(!ips.record_failure(ip).await && ips.record_failure(ip).await, "locks on the 2nd");
    // The lock is 100 seconds old; another failure must leave it as it is.
    let earlier = now_secs() - 100;
    let db = &fx.db;
    let set = |at: i64| async move {
        username_entity::Entity::update_many()
            .col_expr(username_entity::Column::LastFailureAt, sea_orm::sea_query::Expr::value(at))
            .exec(db).await.unwrap();
        ip_entity::Entity::update_many()
            .col_expr(ip_entity::Column::LastFailureAt, sea_orm::sea_query::Expr::value(at))
            .exec(db).await.unwrap();
    };
    let rows = || async {
        let u = username_entity::Entity::find().one(db).await.unwrap().unwrap();
        let i = ip_entity::Entity::find().one(db).await.unwrap().unwrap();
        ((u.failures, u.last_failure_at), (i.failures, i.last_failure_at))
    };
    set(earlier).await;
    assert!(!users.record_failure("alice").await && !ips.record_failure(ip).await);
    assert_eq!(rows().await, ((2, earlier), (2, earlier)), "locked: nothing recorded, expiry unmoved");
    // Control: expired (last failure past the duration), the next failure counts from one.
    set(now_secs() - 1000).await;
    assert!(!users.record_failure("alice").await && !ips.record_failure(ip).await);
    let ((u, _), (i, _)) = rows().await;
    assert_eq!((u, i), (1, 1), "an expired count starts over");
}

/// The accounts panel's search, filters and sort reach only what it shows. A hidden or write-only
/// text column (the TOTP secret, the password hash) answered "is this in it?" through which rows came
/// back, so a reader of the panel could spell out another user's TOTP secret a few characters at a time.
/// The accounts panel's `id` links to the credentials page; an app that puts that link elsewhere
/// drops it with `default_format`, and the cell is the plain id again.
#[tokio::test]
async fn an_app_can_take_the_credentials_link_off_the_accounts_panels_id() {
    use crate::crud::{Crud, Table, ViewState};
    let fx = Fx::new().await;
    fx.user("alice").await;
    let id = fx.row("alice").await.id;
    let link = format!("href=\"/profile/{id}\"");
    let render = |m: crate::crud::MetaModel<user::Entity>| {
        let db = fx.db.clone();
        async move {
            let mut crud = Crud::new(db);
            crud.register(m, crate::authz::Open);
            let e = crud.into_engine();
            Table::new(&e, "auth_user").render_for(&HeaderMap::new(), &ViewState::default()).await.unwrap()
        }
    };
    let html = render(user::meta_model(&fx.auth)).await;
    assert!(html.contains(&link), "positive control: the library's link is there");

    let mut m = user::meta_model(&fx.auth);
    m.field("id").default_format();
    let html = render(m).await;
    assert!(!html.contains(&link), "the link is gone");
    assert!(html.contains(&format!("<td>{id}</td>")), "and the id is a plain cell");
}

#[tokio::test]
async fn the_accounts_panel_never_searches_filters_or_sorts_by_a_secret() {
    use crate::crud::{Crud, Table, ViewState};
    let fx = Fx::new().await;
    fx.user("alice").await;
    fx.user("bob").await;
    // Secrets ordered against the usernames, so obeying `sort=totp_secret` would flip the rows.
    fx.update_user("alice", |am| am.totp_secret = Set(Some("ZZBSWY3DPEHPK3PX".into()))).await;
    fx.update_user("bob", |am| am.totp_secret = Set(Some("AAAQEAYEAUDAOCAJ".into()))).await;
    let hash = fx.row("alice").await.password_hash;
    let mut crud = Crud::new(fx.db.clone());
    crud.register(user::meta_model(&fx.auth), crate::authz::Open);
    let e = crud.into_engine();
    let listed = |query: &'static str| {
        let e = &e;
        async move {
            let html = Table::new(e, "auth_user").render_for(&HeaderMap::new(), &ViewState::from_query(query)).await.unwrap();
            // A cell is `<td>name` and then markup or whitespace, never more letters.
            let pos = |name: &str| {
                let open = format!("<td>{name}");
                html.match_indices(&open)
                    .find(|(i, _)| !html[i + open.len()..].starts_with(|c: char| c.is_alphanumeric()))
                    .map(|(i, _)| i)
            };
            let mut rows: Vec<(usize, &str)> =
                ["alice", "bob"].into_iter().filter_map(|n| pos(n).map(|p| (p, n))).collect();
            rows.sort();
            rows.into_iter().map(|(_, n)| n).collect::<Vec<_>>()
        }
    };
    // Search: the username finds its row (the control); a secret's fragment finds nothing.
    assert_eq!(listed("q=alice").await, ["alice"]);
    assert_eq!(listed("q=ZZBSWY3").await, Vec::<&str>::new(), "the TOTP secret is not searched");
    assert_eq!(listed("q=argon2id").await, Vec::<&str>::new(), "nor the password hash");
    // Filters: one on a published column narrows; one on the write-only hash is dropped.
    assert_eq!(listed("filter[username]=alice").await, ["alice"]);
    let by_hash = format!("filter[password_hash]={}", urlencode(&hash));
    let by_hash: &'static str = Box::leak(by_hash.into_boxed_str());
    assert_eq!(listed(by_hash).await, ["alice", "bob"], "the hash is not a filter");
    // Sort: by a published column it reorders; by the hidden secret it is dropped.
    assert_eq!(listed("sort=username:desc").await, ["bob", "alice"]);
    assert_eq!(listed("sort=totp_secret").await, ["alice", "bob"], "the secret is not a sort key");
    // The engine refuses a search naming a hidden column outright.
    let q = crate::crud::ListQuery { search: vec![(Some("totp_secret".into()), "ZZ".into())], ..Default::default() };
    assert!(e.list("auth_user", &q, false).await.is_err());
}

#[tokio::test]
async fn an_unknown_username_locks_the_same_way() {
    // Otherwise the lockout itself would reveal which accounts exist.
    let fx = Fx::with_lockout(by_account(2, 900)).await;
    fx.user("alice").await;
    fx.fail_login("ghost", 2).await;
    let ghost = fx.post("/login", &form(&[("username", "ghost"), ("password", "x")]), None).await;
    ghost.assert_locked_out(900);

    fx.fail_login("alice", 2).await;
    let alice = fx.try_login("alice").await;
    alice.assert_locked_out(900);
    assert_eq!(ghost.status, alice.status);
    assert_eq!(ghost.body, alice.body, "same response for a real and a made-up account");
}

#[tokio::test]
async fn a_lockout_is_per_account_and_case_cannot_dodge_it() {
    let fx = Fx::with_lockout(by_account(2, 900)).await;
    fx.user("alice").await;
    fx.user("bob").await;

    // Two failures as "alice", a third as "ALICE" — same row, so alice is locked…
    fx.fail_login("alice", 2).await;
    fx.post("/login", &form(&[("username", "ALICE"), ("password", "wrong")]), None)
        .await
        .assert_locked_out(900);
    fx.try_login("alice").await.assert_locked_out(900);
    // …while bob is unaffected.
    fx.try_login("bob").await.assert_redirect("/");
}

#[tokio::test]
async fn a_locked_account_records_nothing_so_the_lock_cannot_be_held_open() {
    // The row must keep the failure count and timestamp of the attempt that locked it; if further
    // attempts bumped `last_failure_at`, an attacker could keep someone locked out indefinitely.
    let fx = Fx::with_lockout(by_account(2, 900)).await;
    fx.user("alice").await;
    fx.fail_login("alice", 2).await;
    let locked_at = fx.lockout_row("alice").await.expect("row");

    for _ in 0..5 {
        fx.fail_login("alice", 1).await.assert_locked_out(900);
    }
    let after = fx.lockout_row("alice").await.expect("row");
    assert_eq!(after.failures, locked_at.failures, "count unchanged while locked");
    assert_eq!(after.last_failure_at, locked_at.last_failure_at, "expiry not pushed out");
}

#[tokio::test]
async fn a_successful_login_clears_the_accounts_failures() {
    let fx = Fx::with_lockout(by_account(3, 900)).await;
    fx.user("alice").await;

    fx.fail_login("alice", 2).await;
    fx.try_login("alice").await.assert_redirect("/"); // clears the row
    assert!(fx.lockout_row("alice").await.is_none(), "the row is gone, not just reset");
    // If the count had survived, the next two failures would lock the account.
    let res = fx.fail_login("alice", 2).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "the counter restarted: {}", res.body);
    fx.try_login("alice").await.assert_redirect("/");
}

#[tokio::test]
async fn the_totp_step_shares_the_accounts_bucket() {
    // The second factor is still an *unauthenticated* check — the session grants nothing until the
    // code is confirmed — and 6 digits are the most guessable secret we hold.
    let fx = Fx::with_lockout(by_account(3, 900)).await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;

    let res = fx.try_login("alice").await;
    res.assert_redirect("/login/totp");
    let session = fx.cookie(&res.session_token(fx.auth.session_cookie_name()).unwrap());

    for _ in 0..3 {
        let res = fx.post("/login/totp", &form(&[("code", "000000")]), Some(&session)).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }
    // A *correct* code is now refused too — 6 digits get the same brake as the password.
    let code = totp::current_code(&secret);
    let res = fx.post("/login/totp", &form(&[("code", &code)]), Some(&session)).await;
    res.assert_locked_out(900);
    assert!(fx.session_row(&session[session.find('=').unwrap() + 1..]).await.unwrap().awaiting_totp);
    // And because it's one bucket, password login is locked as well.
    fx.try_login("alice").await.assert_locked_out(900);
}

#[tokio::test]
async fn the_password_does_not_empty_the_bucket_the_code_is_guessed_against() {
    // With the password known, re-entering it between rounds of guesses at the code must not reset
    // the account's count: otherwise each login buys another `after - 1` guesses at 6 digits.
    let fx = Fx::with_lockout(by_account(3, 900)).await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;

    let mut session = String::new();
    for _ in 0..3 {
        // A fresh password step each time, then one wrong code.
        let res = fx.try_login("alice").await;
        res.assert_redirect("/login/totp");
        session = fx.cookie(&res.session_token(fx.auth.session_cookie_name()).unwrap());
        let res = fx.post("/login/totp", &form(&[("code", "000000")]), Some(&session)).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }
    let code = totp::current_code(&secret);
    let res = fx.post("/login/totp", &form(&[("code", &code)]), Some(&session)).await;
    res.assert_locked_out(900);

    // Positive control: a completed sign-in does clear the account's count.
    let fx = Fx::with_lockout(by_account(3, 900)).await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;
    let res = fx.try_login("alice").await;
    let session = fx.cookie(&res.session_token(fx.auth.session_cookie_name()).unwrap());
    fx.post("/login/totp", &form(&[("code", "000000")]), Some(&session)).await;
    let code = totp::current_code(&secret);
    let res = fx.post("/login/totp", &form(&[("code", &code)]), Some(&session)).await;
    res.assert_redirect("/");
    assert!(fx.lockout_row("alice").await.is_none(), "a completed sign-in clears the count");
}

#[tokio::test]
async fn a_forged_post_cannot_spend_the_attempt_budget() {
    // If CSRF-rejected posts counted, any site could lock a user out of their account by making a
    // browser fire off a handful of cross-site logins.
    let fx = Fx::with_lockout(by_account(3, 900)).await;
    fx.user("alice").await;

    for _ in 0..20 {
        let res = fx
            .post_raw("/login", &form(&[("username", "alice"), ("password", "wrong")]), None)
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "no CSRF token → rejected before counting");
    }
    assert!(fx.lockout_row("alice").await.is_none(), "nothing was recorded");
    fx.try_login("alice").await.assert_redirect("/"); // not locked
}

#[tokio::test]
async fn authenticated_credential_checks_are_not_limited() {
    // Deliberate: the brake exists for *unauthenticated* brute force. Someone posting to /profile
    // already holds a session, which is a session-theft problem with its own mitigations — and if we
    // counted it, a stolen session could lock the real user out of logging in.
    let fx = Fx::with_lockout(by_account(3, 900)).await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    let wrong = form(&[
        ("current_password", OTHER_PW),
        ("new_password", "new-secret"),
        ("confirm_password", "new-secret"),
    ]);

    for _ in 0..10 {
        let res = fx.post("/profile", &wrong, Some(&cookie)).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "rejected, but never locked out");
    }
    assert!(fx.lockout_row("alice").await.is_none(), "no lockout row for an authenticated check");
    fx.try_login("alice").await.assert_redirect("/"); // login untouched
    assert!(fx.password_works("alice", PW).await, "and no password was changed");
}

#[tokio::test]
async fn enrolment_codes_are_not_limited_either() {
    // Also authenticated, and the code being guessed is the caller's *own* pending secret — there is
    // no other account to reach by guessing it.
    let fx = Fx::with_lockout(by_account(3, 900)).await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    fx.get("/profile/totp", Some(&cookie)).await; // mints the pending secret
    let pending = fx.row("alice").await.totp_pending.expect("pending secret");

    for _ in 0..10 {
        let res = fx.post("/profile/totp", &reauth_form(&[("code", "000000")]), Some(&cookie)).await;
        assert_eq!(res.status, StatusCode::OK, "a wrong code just re-shows the form");
    }
    assert!(fx.lockout_row("alice").await.is_none());
    // The right code still enrols; nothing was locked on the way.
    fx.post("/profile/totp", &reauth_form(&[("code", &totp::current_code(&pending))]), Some(&cookie)).await;
    assert!(fx.row("alice").await.has_totp(), "2FA enabled");
}

#[tokio::test]
async fn forwarded_headers_are_ignored_unless_the_app_trusts_a_proxy() {
    // The security-critical direction: unproxied, `X-Forwarded-For` is attacker-supplied, so a caller
    // must not be able to choose whose address gets locked out. Failures are counted against the peer.
    let fx = Fx::with_lockout(Lockout { ip_after: 2, ..Lockout::default() }).await;
    fx.user("alice").await;

    for _ in 0..2 {
        fx.post_forwarded("9.9.9.9", "ghost", "wrong").await;
    }
    assert_eq!(fx.auth.ip_lockout().locked("9.9.9.9".parse().unwrap()).await, None, "spoof not counted");
    let peer = fx.auth.ip_lockout().locked("127.0.0.1".parse().unwrap()).await;
    assert!(peer.is_some(), "the socket peer was counted instead");
    // …so the lockout follows the real connection, whatever header it sent.
    fx.post_forwarded("1.2.3.4", "alice", PW).await.assert_locked_out(900);
}

#[tokio::test]
async fn a_trusted_proxy_makes_the_forwarded_hop_the_subject() {
    // The proxied deployment: one flag, and the library resolves the client itself.
    let fx = Fx::behind_proxy(Lockout {
        username_after: 100,
        ip_after: 2,
        ..Lockout::default()
    })
    .await;
    fx.user("alice").await;

    for _ in 0..2 {
        fx.post_forwarded("198.51.100.9", "ghost", "wrong").await;
    }
    assert!(fx.auth.ip_lockout().locked("198.51.100.9".parse().unwrap()).await.is_some());
    fx.post_forwarded("198.51.100.9", "alice", PW).await.assert_locked_out(900);
    // Another client behind the same proxy is untouched, and the proxy's own address was never counted.
    fx.post_forwarded("203.0.113.7", "alice", PW).await.assert_redirect("/");
    assert_eq!(fx.auth.ip_lockout().locked("127.0.0.1".parse().unwrap()).await, None, "peer not counted");
}

#[tokio::test]
async fn an_apps_own_middleware_can_supply_the_address() {
    // There is no resolver hook any more, and this is why one isn't needed: for a topology stranger than
    // "one proxy sets X-Forwarded-For" — here a CDN's own header — the app writes four lines of
    // middleware that insert the same `RealIp`, and every consumer (the lockout, the audit events, its
    // own handlers) reads it without knowing anything changed.
    let db = Database::connect("sqlite::memory:").await.expect("sqlite in-memory");
    migrate(&db).await.expect("migrate");
    let lockout = Lockout { username_after: 100, ip_after: 2, ..Lockout::default() };
    let auth = Auth::new(db.clone(), lockout).secure_cookies(false);
    // Note `TrustProxy` is *not* used at all: the app's own resolution replaces it outright.
    let app = auth.routes().layer(axum::middleware::from_fn(
        |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
            // The CDN's header first, then — via the public `middleware::client_ip` — the standard rules,
            // so an app composes with them instead of reimplementing them.
            let cdn = req
                .headers()
                .get("cf-connecting-ip")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse().ok());
            let ip = cdn.or_else(|| crate::middleware::client_ip(false, req.headers(), None));
            if let Some(ip) = ip {
                req.extensions_mut().insert(crate::middleware::RealIp(ip));
            }
            next.run(req).await
        },
    ));
    let fx = Fx { db, auth, app };
    fx.user("alice").await;

    for _ in 0..2 {
        fx.post_cdn("198.51.100.9", "ghost", "wrong").await;
    }
    assert!(
        fx.auth.ip_lockout().locked("198.51.100.9".parse().unwrap()).await.is_some(),
        "the CDN's address is what got counted"
    );
    fx.post_cdn("198.51.100.9", "alice", PW).await.assert_locked_out(900);
    // A different client through the same CDN is unaffected…
    fx.post_cdn("203.0.113.7", "alice", PW).await.assert_redirect("/");
    // …and the socket peer was never the subject, since the app's middleware never looks at it.
    assert_eq!(fx.auth.ip_lockout().locked("127.0.0.1".parse().unwrap()).await, None);
}

#[tokio::test]
async fn per_ip_limiting_catches_username_spraying_when_the_peer_is_the_client() {
    // The default deployment: exposed directly, so the socket peer is the client and needs no wiring.
    let fx = Fx::with_lockout(Lockout {
        username_after: 100,
        ip_after: 3,
        ip_duration_secs: 900,
        ..Lockout::default()
    })
    .await;
    fx.user("alice").await;
    let attacker = "203.0.113.7:5000";

    for i in 0..3 {
        let res = fx
            .post_from(
                "/login",
                &form(&[("username", &format!("ghost{i}")), ("password", "wrong")]),
                None,
                attacker,
            )
            .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "spray {i}");
    }
    // A fourth attempt from that address is refused — even a *valid* login for an untouched account.
    let res = fx
        .post_from("/login", &form(&[("username", "alice"), ("password", PW)]), None, attacker)
        .await;
    res.assert_locked_out(900);
    assert!(res.session_token(fx.auth.session_cookie_name()).is_none());
    // Another address is unaffected, and so is the account itself.
    fx.post_from("/login", &form(&[("username", "alice"), ("password", PW)]), None, "198.51.100.9:443")
        .await
        .assert_redirect("/");
}

#[tokio::test]
async fn a_whitelisted_address_is_never_locked_out_however_it_arrives() {
    // The office range / monitoring probe case. The exemption has to hold for every way an address can
    // reach us — plain v4, real v6, and the IPv4-mapped form a dual-stack listener reports — and for
    // both the login route and the app's own surfaces, since both go through `IpLockout`.
    let allow = crate::net::parse_nets(&[
        "10.0.0.0/8".into(),
        "2001:db8::/32".into(),
        "::ffff:198.51.100.0/120".into(), // written mapped; must still match a plain v4 client
    ]);
    let fx = Fx::behind_proxy(Lockout {
        username_after: 0, // isolate the address counter
        ip_after: 2,
        ip_whitelist: allow,
        ..Lockout::default()
    })
    .await;
    fx.user("alice").await;
    let ips = fx.auth.ip_lockout();

    for exempt in ["10.9.9.9", "::ffff:10.9.9.9", "2001:db8::1", "198.51.100.9", "::ffff:198.51.100.9"] {
        let addr: std::net::IpAddr = exempt.parse().unwrap();
        assert!(ips.whitelisted(addr), "{exempt} is on the list");
        // Failures are neither counted nor checked, however many arrive…
        for _ in 0..5 {
            assert!(!ips.record_failure(addr).await, "{exempt} never trips");
            fx.post_forwarded(exempt, "ghost", "wrong").await;
        }
        assert_eq!(ips.locked(addr).await, None, "{exempt} is not locked");
        // …and a good login from there still works.
        fx.post_forwarded(exempt, "alice", PW).await.assert_redirect("/");
    }
    assert_eq!(
        lockout::ip_entity::Entity::find().all(&fx.db).await.unwrap().len(),
        0,
        "no rows were written for whitelisted addresses"
    );

    // An address outside every rule still locks, on the same two failures.
    for _ in 0..2 {
        fx.post_forwarded("203.0.113.7", "ghost", "wrong").await;
    }
    fx.post_forwarded("203.0.113.7", "alice", PW).await.assert_locked_out(900);
}

#[tokio::test]
async fn one_client_is_one_row_whether_it_arrives_mapped_or_plain() {
    // A dual-stack listener reports an IPv4 client as ::ffff:a.b.c.d while a proxy reports a.b.c.d.
    // Both must spend the same budget, or the limit is silently doubled.
    let fx = Fx::with_lockout(Lockout {
        username_after: 0,
        ip_after: 2,
        ..Lockout::default()
    })
    .await;
    let ips = fx.auth.ip_lockout();
    let mapped: std::net::IpAddr = "::ffff:203.0.113.7".parse().unwrap();
    let plain: std::net::IpAddr = "203.0.113.7".parse().unwrap();

    assert!(!ips.record_failure(mapped).await);
    assert!(ips.record_failure(plain).await, "the second failure trips — one shared row");
    assert!(ips.locked(mapped).await.is_some(), "locked when asked in mapped form");
    assert!(ips.locked(plain).await.is_some(), "and in plain form");
    let rows = lockout::ip_entity::Entity::find().all(&fx.db).await.unwrap();
    assert_eq!(rows.len(), 1, "one row");
    assert_eq!(rows[0].ip, "203.0.113.7", "stored canonicalized");
}

/// 50 failures on `name` at once, each in its own task; whether each found the key locked.
async fn burst(usernames: &lockout::UsernameLockout, name: &'static str) -> Vec<bool> {
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..50 {
        let u = usernames.clone();
        set.spawn(async move { u.record_failure(name).await });
    }
    set.join_all().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_failures_each_count() {
    // A burst of parallel guesses must not overwrite one another's counts: each failure is one step.
    let fx = Fx::with_lockout(by_account(1000, 900)).await;
    let usernames = fx.auth.username_lockout();
    burst(&usernames, "alice").await;
    assert_eq!(fx.lockout_row("alice").await.expect("counted").failures, 50);

    // And the limit holds under the burst: once locked, further failures record nothing.
    let fx = Fx::with_lockout(by_account(5, 900)).await;
    let usernames = fx.auth.username_lockout();
    let locked = burst(&usernames, "bob").await;
    assert!(locked.iter().any(|l| *l), "the burst trips the lock");
    assert_eq!(fx.lockout_row("bob").await.unwrap().failures, 5, "a locked key is left alone");
    assert!(usernames.locked("bob").await.is_some());
}

// --------- the app's own credential checks, through the same counters ---------

#[tokio::test]
async fn the_apps_own_checks_share_the_accounts_bucket_in_both_directions() {
    // The point of handing out the lockout handles: an account has *one* budget however it is reached.
    let fx = Fx::with_lockout(by_account(3, 900)).await;
    fx.user("alice").await;
    let usernames = fx.auth.username_lockout();

    // App-side failures lock the login form…
    for i in 1..=2 {
        assert!(!usernames.record_failure("alice").await, "failure {i} is under the limit");
    }
    assert!(usernames.record_failure("ALICE").await, "the 3rd trips it (and case is folded)");
    fx.try_login("alice").await.assert_locked_out(900);

    // …and login failures lock the app's endpoint.
    let fx = Fx::with_lockout(by_account(3, 900)).await;
    fx.user("bob").await;
    let usernames = fx.auth.username_lockout();
    assert_eq!(usernames.locked("bob").await, None, "no failures yet");
    fx.fail_login("bob", 3).await;
    let retry = usernames.locked("bob").await.expect("the app sees the login failures");
    assert!((1..=900).contains(&retry), "Retry-After {retry} inside the window");
    assert_eq!(usernames.locked("carol").await, None, "another account is untouched");
}

#[tokio::test]
async fn deleting_the_row_is_the_unlock() {
    // This is what an operator does in the admin panel — the entity is an ordinary table, so the
    // unlock is a gated, audited DELETE and needs no bespoke endpoint.
    let fx = Fx::with_lockout(by_account(2, 900)).await;
    fx.user("alice").await;
    fx.fail_login("alice", 2).await;
    fx.try_login("alice").await.assert_locked_out(900);

    lockout::username_entity::Entity::delete_by_id("alice".to_string())
        .exec(&fx.db)
        .await
        .expect("delete the lockout row");
    fx.try_login("alice").await.assert_redirect("/");
}

#[tokio::test]
async fn the_ip_counter_brakes_credentials_that_name_no_account() {
    // A bearer token carries no username, so the address is the only thing its failures can be
    // counted against — this is the app's path, with the address the app resolved.
    let fx = Fx::with_lockout(Lockout { ip_after: 3, ip_duration_secs: 900, ..Lockout::default() }).await;
    let ips = fx.auth.ip_lockout();
    let client: std::net::IpAddr = "198.51.100.9".parse().unwrap();

    for i in 1..=2 {
        assert!(!ips.record_failure(client).await, "failure {i} under the limit");
    }
    assert!(ips.record_failure(client).await, "the 3rd trips it");
    assert!(ips.locked(client).await.is_some());
    assert_eq!(ips.locked("198.51.100.10".parse().unwrap()).await, None, "another client is free");
}

#[tokio::test]
async fn a_limit_of_zero_switches_a_counter_off_and_prune_clears_expired_rows() {
    let off = Fx::with_lockout(Lockout { username_after: 0, ip_after: 0, ..Lockout::default() }).await;
    off.user("alice").await;
    let res = off.fail_login("alice", 25).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "no lockout when disabled");
    assert!(off.lockout_row("alice").await.is_none(), "and nothing is written");
    off.try_login("alice").await.assert_redirect("/");

    // Pruning drops rows whose lockout has expired, and leaves live ones alone.
    let fx = Fx::with_lockout(by_account(2, 900)).await;
    fx.user("alice").await;
    fx.fail_login("alice", 2).await;
    let stale = lockout::username_entity::ActiveModel {
        username: Set("ghost".to_string()),
        failures: Set(9),
        last_failure_at: Set(now_secs() - 10_000),
    };
    stale.insert(&fx.db).await.expect("stale row");
    let removed = fx.auth.prune().await.expect("prune");
    assert_eq!(removed, 1, "only the expired row went");
    assert!(fx.lockout_row("alice").await.is_some(), "the live lockout stays");
    fx.try_login("alice").await.assert_locked_out(900);
}

// ===================== CSRF (double-submit token) =====================

/// Every state-changing route `auth::routes()` serves, with a body that would otherwise succeed or at
/// least get past extraction. Used to sweep the CSRF failure modes.
fn state_changing_routes(other_id: i32) -> Vec<(String, String)> {
    vec![
        ("/login".into(), form(&[("username", "alice"), ("password", PW)])),
        ("/login/totp".into(), form(&[("code", "000000")])),
        (
            "/profile".into(),
            form(&[
                ("current_password", PW),
                ("new_password", OTHER_PW),
                ("confirm_password", OTHER_PW),
            ]),
        ),
        ("/profile/totp".into(), form(&[("code", "000000")])),
        ("/profile/totp/disable".into(), String::new()),
        ("/profile/sessions/revoke".into(), String::new()),
        (format!("/profile/{other_id}"), form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW)])),
        (format!("/profile/{other_id}/totp/disable"), String::new()),
    ]
}

#[tokio::test]
async fn every_state_changing_auth_route_rejects_a_missing_or_mismatched_token() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let victim = fx.user("victim").await;
    let victim_secret = fx.enable_totp("victim").await;
    // A *fully authenticated manager* session: authorization would allow all of this. Only the missing
    // CSRF token stands in the way, which is exactly what's under test.
    fx.user_in("admin", "admin").await;
    let session = fx.cookie(&fx.session_for("admin").await);
    let cookie_name = fx.auth.csrf().cookie().to_string();
    let other = "b".repeat(64);

    for (path, body) in state_changing_routes(victim) {
        // Each of these is a request a cross-site attacker could actually make.
        let cases = [
            ("no token at all", body.clone(), session.clone()),
            (
                "cookie but no submitted token",
                body.clone(),
                format!("{session}; {cookie_name}={CSRF}"),
            ),
            (
                "submitted token but no cookie",
                format!("{body}&_csrf={CSRF}"),
                session.clone(),
            ),
            (
                "stale token (cookie rotated)",
                format!("{body}&_csrf={other}"),
                format!("{session}; {cookie_name}={CSRF}"),
            ),
            (
                "empty cookie and empty field",
                format!("{body}&_csrf="),
                format!("{session}; {cookie_name}="),
            ),
        ];
        for (what, body, cookie) in cases {
            let res = fx.post_raw(&path, &body, Some(&cookie)).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "POST {path} with {what}");
            assert!(res.body.contains("Security check failed"), "POST {path}: {}", res.body);
            assert!(res.set_cookies().is_empty(), "POST {path} with {what}: sets no cookies");
        }
    }

    // Nothing happened: no password changed, no 2FA touched, no session created.
    assert!(fx.password_works("victim", PW).await && fx.password_works("admin", PW).await);
    assert!(!fx.password_works("victim", OTHER_PW).await);
    assert_eq!(fx.row("victim").await.totp_secret.as_deref(), Some(victim_secret.as_str()));
    assert!(fx.row("admin").await.totp_pending.is_none(), "no enrolment was started");
}

#[tokio::test]
async fn same_site_lax_relaxes_both_cookies_and_a_post_still_needs_the_token() {
    // The Strict default is asserted by the cookie tests above and below; this is the opt-in.
    let fx = Fx::with(|a| a.same_site_lax(true)).await;
    fx.user("alice").await;
    let csrf = fx.auth.csrf().cookie().to_string();
    let find = |res: &Resp, name: &str| {
        res.set_cookies().into_iter().find(|c| c.starts_with(name)).expect(name).to_string()
    };

    let page = fx.get("/login", None).await;
    assert!(find(&page, &csrf).contains("SameSite=Lax"), "the token cookie follows the setting");
    let token = page.session_token(&csrf).expect("token value");

    // Lax is not a weaker check: a post without the token is refused exactly as under Strict.
    let res = fx
        .post_raw(
            "/login",
            &form(&[("username", "alice"), ("password", PW)]),
            Some(&format!("{csrf}={token}")),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "no token, no login");
    assert!(res.session_token(fx.auth.session_cookie_name()).is_none());

    // The positive control: with the token it logs in, and both cookies come back Lax.
    let res = fx
        .post_raw(
            "/login",
            &form(&[("username", "alice"), ("password", PW), ("_csrf", &token)]),
            Some(&format!("{csrf}={token}")),
        )
        .await;
    res.assert_redirect("/");
    let session = find(&res, fx.auth.session_cookie_name());
    assert!(session.contains("SameSite=Lax") && session.contains("HttpOnly"), "{session}");
    assert!(find(&res, &csrf).contains("SameSite=Lax"), "the rotated token too");
}

#[tokio::test]
async fn a_form_page_issues_the_token_and_the_matching_post_succeeds() {
    // The end-to-end MPA flow: GET the form (cookie + hidden field), post it back, it works.
    let fx = Fx::new().await;
    fx.user("alice").await;

    let page = fx.get("/login", None).await;
    let set = page
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(fx.auth.csrf().cookie()))
        .expect("the form page issues a token cookie")
        .to_string();
    assert!(!set.contains("HttpOnly"), "the UI's JS must be able to read it: {set}");
    assert!(set.contains("SameSite=Strict"), "{set}");
    let token = page.session_token(fx.auth.csrf().cookie()).expect("token value");
    assert!(
        page.body.contains(&format!(r#"name="_csrf" value="{token}""#)),
        "the form embeds the same token: {}",
        page.body
    );

    let res = fx
        .post_raw(
            "/login",
            &form(&[("username", "alice"), ("password", PW), ("_csrf", &token)]),
            Some(&format!("{}={token}", fx.auth.csrf().cookie())),
        )
        .await;
    res.assert_redirect("/");
    assert!(res.session_token(fx.auth.session_cookie_name()).is_some(), "logged in");
    // Login is a privilege change → the token is rotated with the session.
    let rotated = res.session_token(fx.auth.csrf().cookie()).expect("a fresh csrf cookie");
    assert_ne!(rotated, token, "the CSRF token must rotate at login");
}

#[tokio::test]
async fn a_second_factor_page_carries_a_token_and_logout_clears_the_cookie() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;

    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let session = fx.cookie(&res.session_token(fx.auth.session_cookie_name()).unwrap());
    let totp_cookie = res.session_token(fx.auth.csrf().cookie()).expect("rotated at login");

    // The TOTP form embeds the current token, and the code post needs it.
    let page = fx.get("/login/totp", Some(&format!("{session}; {}={totp_cookie}", fx.auth.csrf().cookie()))).await;
    assert!(page.body.contains(&format!(r#"value="{totp_cookie}""#)), "{}", page.body);
    let bad = fx
        .post_raw("/login/totp", &form(&[("code", &totp::current_code(&secret))]), Some(&session))
        .await;
    assert_eq!(bad.status, StatusCode::FORBIDDEN, "even a correct code needs the token");

    // Logout is a GET (SameSite=Strict covers it) and clears both cookies the browser sends.
    let both = format!("{session}; {}={totp_cookie}", fx.auth.csrf().cookie());
    let out = fx.get("/logout", Some(&both)).await;
    let cleared: Vec<&str> = out.set_cookies();
    assert!(
        cleared.iter().any(|c| c.starts_with(&format!("{}=", fx.auth.csrf().cookie()))),
        "logout clears the csrf cookie too: {cleared:?}"
    );
    assert!(out.session_token(fx.auth.csrf().cookie()).is_none(), "cleared, not reissued");
}

#[tokio::test]
async fn a_bearer_request_is_exempt_from_the_csrf_check() {
    // No ambient cookie → no CSRF vector, so the check must not stand in an API client's way. The
    // request still gets no further than authn: a bearer credential never opens the UI (§5k).
    let fx = Fx::new().await;
    fx.user("alice").await;
    let req = fx
        .req("POST", "/profile", None)
        .header(header::AUTHORIZATION, "Bearer some-api-token")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form(&[
            ("current_password", PW),
            ("new_password", OTHER_PW),
            ("confirm_password", OTHER_PW),
        ])))
        .unwrap();
    let res = fx.send(req).await;
    res.assert_redirect("/login"); // past CSRF, stopped by authn
    assert_ne!(res.status, StatusCode::FORBIDDEN);
    assert!(fx.password_works("alice", PW).await, "and it changed nothing");
}

#[tokio::test]
async fn the_csrf_cookie_name_follows_the_configuration() {
    let fx = Fx::with(|a| a.csrf_cookie_name("app_csrf")).await;
    fx.user("alice").await;
    let page = fx.get("/login", None).await;
    assert!(
        page.set_cookies().iter().any(|c| c.starts_with("app_csrf=")),
        "configured name is used: {:?}",
        page.set_cookies()
    );
    // The default name is then just another attacker-controlled cookie: it must not satisfy the check.
    let token = page.session_token("app_csrf").unwrap();
    let res = fx
        .post_raw(
            "/login",
            &form(&[("username", "alice"), ("password", PW), ("_csrf", &token)]),
            Some(&format!("rl_csrf={token}")),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "wrong cookie name proves nothing");
}

// ===================== Gate presets =====================

/// The decision each preset returns for a read and a write by one caller.
async fn decisions(fx: &Fx, cookie: Option<&str>) -> Vec<(&'static str, Decision, Decision)> {
    let headers = fx.headers(cookie);
    let read = Operation::List;
    let write = Operation::Update;
    let gates: Vec<(&'static str, Box<dyn Authz>)> = vec![
        ("Open", Box::new(crate::authz::Open)),
        ("UserReadWrite", Box::new(UserReadWrite::new(&fx.auth))),
        ("UserReadGroupWrite", Box::new(UserReadGroupWrite::new(&fx.auth, ["editors"]))),
        ("PublicReadGroupWrite", Box::new(PublicReadGroupWrite::new(&fx.auth, ["editors"]))),
        ("GroupReadWrite", Box::new(GroupReadWrite::new(&fx.auth, ["editors"]))),
    ];
    let mut out = Vec::new();
    for (name, gate) in gates {
        let caller = Caller::new(&headers);
        out.push((name, gate.authorize(read, &caller).await, gate.authorize(write, &caller).await));
    }
    out
}

#[tokio::test]
async fn gate_presets_decide_by_audience() {
    use Decision::*;
    let fx = Fx::new().await;
    fx.user("alice").await; // plain logged-in user, no groups
    fx.user_in("editor", "editors").await;

    // Anonymous: only the public audiences are open.
    assert_eq!(
        decisions(&fx, None).await,
        vec![
            ("Open", Allow, Allow),
            ("UserReadWrite", NeedsLogin, NeedsLogin),
            ("UserReadGroupWrite", NeedsLogin, NeedsLogin),
            ("PublicReadGroupWrite", Allow, NeedsLogin),
            ("GroupReadWrite", NeedsLogin, NeedsLogin),
        ]
    );

    // A logged-in non-member: reads where the audience is User or Public, never a group write.
    let alice = fx.cookie(&fx.session_for("alice").await);
    assert_eq!(
        decisions(&fx, Some(&alice)).await,
        vec![
            ("Open", Allow, Allow),
            ("UserReadWrite", Allow, Allow),
            ("UserReadGroupWrite", Allow, Denied),
            ("PublicReadGroupWrite", Allow, Denied),
            ("GroupReadWrite", Denied, Denied),
        ]
    );

    // A member of the write group: allowed everywhere (the control).
    let editor = fx.cookie(&fx.session_for("editor").await);
    assert!(
        decisions(&fx, Some(&editor)).await.iter().all(|(_, r, w)| *r == Allow && *w == Allow),
        "a member of the named group is allowed by every preset"
    );
}

#[tokio::test]
async fn a_caller_is_identified_once_per_request_and_per_auth() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let token = fx.session_for("alice").await;
    let headers = fx.headers(Some(&fx.cookie(&token)));
    let caller = Caller::new(&headers);
    assert_eq!(fx.auth.identify_caller(&caller).await.map(|w| w.username), Some("alice".into()));

    // Another `Auth` reads its own cookie: the first one's answer is not its answer.
    let other = Auth::new(fx.db.clone(), Lockout::default()).cookie_name("other_session");
    assert!(other.identify_caller(&caller).await.is_none(), "keyed per Auth");

    // The session ends: this request keeps the answer it started with, the next one doesn't.
    session::Entity::delete_by_id(token.clone()).exec(&fx.db).await.unwrap();
    assert!(fx.auth.identify_caller(&caller).await.is_some(), "resolved once for this request");
    assert!(fx.auth.identify_caller(&Caller::new(&headers)).await.is_none(), "control: a new request looks again");
}

#[tokio::test]
async fn gates_treat_unusable_sessions_as_anonymous() {
    use Decision::*;
    let fx = Fx::new().await;
    let editor = fx.user_in("editor", "editors").await;

    // Each of these is a cookie that must not carry the editor's privileges.
    let expired = create_session_row(&fx.db, editor, now_secs() - 1, false).await;
    let pending = create_session_row(&fx.db, editor, now_secs() + 60, true).await;
    let live = fx.session_for("editor").await;
    let forged = fx.cookie("f".repeat(64).as_str());
    fx.deactivate("editor").await; // `live` now belongs to a disabled account

    for (what, cookie) in [
        ("expired", fx.cookie(&expired)),
        ("awaiting TOTP", fx.cookie(&pending)),
        ("deactivated user", fx.cookie(&live)),
        ("forged token", forged),
    ] {
        for (name, read, write) in decisions(&fx, Some(&cookie)).await {
            if name == "Open" || (name == "PublicReadGroupWrite" && read == Allow) {
                continue; // public audiences are open to anonymous by design
            }
            assert_eq!(read, NeedsLogin, "{what}: {name} read must be anonymous, not allowed");
            assert_eq!(write, NeedsLogin, "{what}: {name} write must be anonymous, not allowed");
        }
    }
}

#[tokio::test]
async fn group_read_write_admits_only_members() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    fx.user_in("editor", "editors").await;
    let gate = GroupReadWrite::new(&fx.auth, ["editors"]);

    let alice = fx.identify_token(&fx.session_for("alice").await).await.unwrap();
    let editor = fx.identify_token(&fx.session_for("editor").await).await.unwrap();
    assert!(!gate.admits(&alice), "a non-member must not be admitted");
    assert!(gate.admits(&editor));
    // A revoked membership is reflected on the next identify (groups are read per lookup).
    remove_from_group(&fx.db, "editor", "editors").await.unwrap();
    let editor = fx.identify_token(&fx.session_for("editor").await).await.unwrap();
    assert!(!gate.admits(&editor), "removing the group must revoke access without a new session");
}

// ===================== Helpers =====================

/// Percent-encode a form body from `(name, value)` pairs.
fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", urlencode(k), urlencode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// A form for one of the **re-authenticated** routes (§5h), confirming with the caller's password
/// [`PW`]. Spelled out as its own helper so a test that *means* to omit the confirmation (there are
/// several) is visibly using plain [`form`] instead.
fn reauth_form(pairs: &[(&str, &str)]) -> String {
    let mut all: Vec<(&str, &str)> = vec![("current_password", PW)];
    all.extend_from_slice(pairs);
    form(&all)
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// **Upgrading the crate without migrating the database.** The 0.3.2 foreign keys are added by
/// `table_create_statements`, and `auth::migrate` only ever *creates missing* tables — so an
/// existing deployment keeps its old schema until its own migration changes it.
///
/// This builds that older shape on purpose (sessions and recovery codes with no foreign key at all;
/// memberships with keys but no `ON DELETE`, which is what they defaulted to) and runs the current
/// code against it. Nothing here should break: SeaORM's declared relations describe joins and
/// generate DDL, they do not validate a live schema.
#[cfg(test)]
async fn downgrade_schema_to_pre_cascade(db: &DatabaseConnection) {
    for sql in [
        "DROP TABLE auth_session",
        "DROP TABLE auth_user_group",
        "DROP TABLE auth_totp_recovery",
        // No FK at all — what these two looked like before.
        r#"CREATE TABLE "auth_session" ( "id" varchar NOT NULL PRIMARY KEY, "user_id" integer NOT NULL,
             "expires_at" bigint NOT NULL, "last_seen_at" bigint NOT NULL, "awaiting_totp" boolean NOT NULL,
             "method" varchar NOT NULL DEFAULT '', "passkey_class" varchar NULL,
             "reauth_until" bigint NULL )"#,
        r#"CREATE TABLE "auth_totp_recovery" ( "id" integer NOT NULL PRIMARY KEY AUTOINCREMENT,
             "user_id" integer NOT NULL, "code_hash" varchar NOT NULL, "created_at" bigint NOT NULL,
             "used_at" bigint NULL )"#,
        // Keys, but no ON DELETE — so they default to NO ACTION, which is the bug.
        r#"CREATE TABLE "auth_user_group" ( "user_id" integer NOT NULL, "group_id" integer NOT NULL,
             CONSTRAINT "pk-auth_user_group" PRIMARY KEY ("user_id", "group_id"),
             FOREIGN KEY ("user_id") REFERENCES "auth_user" ("id"),
             FOREIGN KEY ("group_id") REFERENCES "auth_group" ("id") )"#,
    ] {
        db.execute_raw(sea_orm::Statement::from_string(db.get_database_backend(), sql.to_string()))
            .await
            .expect("rebuild the pre-cascade schema");
    }
}

#[tokio::test]
async fn the_crate_still_works_against_a_database_that_has_not_been_migrated() {
    // The question an existing deployment actually has: does upgrading the crate break my app
    // before I get round to the schema change? It does not — everything below is the ordinary
    // happy path, running against the old tables.
    let fx = Fx::new().await;
    downgrade_schema_to_pre_cascade(&fx.db).await;

    let id = fx.user_in("alice", "editors").await;
    let token = fx.session_for("alice").await;
    recovery::issue(&fx.db, id).await.expect("recovery codes still issue");

    assert!(fx.identify_token(&token).await.is_some(), "sessions still authenticate");
    assert!(fx.password_works("alice", PW).await, "passwords still verify");
    let res = fx.post("/login", &format!("username=alice&password={PW}&_csrf={CSRF}"), None).await;
    assert_ne!(res.status, StatusCode::INTERNAL_SERVER_ERROR, "login still works: {:?}", res.status);
    assert_eq!(membership_rows(&fx.db, id).await, 1);
}

#[tokio::test]
async fn an_unmigrated_database_keeps_the_old_deletion_behaviour_and_nothing_worse() {
    // What you *don't* get until you migrate — stated precisely, because "it still works" is only
    // half an answer. This is the 0.3.1 behaviour, unchanged: the bug is still there, and no new
    // one has appeared.
    let fx = Fx::new().await;
    downgrade_schema_to_pre_cascade(&fx.db).await;

    let grouped = fx.user_in("alice", "editors").await;
    let solo = fx.user("bob").await;
    let bob_token = fx.session_for("bob").await;
    recovery::issue(&fx.db, solo).await.unwrap();

    // Still refused, exactly as before: memberships default to NO ACTION.
    assert!(
        user::Entity::delete_by_id(grouped).exec(&fx.db).await.is_err(),
        "deleting a user who is in a group is still the pre-migration 409"
    );

    // And a user with no memberships still deletes, still orphaning their rows.
    user::Entity::delete_by_id(solo).exec(&fx.db).await.expect("delete");
    assert!(fx.session_row(&bob_token).await.is_some(), "the session is orphaned, as before");
    assert!(recovery_rows(&fx.db, solo).await > 0, "so are the recovery codes");

    // The property that held throughout and still does: an orphan authenticates nobody.
    assert!(fx.identify_token(&bob_token).await.is_none());
}

#[tokio::test]
async fn the_login_page_renders_its_macros_as_markup() {
    // The auth templates expand `m::csrf` / `m::alert` as expressions (`{{ m::csrf(csrf) }}`): a
    // macro's output must land as markup, not as escaped text, or every form loses its CSRF field.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let res = fx.post("/login", &form(&[("username", "alice"), ("password", "wrong")]), None).await;
    assert!(res.body.contains(&format!("<input type=\"hidden\" name=\"{}\"", crate::csrf::FIELD)), "the CSRF input is markup: {}", res.body);
    assert!(res.body.contains("<div class=\"alert alert-danger\""), "so is the error alert: {}", res.body);
    assert!(!res.body.contains("&lt;"), "and nothing a macro rendered is escaped: {}", res.body);
}

#[test]
fn a_hash_stored_by_an_older_argon2_still_verifies() {
    // Made by argon2 0.5 (relativelylight ≤ 0.4.1). Upgrading the hasher must not lock existing
    // accounts out: the parameters are read from the PHC string, not from today's defaults.
    const OLD: &str = "$argon2id$v=19$m=19456,t=2,p=1$+tFqmXdyYE1YpZLLetWj0Q$i3UbaoniF1kq8LzM5tXwz1sNpzf7faoql5MO6p1zBFc";
    assert!(verify_password(OLD, "correct horse"));
    assert!(!verify_password(OLD, "correct horse "), "and only for its own password");
    assert!(!verify_password("not a phc string", "correct horse"));
    let fresh = hash_password("correct horse");
    assert!(fresh.starts_with("$argon2id$") && fresh != OLD, "a new hash is argon2id with its own salt");
    assert!(verify_password(&fresh, "correct horse"));
}

#[tokio::test]
async fn the_profile_extra_section_survives_disabling_2fa() {
    // Every self-service answer is the whole profile page with a message, the app's `profile_extra`
    // section and the sessions block included.
    let fx = Fx::with(|a| a.profile_extra(|_| async { "<section id=\"app-extra\"></section>".to_string() })).await;
    fx.user("alice").await;
    let secret = fx.enable_totp("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    let page = fx.get("/profile", Some(&cookie)).await;
    assert!(page.body.contains("app-extra"), "positive control: the profile page carries it");

    let body = form(&[("totp_code", &totp::current_code(&secret))]);
    let res = fx.post("/profile/totp/disable", &body, Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(fx.row("alice").await.totp_secret.is_none(), "2FA is off");
    assert!(res.body.contains("Two-factor authentication disabled."), "{}", res.body);
    assert!(res.body.contains("app-extra"), "and the page still carries the app's section: {}", res.body);
}

/// An app's own card answers like the library's: the caller's profile, one message at the top,
/// escaped, with the app's section still on the page. Signed out, the login page.
#[tokio::test]
async fn an_app_card_answers_with_the_profile_and_one_message() {
    let fx = Fx::with(|a| a.profile_extra(|_| async { "<section id=\"app-extra\"></section>".to_string() })).await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    let parts = |cookie: Option<&str>| {
        let mut b = Request::builder().uri("/webhook/rotate");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        b.body(()).unwrap().into_parts().0
    };
    let body = |res: Response| async move {
        String::from_utf8(axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap()
    };

    let res = fx.auth.profile_reply(&parts(Some(&cookie)), StatusCode::OK, Ok("Rotated <b>now</b>.")).await;
    assert_eq!(res.status(), StatusCode::OK);
    let page = body(res).await;
    assert!(page.contains("alert-success") && page.contains("Rotated &#60;b&#62;now&#60;/b&#62;."), "{page}");
    assert!(page.contains("app-extra"), "the whole profile, the app's card included");

    let res = fx.auth.profile_reply(&parts(Some(&cookie)), StatusCode::FORBIDDEN, Err("Wrong password.")).await;
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(body(res).await.contains("alert-danger"));

    let res = fx.auth.profile_reply(&parts(None), StatusCode::OK, Ok("Rotated.")).await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "signed out: no profile, no message");
    assert!(!body(res).await.contains("Rotated."));
}

#[tokio::test]
async fn the_profile_extra_section_sees_the_request_it_renders_for() {
    // An app's section reads display preferences from the request — a profile-page timezone picker
    // must preselect the zone in the caller's own `rl_tz` cookie, not UTC.
    let fx = Fx::with(|a| {
        a.profile_extra(|s| async move {
            let cookies = s.headers.get(http::header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or("");
            match cookies.contains("rl_tz=Europe%2FPrague") {
                true => "<p>zone:prague</p>".to_string(),
                false => "<p>zone:none</p>".to_string(),
            }
        })
    })
    .await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    let page = fx.get("/profile", Some(&cookie)).await;
    assert!(page.body.contains("zone:none"), "control: no preference cookie, none seen: {}", page.body);

    let with_tz = format!("{cookie}; rl_tz=Europe%2FPrague");
    let page = fx.get("/profile", Some(&with_tz)).await;
    assert!(page.body.contains("zone:prague"), "the hook sees this request's cookies: {}", page.body);
}

/// What the test shells render for the `rl_tz` cookie on the request they are handed — the navbar's
/// "TZ: …" indicator, reduced to a marker.
fn tz_marker(req: &Parts) -> &'static str {
    let cookies = req.headers.get(http::header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or("");
    match cookies.contains("rl_tz=Europe%2FPrague") {
        true => "<nav>tz:prague</nav>",
        false => "<nav>tz:none</nav>",
    }
}

#[tokio::test]
async fn the_profile_shell_sees_the_request_it_wraps() {
    // The shell renders the app's chrome, and the chrome depends on the request: without it the zone
    // indicator vanished on exactly the page where the zone is chosen.
    let fx = Fx::with(|a| {
        a.profile_shell(|frag, who, req| {
            format!("{}<p>shell:{}:{}</p>{frag}", tz_marker(req), who.username, req.uri.path())
        })
    })
    .await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    let page = fx.get("/profile", Some(&cookie)).await;
    assert!(page.body.contains("tz:none"), "control: no preference cookie, none seen: {}", page.body);
    assert!(page.body.contains("shell:alice:/profile"), "the shell wraps the profile: {}", page.body);

    let with_tz = format!("{cookie}; rl_tz=Europe%2FPrague");
    let page = fx.get("/profile", Some(&with_tz)).await;
    assert!(page.body.contains("tz:prague"), "the shell sees this request's cookies: {}", page.body);

    // Every page under the profile path goes through the same shell: the enrolment page …
    let page = fx.get("/profile/totp", Some(&with_tz)).await;
    assert!(page.body.contains("tz:prague"), "/profile/totp: {}", page.body);
    assert!(page.body.contains("shell:alice:/profile/totp"), "/profile/totp: {}", page.body);
    // … and a re-rendered form after a refused post.
    let wrong = form(&[
        ("current_password", "not-it"),
        ("new_password", OTHER_PW),
        ("confirm_password", OTHER_PW),
    ]);
    let page = fx.post("/profile", &wrong, Some(&with_tz)).await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);
    assert!(page.body.contains("tz:prague"), "the error page too: {}", page.body);
}

#[tokio::test]
async fn the_login_shell_sees_the_request_it_wraps() {
    let fx = Fx::with(|a| a.login_shell(|form, req| format!("{}{form}", tz_marker(req)))).await;
    fx.user("alice").await;

    let page = fx.get("/login", None).await;
    assert!(page.body.contains("tz:none"), "control: {}", page.body);
    let page = fx.get("/login", Some("rl_tz=Europe%2FPrague")).await;
    assert!(page.body.contains("tz:prague"), "the login shell sees the cookie: {}", page.body);
    // The refusal is rendered in the same shell, for the same request.
    let wrong = form(&[("username", "alice"), ("password", "wrong")]);
    let res = fx.post("/login", &wrong, Some("rl_tz=Europe%2FPrague")).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert!(res.body.contains("tz:prague"), "the 401 page too: {}", res.body);
}

// ===================== API keys (§5k) =====================

/// The address the key tests call from.
fn key_ip() -> std::net::IpAddr {
    "192.0.2.7".parse().unwrap()
}

/// A fixture with self-service keys on, prefix `test_`.
async fn key_fx() -> Fx {
    Fx::with(|a| a.api_keys(api_key::ApiKeys::new("test_"))).await
}

/// Mint a key for `username` straight through the module (not the page), returning the raw key.
async fn mint_for(fx: &Fx, username: &str) -> String {
    let id = fx.row(username).await.id;
    api_key::mint(&fx.db, id, "test_", "k", None).await.expect("mint").1
}

/// The raw key on a "key created" page.
fn minted_key(body: &str) -> String {
    let start = body.find("test_").unwrap_or_else(|| panic!("no key on the page: {body}"));
    body[start..].chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect()
}

fn key_rows_count(rows: &[api_key::entity::Model]) -> usize {
    rows.len()
}

async fn keys(fx: &Fx) -> Vec<api_key::entity::Model> {
    api_key::entity::Entity::find().all(&fx.db).await.unwrap()
}

#[tokio::test]
async fn a_minted_key_identifies_its_owner_with_their_current_groups() {
    let fx = key_fx().await;
    fx.user_in("alice", "dns").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    // Positive control: the page mints, re-authenticated, and shows the key once.
    let res = fx
        .post("/profile/api-keys", &form(&[("name", "router"), ("current_password", PW)]), Some(&cookie))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let raw = minted_key(&res.body);
    assert_eq!(raw.len(), "test_".len() + 40, "{raw}");

    let row = &keys(&fx).await[0];
    assert_eq!(row.hashed_key, super::sha256_hex(&raw), "only the hash is stored");
    assert_eq!(row.prefix, raw[..11], "the visible prefix is the app prefix and six more");
    assert_eq!(row.name, "router");
    assert!(row.last_used_at.is_none());

    let k = fx.auth.identify_key(&raw, key_ip()).await.expect("the key works");
    assert_eq!(k.identity.username, "alice");
    assert_eq!(k.identity.groups, vec!["dns".to_string()]);
    assert_eq!((k.key_id, k.key_name.as_str()), (row.id, "router"));
    assert!(keys(&fx).await[0].last_used_at.is_some(), "a use is recorded");

    // The listing never shows the key again, only its prefix.
    let page = fx.get("/profile", Some(&cookie)).await;
    assert!(page.body.contains("router") && page.body.contains(&row.prefix), "{}", page.body);
    assert!(!page.body.contains(&raw), "the raw key is shown once only");

    // Groups are read per request: a membership removed disarms the key's use of it at once.
    remove_from_group(&fx.db, "alice", "dns").await.unwrap();
    let k = fx.auth.identify_key(&raw, key_ip()).await.expect("still alice");
    assert!(k.identity.groups.is_empty(), "the key carried no rights of its own");
}

#[tokio::test]
async fn a_key_never_opens_the_ui() {
    let fx = key_fx().await;
    fx.user_in("alice", "admin").await;
    let raw = mint_for(&fx, "alice").await;
    assert!(fx.auth.identify_key(&raw, key_ip()).await.is_ok(), "control: the key is good");

    let mut bearer = HeaderMap::new();
    bearer.insert(header::AUTHORIZATION, format!("Bearer {raw}").parse().unwrap());
    assert!(fx.auth.identify(&bearer).await.is_none(), "identify ignores Authorization");
    assert!(fx.identify_token(&raw).await.is_none(), "a key presented as the session cookie is nobody");
    let gate = GroupReadWrite::new(&fx.auth, ["admin"]);
    assert_eq!(gate.authorize(Operation::Read, &Caller::new(&bearer)).await, Decision::NeedsLogin);

    let req = fx.req("GET", "/profile", None).header(header::AUTHORIZATION, format!("Bearer {raw}"));
    fx.send(req.body(Body::empty()).unwrap()).await.assert_redirect("/login");
    // …and it can't mint itself a sibling: the mint route wants a session.
    let req = fx
        .req("POST", "/profile/api-keys", None)
        .header(header::AUTHORIZATION, format!("Bearer {raw}"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form(&[("current_password", PW)])))
        .unwrap();
    fx.send(req).await.assert_redirect("/login");
    assert_eq!(key_rows_count(&keys(&fx).await), 1, "no key was minted");
}

#[tokio::test]
async fn an_unusable_key_is_invalid_and_counted_against_the_address() {
    let fx = key_fx().await;
    let alice = fx.user("alice").await;
    let ip_rows = |fx: &Fx| {
        let db = fx.db.clone();
        async move { lockout::ip_entity::Entity::find().all(&db).await.unwrap() }
    };

    // An empty token presents nothing: refused, not counted.
    assert_eq!(fx.auth.identify_key("  ", key_ip()).await.unwrap_err(), api_key::KeyError::Invalid);
    assert!(ip_rows(&fx).await.is_empty(), "an empty token is not a failed check");

    let unknown = fx.auth.identify_key("test_nope", key_ip()).await;
    assert_eq!(unknown.unwrap_err(), api_key::KeyError::Invalid);
    assert_eq!(ip_rows(&fx).await[0].failures, 1, "an unknown key counts once");

    // Each way a real key can be no good, each with its positive control first.
    let expired = mint_for(&fx, "alice").await;
    let disabled = mint_for(&fx, "alice").await;
    for raw in [&expired, &disabled] {
        assert!(fx.auth.identify_key(raw, key_ip()).await.is_ok(), "control");
    }
    let set = |raw: &str, f: fn(&mut api_key::entity::ActiveModel)| {
        let (db, hash) = (fx.db.clone(), super::sha256_hex(raw));
        async move {
            let row = api_key::entity::Entity::find()
                .filter(api_key::entity::Column::HashedKey.eq(hash))
                .one(&db)
                .await
                .unwrap()
                .unwrap();
            let mut am: api_key::entity::ActiveModel = row.into();
            f(&mut am);
            am.update(&db).await.unwrap();
        }
    };
    set(&expired, |am| am.expires_at = Set(Some(now_secs() - 1))).await;
    set(&disabled, |am| am.disabled = Set(true)).await;
    for (what, raw) in [("expired", &expired), ("disabled", &disabled)] {
        let res = fx.auth.identify_key(raw, key_ip()).await;
        assert_eq!(res.unwrap_err(), api_key::KeyError::Invalid, "{what}");
    }

    let live = mint_for(&fx, "alice").await;
    assert!(fx.auth.identify_key(&live, key_ip()).await.is_ok(), "control");
    fx.deactivate("alice").await;
    let res = fx.auth.identify_key(&live, key_ip()).await;
    assert_eq!(res.unwrap_err(), api_key::KeyError::Invalid, "a deactivated owner's key");
    assert_eq!(ip_rows(&fx).await[0].failures, 4, "every rejected key counted");
    let _ = alice;
}

#[tokio::test]
async fn a_locked_address_is_refused_before_the_key_is_looked_at() {
    let fx = Fx::build(Lockout::default().addresses(3, 900), |a| a).await;
    fx.user("alice").await;
    let raw = mint_for(&fx, "alice").await;
    for _ in 0..3 {
        let _ = fx.auth.identify_key("test_wrong", key_ip()).await;
    }
    match fx.auth.identify_key(&raw, key_ip()).await {
        Err(api_key::KeyError::Locked(retry)) => assert!(retry > 0),
        other => panic!("a locked address must not get to the key: {other:?}"),
    }
    // The address is what's braked, not the key: another address still gets in.
    let elsewhere: std::net::IpAddr = "198.51.100.1".parse().unwrap();
    assert!(fx.auth.identify_key(&raw, elsewhere).await.is_ok(), "control");
    // …and the counter is the login form's: the same address can't log in either.
    let res = fx.post_from("/login", &form(&[("username", "alice"), ("password", PW)]), None, "192.0.2.7:1").await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "one budget across both surfaces");
}

#[tokio::test]
async fn minting_needs_a_session_csrf_and_reauthentication() {
    let fx = key_fx().await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);

    let res = fx.post("/profile/api-keys", &form(&[("name", "x")]), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "no factor given");
    let res = fx
        .post("/profile/api-keys", &form(&[("name", "x"), ("current_password", "wrong")]), Some(&cookie))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "a wrong password");
    assert!(res.body.contains("incorrect"), "{}", res.body);
    let res = fx.post_raw("/profile/api-keys", &form(&[("current_password", PW)]), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "no CSRF token");
    let res = fx.post("/profile/api-keys", &form(&[("current_password", PW)]), None).await;
    res.assert_redirect("/login");
    let res = fx
        .post(
            "/profile/api-keys",
            &form(&[("expires_days", "0"), ("current_password", PW)]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "a bad expiry");
    assert!(keys(&fx).await.is_empty(), "none of those minted a key");

    // Control: the same post with the password mints, with the expiry asked for.
    let res = fx
        .post(
            "/profile/api-keys",
            &form(&[("expires_days", "2"), ("current_password", PW)]),
            Some(&cookie),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let row = &keys(&fx).await[0];
    assert_eq!(row.name, "key", "a blank label gets a default");
    assert!(row.expires_at.unwrap() > now_secs() + 86_400, "expires in two days");
}

#[tokio::test]
async fn a_user_revokes_only_their_own_keys() {
    let fx = key_fx().await;
    fx.user("alice").await;
    fx.user("mallory").await;
    let alices = mint_for(&fx, "alice").await;
    let alices_id = keys(&fx).await[0].id;
    let mallory = fx.cookie(&fx.session_for("mallory").await);
    let alice = fx.cookie(&fx.session_for("alice").await);

    let path = format!("/profile/api-keys/{alices_id}/revoke");
    let res = fx.post(&path, "", Some(&mallory)).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "someone else's key");
    let res = fx.post_raw(&path, "", Some(&alice)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "no CSRF token");
    assert!(fx.auth.identify_key(&alices, key_ip()).await.is_ok(), "the key survived both");

    // Control: the owner revokes it, without re-authenticating, and it stops working.
    let res = fx.post(&path, "", Some(&alice)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(res.body.contains("revoked"), "{}", res.body);
    assert!(fx.auth.identify_key(&alices, key_ip()).await.is_err(), "revoked");
    assert!(keys(&fx).await.is_empty());
}

#[tokio::test]
async fn without_api_keys_there_is_no_card_and_no_route() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    let page = fx.get("/profile", Some(&cookie)).await;
    assert!(!page.body.contains("API keys"), "{}", page.body);
    // The path then falls to the manager route (`/profile/{id}`, no such user): refused either way.
    let res = fx.post("/profile/api-keys", &form(&[("current_password", PW)]), Some(&cookie)).await;
    assert!(res.status.is_client_error(), "{}", res.status);
    assert!(keys(&fx).await.is_empty());

    // Control: switched on, the card is there — and identify_key works either way.
    let fx = key_fx().await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    assert!(fx.get("/profile", Some(&cookie)).await.body.contains("API keys"));
}

/// What the audit observer saw: `(op, entity, before, after)`.
#[derive(Default)]
struct KeyEvents(std::sync::Mutex<Vec<(Operation, String, String)>>);

#[async_trait::async_trait]
impl crate::observe::WriteObserver for KeyEvents {
    async fn on_write(&self, ev: &crate::observe::WriteEvent<'_>) {
        let body = format!("{:?} {:?} {:?}", ev.before, ev.after, ev.before_rows);
        self.0.lock().unwrap().push((ev.op, ev.entity.to_string(), body));
    }
}

#[tokio::test]
async fn the_key_label_hint_is_neutral_unless_the_app_sets_its_own() {
    let hint = |html: &str| html.split(r#"id="rl-key-name""#).nth(1).and_then(|r| r.split(r#"placeholder=""#).nth(1)).map(|r| r.split('"').next().unwrap().to_string());
    let fx = Fx::with(|a| a.api_keys(api_key::ApiKeys::new("test_"))).await;
    fx.user("alice").await;
    let page = fx.get("/profile", Some(&fx.cookie(&fx.session_for("alice").await))).await;
    assert_eq!(hint(&page.body).as_deref(), Some("what will use it, e.g. a script"));
    let fx = Fx::with(|a| a.api_keys(api_key::ApiKeys::new("test_").name_placeholder("router at home"))).await;
    fx.user("alice").await;
    let page = fx.get("/profile", Some(&fx.cookie(&fx.session_for("alice").await))).await;
    assert_eq!(hint(&page.body).as_deref(), Some("router at home"));
}

#[tokio::test]
async fn minting_and_revoking_are_audited_without_the_key() {
    let events = Arc::new(KeyEvents::default());
    let fx = Fx::with(|a| a.api_keys(api_key::ApiKeys::new("test_")).on_write(events.clone())).await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    let res = fx
        .post("/profile/api-keys", &form(&[("name", "router"), ("current_password", PW)]), Some(&cookie))
        .await;
    let raw = minted_key(&res.body);
    let row = keys(&fx).await.remove(0);
    fx.post(&format!("/profile/api-keys/{}/revoke", row.id), "", Some(&cookie)).await;

    let seen = events.0.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!((seen[0].0, seen[0].1.as_str()), (Operation::Create, "auth_api_key"));
    assert_eq!((seen[1].0, seen[1].1.as_str()), (Operation::Delete, "auth_api_key"));
    for (_, _, body) in &seen {
        assert!(body.contains("router") && body.contains(&row.prefix), "describes the key: {body}");
        assert!(!body.contains(&raw), "never the key: {body}");
        assert!(!body.contains(&row.hashed_key), "never its hash: {body}");
    }
}

/// What the audit observer saw: `(source, actor, key, after)`.
#[derive(Default)]
struct AuthEvents(std::sync::Mutex<Vec<(&'static str, String, String, String)>>);

#[async_trait::async_trait]
impl crate::observe::WriteObserver for AuthEvents {
    async fn on_write(&self, ev: &crate::observe::WriteEvent<'_>) {
        assert_eq!((ev.op, ev.entity), (Operation::Update, "auth_user"));
        let after = ev.after.as_ref().map(|v| v.to_string()).unwrap_or_default();
        let row = (ev.source, ev.actor.unwrap_or("").into(), ev.key.clone().unwrap_or_default(), after);
        self.0.lock().unwrap().push(row);
    }
}

impl AuthEvents {
    fn take(&self) -> Vec<(&'static str, String, String, String)> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

#[tokio::test]
async fn a_login_is_audited_once_when_it_completes_and_a_failed_one_never() {
    let events = Arc::new(AuthEvents::default());
    let fx = Fx::with(|a| a.on_write(events.clone())).await;
    let alice = fx.user("alice").await;
    let bob = fx.user("bob").await;
    let secret = fx.enable_totp("bob").await;
    let login = |u: &str, p: &str| form(&[("username", u), ("password", p)]);

    // Refused credentials: nothing to audit (the lockout counters and the error observer have it).
    fx.post("/login", &login("alice", OTHER_PW), None).await;
    fx.post("/login", &login("nobody", PW), None).await;
    assert_eq!(events.take(), vec![], "a refused login is no event");

    // Positive control: a password login is one event, naming the account and the way in.
    fx.post("/login", &login("alice", PW), None).await.assert_redirect("/");
    let seen = events.take();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!((seen[0].0, seen[0].1.as_str()), ("auth-login", "alice"));
    assert_eq!((seen[0].2.as_str(), seen[0].3.as_str()), (alice.to_string().as_str(), r#"{"signed_in":"password"}"#));

    // A 2FA account: the password step is not a login yet; a wrong code isn't either.
    let res = fx.post("/login", &login("bob", PW), None).await;
    res.assert_redirect("/login/totp");
    let pending = fx.cookie(&res.session_token(fx.auth.session_cookie_name()).unwrap());
    fx.post("/login/totp", &form(&[("code", "000000")]), Some(&pending)).await;
    assert_eq!(events.take(), vec![], "half a login is no event");
    let code = totp::current_code(&secret);
    fx.post("/login/totp", &form(&[("code", &code)]), Some(&pending)).await.assert_redirect("/");
    let seen = events.take();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!((seen[0].1.as_str(), seen[0].2.as_str()), ("bob", bob.to_string().as_str()));
    assert_eq!(seen[0].3, r#"{"signed_in":"password+totp"}"#);
}

#[tokio::test]
async fn enabling_and_disabling_2fa_is_audited_and_a_refused_attempt_is_not() {
    let events = Arc::new(AuthEvents::default());
    let fx = Fx::with(|a| a.on_write(events.clone())).await;
    let alice = fx.user("alice").await;
    fx.user_in("admin", "admin").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    let on = r#"{"totp_enabled":true}"#;
    let off = r#"{"totp_enabled":false}"#;

    // Enrolment: a wrong code or a missing confirmation enables nothing and reports nothing.
    fx.get("/profile/totp", Some(&cookie)).await;
    let pending = fx.row("alice").await.totp_pending.unwrap();
    let code = totp::current_code(&pending);
    fx.post("/profile/totp", &reauth_form(&[("code", "000000")]), Some(&cookie)).await;
    fx.post("/profile/totp", &form(&[("code", &code)]), Some(&cookie)).await;
    assert!(fx.row("alice").await.totp_secret.is_none());
    assert_eq!(events.take(), vec![], "a refused enrolment is no event");
    // Positive control.
    fx.post("/profile/totp", &reauth_form(&[("code", &code)]), Some(&cookie)).await;
    assert!(fx.row("alice").await.totp_secret.is_some());
    let id = alice.to_string();
    assert_eq!(events.take(), vec![("auth-profile", "alice".into(), id.clone(), on.into())]);

    // The owner turns it off: refused without re-authentication, audited with it.
    let cookie = fx.cookie(&fx.session_for("alice").await);
    let res = fx.post("/profile/totp/disable", &form(&[]), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(events.take(), vec![], "a refused disable is no event");
    // The enrolment spent the current code, so a recovery code confirms.
    let codes = recovery::issue(&fx.db, alice).await.expect("issue codes");
    fx.post("/profile/totp/disable", &form(&[("recovery_code", &codes[0])]), Some(&cookie)).await;
    assert!(fx.row("alice").await.totp_secret.is_none());
    assert_eq!(events.take(), vec![("auth-profile", "alice".into(), id.clone(), off.into())]);

    // A manager turns it off for her: the manager is the actor, alice the row.
    fx.enable_totp("alice").await;
    let admin = fx.cookie(&fx.session_for("admin").await);
    let path = format!("/profile/{alice}/totp/disable");
    let res = fx.post(&path, &form(&[]), Some(&admin)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(events.take(), vec![], "a refused disable is no event");
    fx.post(&path, &reauth_form(&[]), Some(&admin)).await;
    assert!(fx.row("alice").await.totp_secret.is_none());
    // Every manager action names its manager in `by`, as the reset and the passkey removal do.
    let by_admin = r#"{"by":"admin","totp_enabled":false}"#;
    assert_eq!(events.take(), vec![("auth-admin", "admin".into(), id, by_admin.into())]);
}

// ===================== Passkeys: the schema (phase 1) =====================

/// A passkey row for `user_id`, straight into the table (enrolment arrives with the feature).
async fn passkey_row(db: &DatabaseConnection, user_id: i32, credential_id: &str) {
    passkey::entity::ActiveModel {
        user_id: Set(user_id),
        name: Set("key".into()),
        credential_id: Set(credential_id.into()),
        credential: Set("{}".into()),
        class: Set(passkey::Class::DeviceBound.as_str().into()),
        aaguid: Set(None),
        backup_eligible: Set(false),
        backup_state: Set(false),
        created_at: Set(now_secs()),
        last_used_at: Set(None),
        ..Default::default()
    }
    .insert(db)
    .await
    .expect("insert passkey");
}

/// A challenge row for `user_id`, expiring at `expires_at`; returns its id.
async fn challenge_row(db: &DatabaseConnection, user_id: Option<i32>, expires_at: i64) -> String {
    let id = crate::csrf::random_token();
    passkey::challenge::ActiveModel {
        id: Set(id.clone()),
        purpose: Set("login".into()),
        user_id: Set(user_id),
        state: Set("{}".into()),
        expires_at: Set(expires_at),
    }
    .insert(db)
    .await
    .expect("insert challenge");
    id
}

/// The method the session `token` records.
async fn method_of(fx: &Fx, token: &str) -> String {
    fx.session_row(token).await.expect("session row").method
}

#[tokio::test]
async fn every_session_records_how_it_was_authenticated() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    let res = fx.try_login("alice").await;
    let token = res.session_token(fx.auth.session_cookie_name()).unwrap();
    assert_eq!(method_of(&fx, &token).await, "password");

    // With 2FA: the pending session says password, the rotated one password+totp…
    fx.user("bob").await;
    let mut bob = fx.cookie(&fx.session_for("bob").await);
    let (secret, codes) = enrol_with_codes(&fx, "bob", &mut bob).await;
    // Enrolment spent the current step; forget it so the same step's code can log in here.
    fx.update_user("bob", |am| am.totp_last_step = Set(None)).await;
    let res = fx.try_login("bob").await;
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();
    assert_eq!(method_of(&fx, &pending).await, "password");
    let code = totp::current_code(&secret);
    let res = fx.post("/login/totp", &form(&[("code", &code)]), Some(&fx.cookie(&pending))).await;
    let full = res.session_token(fx.auth.session_cookie_name()).expect("rotated");
    assert_eq!(method_of(&fx, &full).await, "password+totp");

    // …and a password change keeps it: the new session proved the password, not less.
    let change = form(&[
        ("current_password", PW),
        ("new_password", OTHER_PW),
        ("confirm_password", OTHER_PW),
    ]);
    let res = fx.post("/profile", &change, Some(&fx.cookie(&full))).await;
    let renewed = res.session_token(fx.auth.session_cookie_name()).expect("resessioned");
    assert_eq!(method_of(&fx, &renewed).await, "password+totp");

    // A recovery code in place of the second factor says so.
    let res = fx.post("/login", &form(&[("username", "bob"), ("password", OTHER_PW)]), None).await;
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let res = fx
        .post("/login/totp", &form(&[("recovery_code", &codes[0])]), Some(&fx.cookie(&pending)))
        .await;
    let token = res.session_token(fx.auth.session_cookie_name()).expect("recovered");
    assert_eq!(method_of(&fx, &token).await, "password+recovery");
    assert_eq!(fx.session_row(&token).await.unwrap().passkey_class, None);
}

#[tokio::test]
async fn prune_removes_expired_challenges_only() {
    let fx = Fx::new().await;
    let alice = fx.user("alice").await;
    let stale = challenge_row(&fx.db, Some(alice), now_secs() - 1).await;
    let live = challenge_row(&fx.db, None, now_secs() + 300).await;
    fx.auth.prune().await.expect("prune");
    let left: Vec<String> =
        passkey::challenge::Entity::find().all(&fx.db).await.unwrap().into_iter().map(|c| c.id).collect();
    assert_eq!(left, vec![live], "the expired one went, the live one stayed (not {stale})");
}

#[tokio::test]
async fn deleting_a_user_takes_their_passkeys_and_challenges() {
    let fx = Fx::new().await;
    let alice = fx.user("alice").await;
    let bob = fx.user("bob").await;
    passkey_row(&fx.db, alice, "a1").await;
    passkey_row(&fx.db, bob, "b1").await;
    challenge_row(&fx.db, Some(alice), now_secs() + 300).await;
    challenge_row(&fx.db, Some(bob), now_secs() + 300).await;

    user::Entity::delete_by_id(alice).exec(&fx.db).await.expect("delete");
    let keys = passkey::entity::Entity::find().all(&fx.db).await.unwrap();
    assert_eq!(keys.iter().map(|k| k.user_id).collect::<Vec<_>>(), vec![bob], "only alice's went");
    let chals = passkey::challenge::Entity::find().all(&fx.db).await.unwrap();
    assert_eq!(chals.iter().map(|c| c.user_id).collect::<Vec<_>>(), vec![Some(bob)]);
}

#[tokio::test]
async fn a_credential_id_and_a_user_handle_belong_to_one_row_each() {
    let fx = Fx::new().await;
    let alice = fx.user("alice").await;
    let bob = fx.user("bob").await;
    passkey_row(&fx.db, alice, "same").await;
    let dup = passkey::entity::ActiveModel {
        user_id: Set(bob),
        name: Set("k".into()),
        credential_id: Set("same".into()),
        credential: Set("{}".into()),
        class: Set("synced".into()),
        aaguid: Set(None),
        backup_eligible: Set(true),
        backup_state: Set(true),
        created_at: Set(0),
        last_used_at: Set(None),
        ..Default::default()
    };
    assert!(dup.insert(&fx.db).await.is_err(), "a credential can't be registered to two accounts");

    fx.update_user("alice", |am| am.passkey_handle = Set(Some("h".into()))).await;
    let mut am: user::ActiveModel = fx.row("bob").await.into();
    am.passkey_handle = Set(Some("h".into()));
    assert!(am.update(&fx.db).await.is_err(), "nor can a user handle");
}

// ===================== The sign-in policy and password change (§5m) =====================

/// A session row for `username` authenticated by `method` (with a passkey of `class`).
async fn session_with(fx: &Fx, username: &str, method: session::Method, class: Option<&str>) -> String {
    let token = fx.session_for(username).await;
    let mut am: session::ActiveModel =
        session::Entity::find_by_id(token.clone()).one(&fx.db).await.unwrap().unwrap().into();
    am.method = Set(method.as_str().into());
    am.passkey_class = Set(class.map(Into::into));
    am.update(&fx.db).await.unwrap();
    token
}

#[tokio::test]
async fn each_way_of_signing_in_has_its_level() {
    use session::Method as M;
    let fx = Fx::new().await;
    let lv = |m: Option<M>, c: Option<passkey::Class>| fx.auth.inner.level_of(m, c);
    let attested = Some(passkey::Class::Attested);
    let synced = Some(passkey::Class::Synced);
    assert_eq!(lv(Some(M::Password), None), Level::Simple);
    assert_eq!(lv(None, None), Level::Simple, "a row from before the column existed");
    assert_eq!(lv(Some(M::PasswordTotp), None), Level::Mfa);
    assert_eq!(lv(Some(M::PasswordRecovery), None), Level::Mfa);
    assert_eq!(lv(Some(M::Passkey), synced), Level::Mfa);
    assert_eq!(lv(Some(M::PasswordPasskey), synced), Level::Mfa);
    assert_eq!(lv(Some(M::Passkey), attested), Level::Attested);
    assert_eq!(lv(Some(M::PasskeyTotp), synced), Level::Mfa, "TOTP lifts to Mfa, never higher");
    assert_eq!(lv(Some(M::PasskeyTotp), attested), Level::Attested);
    assert_eq!(lv(Some(M::Sso), None), Level::Mfa, "the IdP is trusted by default");
    assert_eq!(lv(Some(M::SsoTotp), None), Level::Mfa);

    let fx = Fx::with(|a| a.sso_level(Level::Simple)).await;
    assert_eq!(fx.auth.inner.level_of(Some(M::Sso), None), Level::Simple);
    assert_eq!(fx.auth.inner.level_of(Some(M::SsoTotp), None), Level::Mfa);
}

#[tokio::test]
async fn below_the_minimum_a_session_is_restricted_to_its_profile() {
    let fx = Fx::with(|a| a.min_level(Level::Mfa).api_keys(api_key::ApiKeys::new("t_"))).await;
    fx.user_in("alice", "admin").await;
    let bob = fx.user("bob").await;

    // A password alone lands on the profile, which says what to add…
    let res = fx.try_login("alice").await;
    res.assert_redirect("/profile");
    let token = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let mut cookie = fx.cookie(&token);
    assert!(fx.identify_token(&token).await.is_none(), "…and is no identity for the app or its gates");
    let page = fx.get("/profile", Some(&cookie)).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("requires a second factor"), "{}", page.body);
    assert!(!page.body.contains("API keys"), "no key section for a restricted session");
    fx.get("/login", Some(&cookie)).await.assert_redirect("/profile");

    // It can't mint a key, or manage anyone, even as an admin.
    let res = fx.post("/profile/api-keys", &form(&[("current_password", PW)]), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert!(api_key::entity::Entity::find().all(&fx.db).await.unwrap().is_empty());
    assert_ne!(fx.get(&format!("/profile/{bob}"), Some(&cookie)).await.status, StatusCode::OK);

    // Adding TOTP steps the very session up: a new id, and now an identity at Mfa.
    let (secret, _) = enrol_with_codes(&fx, "alice", &mut cookie).await;
    let token = cookie.split('=').nth(1).unwrap().to_string();
    assert_eq!(fx.identify_token(&token).await.map(|w| w.level), Some(Level::Mfa));
    let res = fx.post("/profile/api-keys", &form(&[("current_password", PW)]), Some(&cookie)).await;
    assert_eq!(res.status, StatusCode::OK, "control: the stepped-up session mints: {}", res.body);

    // Control: a password + TOTP sign-in lands in the app.
    fx.update_user("alice", |am| am.totp_last_step = Set(None)).await;
    let res = fx.try_login("alice").await;
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let res = fx
        .post("/login/totp", &form(&[("code", &totp::current_code(&secret))]), Some(&fx.cookie(&pending)))
        .await;
    res.assert_redirect("/");
}

#[tokio::test]
async fn a_stricter_minimum_applies_to_sessions_already_open() {
    let fx = Fx::with(|a| a.min_level(Level::Mfa)).await;
    fx.user("alice").await;
    let password = session_with(&fx, "alice", session::Method::Password, None).await;
    let with_totp = session_with(&fx, "alice", session::Method::PasswordTotp, None).await;
    assert!(fx.identify_token(&password).await.is_none(), "a password session is below it");
    let who = fx.identify_token(&with_totp).await.expect("control: a two-factor session is not");
    assert_eq!(who.level, Level::Mfa);
    // The same rows under the default policy: both count.
    let open = Fx::new().await;
    open.user("alice").await;
    let password = session_with(&open, "alice", session::Method::Password, None).await;
    assert_eq!(open.identify_token(&password).await.map(|w| w.level), Some(Level::Simple));
}

#[tokio::test]
#[should_panic(expected = "needs passkeys requiring Class::Attested")]
async fn an_attested_minimum_without_attested_passkeys_is_a_startup_error() {
    Fx::with(|a| a.min_level(Level::Attested)).await;
}

#[tokio::test]
async fn a_password_set_by_someone_else_must_be_changed() {
    let fx = Fx::new().await;
    fx.user_in("admin", "admin").await;
    let bob = fx.user("bob").await;
    assert!(!fx.row("bob").await.must_change_password, "control: create_user doesn't flag");

    // A manager's reset flags it, and stamps when.
    let admin = fx.cookie(&fx.session_for("admin").await);
    let reset = form(&[("new_password", OTHER_PW), ("confirm_password", OTHER_PW), ("current_password", PW)]);
    assert_eq!(fx.post(&format!("/profile/{bob}"), &reset, Some(&admin)).await.status, StatusCode::OK);
    let row = fx.row("bob").await;
    assert!(row.must_change_password && row.password_changed_at.is_some());

    // Bob signs in, lands on his profile with the reason, and can still use the app.
    let res = fx.post("/login", &form(&[("username", "bob"), ("password", OTHER_PW)]), None).await;
    res.assert_redirect("/profile");
    let token = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let who = fx.identify_token(&token).await.expect("a notice, not a lock");
    assert_eq!(who.password_change, Some(user::PasswordChange::SetByAnother));
    let page = fx.get("/profile", Some(&fx.cookie(&token))).await;
    assert!(page.body.contains("set by an administrator"), "{}", page.body);

    // His own change clears it.
    let change = form(&[("current_password", OTHER_PW), ("new_password", PW), ("confirm_password", PW)]);
    let res = fx.post("/profile", &change, Some(&fx.cookie(&token))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    assert!(!fx.row("bob").await.must_change_password);
    fx.try_login("bob").await.assert_redirect("/");
}

#[tokio::test]
async fn a_password_change_keeps_the_sessions_passkey_class() {
    // The fresh session a password change leaves the caller with is the one they had, re-issued: the
    // same method and the same passkey class, so it is neither stronger nor (under a policy that
    // counts the class) weaker than before.
    use session::Method as M;
    let fx = Fx::new().await;
    fx.user("alice").await;
    let token = session_with(&fx, "alice", M::Passkey, Some("attested")).await;
    let change = form(&[("current_password", PW), ("new_password", OTHER_PW), ("confirm_password", OTHER_PW)]);
    let res = fx.post("/profile", &change, Some(&fx.cookie(&token))).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let fresh = res.session_token(fx.auth.session_cookie_name()).expect("a fresh session");
    assert_ne!(fresh, token);
    let row = fx.session_row(&fresh).await.unwrap();
    assert_eq!((row.method.as_str(), row.passkey_class.as_deref()), ("passkey", Some("attested")));
}

#[tokio::test]
async fn only_a_password_written_for_someone_flags_the_account() {
    let fx = Fx::new().await;
    fx.user("alice").await;
    // The programmatic helpers are the owner's or a seeder's: no flag.
    set_password(&fx.db, "alice", OTHER_PW).await.unwrap();
    assert!(!fx.row("alice").await.must_change_password);
    reset_admin_access(&fx.db, "admin", "alice", PW).await.unwrap();
    assert!(!fx.row("alice").await.must_change_password);

    // Any other write of a password — an admin panel's, an app's own — flags it and stamps it.
    let before = fx.row("alice").await.password_changed_at;
    fx.update_user("alice", |am| am.password_hash = Set(hash_password(OTHER_PW))).await;
    let row = fx.row("alice").await;
    assert!(row.must_change_password, "a password someone else chose");
    assert!(row.password_changed_at >= before && row.password_changed_at.is_some());
    // …unless the writer says otherwise.
    fx.update_user("alice", |am| {
        am.password_hash = Set(hash_password(PW));
        am.must_change_password = Set(false);
    })
    .await;
    assert!(!fx.row("alice").await.must_change_password);

    // An edit that doesn't touch the password changes neither.
    fx.update_user("alice", |am| am.is_active = Set(true)).await;
    assert!(!fx.row("alice").await.must_change_password);

    // An account with no password is never due, whatever the flag says.
    fx.make_sso("alice", "okta").await;
    fx.update_user("alice", |am| am.must_change_password = Set(true)).await;
    assert_eq!(fx.row("alice").await.password_change(0, now_secs()), None);
}

#[tokio::test]
async fn a_maximum_age_makes_an_old_password_due() {
    let day = 86_400;
    let fx = Fx::with(|a| a.password_max_age_days(30)).await;
    fx.user("alice").await;
    fx.update_user("alice", |am| am.password_changed_at = Set(Some(now_secs() - 29 * day))).await;
    let token = fx.session_for("alice").await;
    assert_eq!(fx.identify_token(&token).await.unwrap().password_change, None, "control: in time");
    fx.try_login("alice").await.assert_redirect("/");

    fx.update_user("alice", |am| am.password_changed_at = Set(Some(now_secs() - 31 * day))).await;
    assert_eq!(fx.identify_token(&token).await.unwrap().password_change, Some(user::PasswordChange::Expired));
    fx.try_login("alice").await.assert_redirect("/profile");
    // A row from before the column existed counts from its creation.
    fx.update_user("alice", |am| {
        am.password_changed_at = Set(None);
        am.created_at = Set(now_secs() - 40 * day);
    })
    .await;
    assert!(fx.identify_token(&token).await.unwrap().password_change.is_some());

    // No limit (the default): never due, however old.
    let fx = Fx::new().await;
    fx.user("alice").await;
    fx.update_user("alice", |am| am.password_changed_at = Set(Some(0))).await;
    let token = fx.session_for("alice").await;
    assert_eq!(fx.identify_token(&token).await.unwrap().password_change, None);
}

/// The accounts panel's model (`user::meta_model`): the first password is set on create, screened by
/// `Auth`'s policy and flagged for change by the row hook; no update can set one (that is the
/// credentials page's, which also signs the account out); the secrets never leave in a read.
#[tokio::test]
async fn the_accounts_panel_sets_a_first_password_and_no_later_one() {
    use crate::crud::{Crud, Error};
    use serde_json::json;
    let fx = Fx::new().await;
    let mut crud = Crud::new(fx.db.clone());
    crud.register(user::meta_model(&fx.auth), crate::authz::Open);
    crud.register(group::meta_model(), crate::authz::Open);
    let e = crud.into_engine();

    // The positive control: a create with a strong password signs in with it, and asks for a change.
    let row = e
        .create(
            "auth_user",
            &json!({ "username": "carol", "password_hash": OTHER_PW, "is_active": true }),
        )
        .await
        .unwrap();
    let carol = row["id"].to_string();
    let stored = fx.row("carol").await;
    assert!(verify_password(&stored.password_hash, OTHER_PW));
    assert!(
        stored.must_change_password,
        "a password an administrator typed is theirs, not carol's"
    );

    // Read: the hash, the TOTP columns and the passkey handle never leave.
    let read = e.get("auth_user", &carol).await.unwrap();
    for hidden in [
        "password_hash",
        "totp_secret",
        "totp_pending",
        "totp_last_step",
        "passkey_handle",
    ] {
        assert!(read.get(hidden).is_none(), "{hidden} in a read: {read}");
    }
    assert_eq!(
        read["must_change_password"],
        json!(true),
        "the flag is shown"
    );

    // The policy `Auth` was given screens the first password too.
    let weak = e
        .create(
            "auth_user",
            &json!({ "username": "dave", "password_hash": "short", "is_active": true }),
        )
        .await;
    assert!(
        matches!(weak, Err(Error::Validation(ref v)) if v.fields.contains_key("password_hash")),
        "{weak:?}"
    );
    let blank = e
        .create(
            "auth_user",
            &json!({ "username": "erin", "password_hash": "", "is_active": true }),
        )
        .await;
    assert!(
        blank.is_ok(),
        "blank = an account with no password (SSO or passkey only): {blank:?}"
    );
    // The form sends nothing for a blank password field: no password too, and nothing flagged.
    let absent = e.create("auth_user", &json!({ "username": "frank", "is_active": true })).await;
    assert!(absent.is_ok(), "{absent:?}");
    let frank = fx.row("frank").await;
    assert!(frank.password_hash.is_empty(), "no password");
    assert!(!frank.must_change_password && frank.password_changed_at.is_none(), "none was written");
    let spaced = e
        .create(
            "auth_user",
            &json!({ "username": "f g", "is_active": true }),
        )
        .await;
    assert!(
        matches!(spaced, Err(Error::Validation(_))),
        "the username rule holds: {spaced:?}"
    );

    // No update sets a password, not even with the flag left alone; the row is untouched.
    let later = e
        .update("auth_user", &carol, &json!({ "password_hash": PW }))
        .await;
    assert!(
        matches!(later, Err(Error::Validation(ref v)) if v.fields.contains_key("password_hash")),
        "{later:?}"
    );
    assert!(verify_password(
        &fx.row("carol").await.password_hash,
        OTHER_PW
    ));
    // Nor the flag: it is read-only, so a posted `false` can't clear it.
    let flag = e
        .update(
            "auth_user",
            &carol,
            &json!({ "must_change_password": false }),
        )
        .await;
    assert!(
        flag.is_ok(),
        "a read-only field in a body is ignored: {flag:?}"
    );
    assert!(fx.row("carol").await.must_change_password);
    // An ordinary edit goes through.
    e.update("auth_user", &carol, &json!({ "is_active": false }))
        .await
        .unwrap();
    assert!(!fx.row("carol").await.is_active);
}

#[tokio::test]
async fn password_managers_are_told_whose_password_and_code_a_form_takes() {
    // Without an `autocomplete="username"` input, a password manager guesses the account from the text
    // input before the password — on the enrolment page, the code — and fills the username into it.
    let fx = Fx::new().await;
    fx.user("alice").await;
    let cookie = fx.cookie(&fx.session_for("alice").await);
    let hint = r#"<input type="text" autocomplete="username" value="alice" hidden>"#;

    let profile = fx.get("/profile", Some(&cookie)).await;
    assert!(profile.body.contains(hint), "the password card names the account: {}", profile.body);
    let setup = fx.get("/profile/totp", Some(&cookie)).await;
    let (code, confirm) = setup.body.split_once(hint).expect("the confirm block names the account");
    assert!(code.contains(r#"autocomplete="one-time-code""#), "the new code is marked as one");
    assert!(confirm.contains(r#"autocomplete="current-password""#), "and the password follows the name");

    // The second sign-in step names the account whose code it asks for.
    fx.enable_totp("alice").await;
    let res = fx.post("/login", &form(&[("username", "alice"), ("password", PW)]), None).await;
    let pending = res.session_token(fx.auth.session_cookie_name()).unwrap();
    let step = fx.get("/login/totp", Some(&fx.cookie(&pending))).await;
    assert!(step.body.contains(hint), "{}", step.body);

    // Control: a page with no account to name has no hint.
    let login = fx.get("/login", None).await;
    assert!(!login.body.contains(r#"autocomplete="username" value="#), "{}", login.body);
}
