//! `relativelylight::csrf` — a **double-submit token** for cookie-authenticated state-changing
//! requests: a random token in a cookie JavaScript can read, echoed back in the
//! [`X-CSRF-Token`](crate::csrf::HEADER) header or the [`_csrf`](crate::csrf::FIELD) form field, and
//! [`Csrf::verify`](crate::csrf::Csrf::verify) checks the two match. `auth`'s routes always check it,
//! `crud`'s writes once `Engine::csrf` is set, and your own routes behind the [`enforce`](crate::csrf::enforce)
//! layer. Where it is enforced and how to wire it: `docs/AUTH.md` §7; why: `docs/AUTH-SECURITY.md`.

use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use http::HeaderMap;

/// The form field a `<form>` submits the token in.
pub const FIELD: &str = "_csrf";
/// The header a `fetch`/XHR client submits the token in.
pub const HEADER: &str = "x-csrf-token";
/// Default token cookie name.
const DEFAULT_COOKIE: &str = "rl_csrf";

/// A 256-bit random token as lowercase hex. Also used for session ids.
pub(crate) fn random_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("the OS random source failed");
    crate::hex(&bytes)
}

/// Constant-time byte comparison (the length is not secret — tokens are fixed-width). Shared with
/// `auth::totp`, which compares candidate codes the same way.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Renders the response for a rejected request — see [`Csrf::on_reject`].
pub(crate) type RejectFn = std::sync::Arc<
    dyn Fn(&http::request::Parts) -> axum::response::Response + Send + Sync + 'static,
>;

/// The double-submit CSRF checker: a cookie name + the cookie attributes to issue it with. Cheap to
/// clone; hold one per app (`Auth::csrf()` builds the one `auth` uses, so handing that to
/// `Engine::csrf` keeps both surfaces on the same cookie).
#[derive(Clone)]
pub struct Csrf {
    /// See [`Csrf::max_upload`].
    max_upload: usize,
    cookie: String,
    secure: bool,
    /// `SameSite=Lax` instead of `Strict` ([`Csrf::same_site_lax`]).
    lax: bool,
    ttl_secs: i64,
    /// The app's own rejection page, if it set one ([`Csrf::on_reject`]).
    pub(crate) reject: Option<RejectFn>,
}

// Hand-written because the rejection hook is a closure: `#[derive(Debug)]` can't see through it, and a
// `Csrf` that stopped being `Debug` would be an annoying break for anyone logging their config.
impl std::fmt::Debug for Csrf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("Csrf");
        s.field("cookie", &self.cookie)
            .field("secure", &self.secure)
            .field("same_site_lax", &self.lax)
            .field("ttl_secs", &self.ttl_secs);
        s.field("on_reject", &self.reject.as_ref().map(|_| "<set>").unwrap_or("<default>"));
        s.finish()
    }
}

impl Default for Csrf {
    fn default() -> Self {
        Self::new()
    }
}

impl Csrf {
    /// A checker with the defaults: cookie `rl_csrf`, `Secure`, 7-day lifetime.
    pub fn new() -> Self {
        Self {
            cookie: DEFAULT_COOKIE.into(),
            secure: true,
            lax: false,
            ttl_secs: 7 * 24 * 3600,
            max_upload: MAX_BUFFERED_UPLOAD,
            reject: None,
        }
    }

    /// Token cookie name (default `"rl_csrf"`). Give co-hosted apps distinct names — same-host apps
    /// share a cookie jar, and a name clash means each one's token check fights the other's.
    pub fn cookie_name(mut self, name: impl Into<String>) -> Self {
        self.cookie = name.into();
        self
    }

    /// Set the `Secure` cookie attribute (default `true`; `false` for local http).
    pub fn secure(mut self, on: bool) -> Self {
        self.secure = on;
        self
    }

    /// Issue the token cookie `SameSite=Lax` instead of `Strict` (default `false`). Follow the
    /// session cookie: [`Auth::same_site_lax`](crate::auth::Auth::same_site_lax) sets both.
    pub fn same_site_lax(mut self, on: bool) -> Self {
        self.lax = on;
        self
    }

    /// How large a **multipart** body [`enforce`] will buffer to find the token in. Default 16 MiB
    /// (`MAX_BUFFERED_UPLOAD`); a request over it is rejected rather than read.
    ///
    /// The token lives *in* the body of an upload, so the layer has to hold the body to find it —
    /// which is why this is a number you choose rather than an unbounded read. Set it a little above
    /// the largest upload the guarded routes accept.
    pub fn max_upload(mut self, bytes: usize) -> Self {
        self.max_upload = bytes;
        self
    }

    /// Token cookie lifetime in seconds (default 7 days). Match your session TTL so a live session
    /// always has a usable token.
    pub fn ttl_secs(mut self, secs: i64) -> Self {
        self.ttl_secs = secs;
        self
    }

    /// The configured cookie name.
    pub fn cookie(&self) -> &str {
        &self.cookie
    }

    /// The token this request carries in its cookie, if any.
    pub fn token(&self, headers: &HeaderMap) -> Option<String> {
        let jar = CookieJar::from_headers(headers);
        let value = jar.get(&self.cookie)?.value().to_string();
        (!value.is_empty()).then_some(value)
    }

    /// A fresh token plus the cookie carrying it — add the cookie to your response. Use this to
    /// **rotate** the token (e.g. at login); [`ensure`](Csrf::ensure) is the "only if missing" variant.
    pub fn issue(&self) -> (String, Cookie<'static>) {
        let token = random_token();
        (token.clone(), self.cookie_for(token))
    }

    /// The token for this request, minting one if the request has none: `(token, Some(cookie))` when a
    /// new one was minted (add it to the response), `(token, None)` when the request already had one.
    pub fn ensure(&self, headers: &HeaderMap) -> (String, Option<Cookie<'static>>) {
        match self.token(headers) {
            Some(token) => (token, None),
            None => {
                let (token, cookie) = self.issue();
                (token, Some(cookie))
            }
        }
    }

    /// A removal cookie for the token (pair it with clearing the session at logout).
    pub fn clear_cookie(&self) -> Cookie<'static> {
        Cookie::build(self.cookie.clone()).path("/").build()
    }

    /// Whether this state-changing request passes the double-submit check: the token in the cookie must
    /// equal the one presented in `form_token` (the [`_csrf`](FIELD) field, if the caller parsed a form)
    /// or the [`X-CSRF-Token`](HEADER) header. A request with an API credential in `Authorization` is
    /// **exempt** (not cookie-authenticated); `Basic`, `Digest`, `Negotiate` and `NTLM` are not, since
    /// a browser sends those by itself. No cookie, no presented token, or a mismatch → `false`.
    ///
    /// Call it only for state-changing methods; GET/HEAD need no token.
    pub fn verify(&self, headers: &HeaderMap, form_token: Option<&str>) -> bool {
        if api_credential(headers) {
            return true; // nothing ambient to abuse
        }
        let Some(expected) = self.token(headers) else {
            return false;
        };
        let presented = form_token
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .or_else(|| header_token(headers));
        matches!(presented, Some(p) if ct_eq(expected.as_bytes(), p.as_bytes()))
    }

    /// The hidden input to drop into a server-rendered `<form>` so its POST carries the token.
    pub fn hidden_input(token: &str) -> String {
        format!(r#"<input type="hidden" name="{FIELD}" value="{}">"#, crate::html::esc(token))
    }

    /// Render the rejection page **yourself**, instead of the built-in bare 403.
    ///
    /// The default is deliberately shell-less and static: a rejected request hasn't proved it came from
    /// this site, so nothing about the caller is rendered and no cookies are set. That's safe but
    /// jarring in an app with its own chrome — this hook lets you keep the chrome without giving any of
    /// that up, provided your closure follows the same rules (don't name the user, don't set cookies,
    /// keep the status a `403`).
    ///
    /// The hook is shared: set it on the `Csrf` you hand to [`Auth::csrf_rejection`] and it covers the
    /// login/profile pages, [`enforce`] on your own routes, and anywhere you call
    /// [`reject`](Csrf::reject) directly. `crud`'s `submit` returns `Error::Csrf` instead, which your
    /// handler renders (a plain `403` by default).
    ///
    /// The closure gets the rejected request's [`Parts`](http::request::Parts) — the URI, headers and
    /// extensions — so your shell can render the same chrome it renders elsewhere (a theme or display
    /// zone cookie, the active nav item). Read display preferences from it, not the caller's identity.
    ///
    /// ```ignore
    /// .on_reject(|req| (StatusCode::FORBIDDEN, Html(my_shell(req, "Security check failed", BODY))).into_response())
    /// ```
    ///
    /// [`Auth::csrf_rejection`]: crate::auth::Auth::csrf_rejection
    pub fn on_reject<F>(mut self, render: F) -> Self
    where
        F: Fn(&http::request::Parts) -> axum::response::Response + Send + Sync + 'static,
    {
        self.reject = Some(std::sync::Arc::new(render));
        self
    }

    /// The response for a request that failed the check: the app's [`on_reject`](Csrf::on_reject) page
    /// if it set one, else a bare, shell-less `403`. `req` is the rejected request's head, handed to
    /// that page.
    pub fn reject(&self, req: &http::request::Parts) -> axum::response::Response {
        use axum::response::IntoResponse;
        if let Some(render) = &self.reject {
            return render(req);
        }
        (
            http::StatusCode::FORBIDDEN,
            [(http::header::CONTENT_TYPE, "text/html; charset=utf-8")],
            r#"<!doctype html><meta charset="utf-8"><title>Security check failed</title>
<main><h1>Security check failed</h1>
<p>This form was stale, or the request didn't come from this site. Reload the page and try again.</p></main>"#,
        )
            .into_response()
    }

    fn cookie_for(&self, token: String) -> Cookie<'static> {
        // Readable by JS on purpose (the `fetch` clients echo it); the *session* cookie stays HttpOnly.
        Cookie::build((self.cookie.clone(), token))
            .http_only(false)
            .same_site(if self.lax { SameSite::Lax } else { SameSite::Strict })
            .path("/")
            .secure(self.secure)
            .max_age(time::Duration::seconds(self.ttl_secs))
            .build()
    }
}

/// The largest form body [`enforce`] will buffer to look for a `_csrf` field. Generous for a form, small
/// enough that the layer can't be used to make a server hold arbitrary memory; a bigger state-changing
/// request (a file upload) must carry the token in the [`HEADER`] instead.
const MAX_BUFFERED_FORM: usize = 64 * 1024;

/// How much of a **multipart** body [`enforce`] will hold to find the token in. 16 MiB: enough for
/// the uploads a back-office does (a CSV, a scanned document), bounded so a request can't be used
/// to make the process hold an arbitrary amount of memory. [`Csrf::max_upload`] changes it.
const MAX_BUFFERED_UPLOAD: usize = 16 * 1024 * 1024;

/// Whether the request carries an API credential in `Authorization`: any scheme but the ones a browser
/// attaches to every request for a site once its user has typed them in (HTTP authentication at a
/// proxy in front of the app). Those are as ambient as a cookie, so a cross-site form post carries
/// them, and they must not exempt it.
fn api_credential(headers: &HeaderMap) -> bool {
    const AMBIENT: [&str; 4] = ["basic", "digest", "negotiate", "ntlm"];
    headers.get_all(http::header::AUTHORIZATION).iter().any(|v| {
        let scheme = v.to_str().unwrap_or("").split_whitespace().next().unwrap_or("");
        !scheme.is_empty() && !AMBIENT.iter().any(|a| scheme.eq_ignore_ascii_case(a))
    })
}

/// Middleware that enforces the double-submit token on **your own** state-changing routes:
/// `.layer(from_fn_with_state(auth.csrf(), relativelylight::csrf::enforce))`, with the **same**
/// `Csrf` the rest of the app uses (AUTH.md §7). **What it checks**, in order:
/// - **Safe methods pass** untouched (`GET`, `HEAD`, `OPTIONS`, `TRACE`) — there is nothing to protect.
/// - **requests with an API credential in `Authorization` pass**: it isn't ambient, so a cross-site
///   request can't borrow it (the same exemption [`Csrf::verify`] makes; HTTP `Basic`, `Digest`,
///   `Negotiate` and `NTLM` don't count, as a browser sends them by itself).
/// - the [`X-CSRF-Token`](HEADER) header, for `fetch`/XHR clients;
/// - failing that, the [`_csrf`](FIELD) **field of the body** — in an
///   `application/x-www-form-urlencoded` form under `MAX_BUFFERED_FORM` (64 KiB), or in a
///   `multipart/form-data` upload under [`Csrf::max_upload`]. The body is buffered, checked, and
///   handed on intact, so a plain `<form>` post — with or without a file — works without the
///   handler doing anything.
///
/// Anything else gets [`Csrf::reject`], so your [`on_reject`](Csrf::on_reject) page applies here too.
/// A body over its cap is refused rather than read; set `max_upload` just above the largest upload the
/// guarded routes accept.
pub async fn enforce(
    axum::extract::State(csrf): axum::extract::State<Csrf>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use http::Method;
    if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE) {
        return next.run(req).await;
    }
    // The header form needs no body, so try it first and leave the request untouched.
    if csrf.verify(req.headers(), None) {
        return next.run(req).await;
    }
    // From here on the body is either read or refused, and a refusal hands the head to the app's page.
    let (parts, body) = req.into_parts();
    // How big a body we are willing to hold to find the token in, and how to find it there.
    let content_type =
        parts.headers.get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let boundary = crate::multipart::boundary(content_type);
    let cap = match (&boundary, is_urlencoded_form(content_type)) {
        (Some(_), _) => csrf.max_upload,
        (None, true) => MAX_BUFFERED_FORM,
        (None, false) => return csrf.reject(&parts), // nothing we know how to look inside
    };

    // Buffer, read `_csrf`, then rebuild the request so the handler still sees its body.
    let Ok(bytes) = axum::body::to_bytes(body, cap).await else {
        return csrf.reject(&parts); // unreadable or over the cap — either way we can't find a token
    };
    let token = match &boundary {
        // A malformed multipart body is refused here rather than handed on: the handler would only
        // fail to parse it too, and this way the token check can't be bypassed by breaking the body.
        Some(boundary) => match crate::multipart::field(&bytes, boundary, FIELD) {
            Ok(token) => token,
            Err(_) => return csrf.reject(&parts),
        },
        None => form_field(&bytes, FIELD),
    };
    if !csrf.verify(&parts.headers, token.as_deref()) {
        return csrf.reject(&parts);
    }
    next.run(axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes))).await
}

/// Whether `content_type` is a URL-encoded form's (ignoring any `; charset=…` parameter).
fn is_urlencoded_form(content_type: &str) -> bool {
    let kind = content_type.split(';').next().unwrap_or("").trim();
    kind.eq_ignore_ascii_case("application/x-www-form-urlencoded")
}

/// Pull one field out of a URL-encoded body. Hand-rolled for the same reason as the rest of this crate's
/// small parsers: it is a dozen lines and saves a dependency, and a token is hex so the only decoding
/// that matters is `+` and `%XX`.
fn form_field(body: &[u8], name: &str) -> Option<String> {
    let body = std::str::from_utf8(body).ok()?;
    for pair in body.split('&') {
        // A bare key (`flag`, a checkbox some clients send without `=`) is a key with an empty value,
        // not the end of the body: the token may still follow it.
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if crate::urlform::decode(k) == name {
            return Some(crate::urlform::decode(v));
        }
    }
    None
}

fn header_token(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(HEADER)?.to_str().ok()?.trim();
    (!value.is_empty()).then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(cookie: Option<&str>, header: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(c) = cookie {
            h.insert(http::header::COOKIE, c.parse().unwrap());
        }
        if let Some(t) = header {
            h.insert(HEADER, t.parse().unwrap());
        }
        h
    }

    #[test]
    fn matching_header_passes_everything_else_fails() {
        let csrf = Csrf::new();
        let (token, _) = csrf.issue();
        let cookie = format!("rl_csrf={token}");

        assert!(csrf.verify(&headers(Some(&cookie), Some(&token)), None), "cookie == header");
        // The failures: no cookie, no token presented, a wrong/blank/truncated token.
        assert!(!csrf.verify(&headers(None, Some(&token)), None), "header alone proves nothing");
        assert!(!csrf.verify(&headers(Some(&cookie), None), None), "cookie alone proves nothing");
        assert!(!csrf.verify(&headers(Some(&cookie), Some("")), None), "blank header");
        assert!(!csrf.verify(&headers(Some(&cookie), Some(&token[1..])), None), "truncated");
        assert!(!csrf.verify(&headers(Some(&cookie), Some(&random_token())), None), "other token");
        assert!(!csrf.verify(&headers(Some("rl_csrf="), Some("")), None), "both empty is not a match");
    }

    #[test]
    fn form_field_is_accepted_and_falls_back_to_the_header() {
        let csrf = Csrf::new();
        let (token, _) = csrf.issue();
        let cookie = format!("rl_csrf={token}");

        assert!(csrf.verify(&headers(Some(&cookie), None), Some(&token)), "form field matches");
        assert!(csrf.verify(&headers(Some(&cookie), None), Some(&format!(" {token} "))), "trimmed");
        assert!(!csrf.verify(&headers(Some(&cookie), None), Some("nope")), "wrong form field");
        // An empty field is "not presented" → fall back to the header rather than failing outright.
        assert!(csrf.verify(&headers(Some(&cookie), Some(&token)), Some("")));
    }

    #[test]
    fn a_bearer_request_is_exempt() {
        let csrf = Csrf::new();
        let mut h = headers(None, None);
        h.insert(http::header::AUTHORIZATION, "Bearer abc123".parse().unwrap());
        assert!(csrf.verify(&h, None), "an API credential is not ambient — nothing to protect");
    }

    #[test]
    fn credentials_a_browser_sends_by_itself_are_not_exempt() {
        // HTTP authentication at a proxy: the browser attaches it to a cross-site form post too.
        let csrf = Csrf::new();
        for value in ["Basic YWxpY2U6cHc=", "digest username=\"a\"", "Negotiate abc", "NTLM abc", ""] {
            let mut h = headers(None, None);
            h.insert(http::header::AUTHORIZATION, value.parse().unwrap());
            assert!(!csrf.verify(&h, None), "{value:?} must not exempt the request");
        }
        // Positive control: the same request with the token passes.
        let (token, _) = csrf.issue();
        let mut h = headers(Some(&format!("rl_csrf={token}")), Some(&token));
        h.insert(http::header::AUTHORIZATION, "Basic YWxpY2U6cHc=".parse().unwrap());
        assert!(csrf.verify(&h, None));
    }

    #[test]
    fn issue_and_ensure_cookie_attributes() {
        let csrf = Csrf::new().cookie_name("app_csrf").secure(false).ttl_secs(60);
        let (token, cookie) = csrf.issue();
        assert_eq!(cookie.name(), "app_csrf");
        assert_eq!(cookie.value(), token);
        assert_eq!(cookie.http_only(), Some(false), "the UI's JS must be able to read it");
        assert_eq!(cookie.same_site(), Some(SameSite::Strict));
        assert_eq!(cookie.secure(), Some(false));
        assert_eq!(cookie.path(), Some("/"));
        assert_eq!(cookie.max_age(), Some(time::Duration::seconds(60)));

        // `ensure` mints only when the request has no token.
        let (fresh, set) = csrf.ensure(&headers(None, None));
        assert!(set.is_some() && fresh.len() == 64);
        let (kept, set) = csrf.ensure(&headers(Some(&format!("app_csrf={fresh}")), None));
        assert_eq!(kept, fresh);
        assert!(set.is_none(), "an existing token is reused, not rotated");
    }

    #[test]
    fn tokens_are_unpredictable_and_hex() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..32 {
            let t = random_token();
            assert_eq!(t.len(), 64);
            assert!(t.chars().all(|c| c.is_ascii_hexdigit()));
            assert!(seen.insert(t), "tokens must never repeat");
        }
    }

    #[test]
    fn form_bodies_are_parsed_enough_to_find_the_token() {
        // Only enough URL-decoding to find `_csrf` among whatever else the form sent.
        let body = b"name=alice&_csrf=deadbeef&note=hi+there";
        assert_eq!(form_field(body, FIELD).as_deref(), Some("deadbeef"));
        assert_eq!(form_field(b"_csrf=abc", FIELD).as_deref(), Some("abc"));
        assert_eq!(form_field(b"a=1&b=2", FIELD), None, "absent field");
        assert_eq!(form_field(b"", FIELD), None);
        assert_eq!(form_field(b"flag&_csrf=abc", FIELD).as_deref(), Some("abc"), "after a bare key");
        assert_eq!(form_field(b"_csrf&x=1", FIELD).as_deref(), Some(""), "a bare `_csrf` is empty");
        // Percent- and plus-decoding, on both sides of the pair.
        assert_eq!(form_field(b"%5Fcsrf=x", "_csrf").as_deref(), Some("x"), "encoded name");
        assert_eq!(crate::urlform::decode("a+b%20c"), "a b c");
        assert_eq!(crate::urlform::decode("100%"), "100%", "a trailing % is not an escape");
        assert_eq!(crate::urlform::decode("%zz"), "%zz", "invalid hex is left alone");

        assert!(is_urlencoded_form("application/x-www-form-urlencoded"));
        assert!(
            is_urlencoded_form("Application/X-WWW-Form-Urlencoded; charset=utf-8"),
            "case and parameters must not matter"
        );
        assert!(!is_urlencoded_form("multipart/form-data; boundary=x"));
        assert!(!is_urlencoded_form(""), "no content-type is not a form");
    }

    #[tokio::test]
    async fn enforce_finds_the_field_after_a_bare_key() {
        use tower::ServiceExt;
        let csrf = Csrf::new();
        let (token, _) = csrf.issue();
        let app = axum::Router::new()
            .route("/", axum::routing::post(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(csrf, enforce));
        let post = |body: String| {
            http::Request::builder()
                .method("POST")
                .uri("/")
                .header(http::header::COOKIE, format!("rl_csrf={token}"))
                .header(http::header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(body))
                .unwrap()
        };
        let ok = app.clone().oneshot(post(format!("flag&_csrf={token}"))).await.unwrap();
        assert_eq!(ok.status(), http::StatusCode::OK, "the token after a bare key is found");
        let bad = app.clone().oneshot(post(format!("flag&_csrf={}", random_token()))).await.unwrap();
        assert_eq!(bad.status(), http::StatusCode::FORBIDDEN, "a wrong token is still refused");
        let none = app.oneshot(post("flag&_csrf".into())).await.unwrap();
        assert_eq!(none.status(), http::StatusCode::FORBIDDEN, "a bare `_csrf` presents nothing");
    }

    #[test]
    fn the_rejection_hook_replaces_the_built_in_page() {
        use axum::response::IntoResponse;
        let (req, ()) = http::Request::builder().uri("/account/delete").body(()).unwrap().into_parts();
        let default = Csrf::new().reject(&req);
        assert_eq!(default.status(), http::StatusCode::FORBIDDEN);

        let custom = Csrf::new().on_reject(|req| {
            (http::StatusCode::FORBIDDEN, format!("in my own shell at {}", req.uri.path())).into_response()
        });
        let res = custom.reject(&req);
        assert_eq!(res.status(), http::StatusCode::FORBIDDEN, "still a 403");
        // The hook travels with a clone, which is how it reaches `enforce` and the auth routes.
        assert!(custom.clone().reject.is_some());
        // `Debug` still works, which the derive couldn't have given us with a closure in there.
        assert!(format!("{custom:?}").contains("<set>"));
        assert!(format!("{:?}", Csrf::new()).contains("<default>"));
    }

    #[test]
    fn hidden_input_carries_the_token() {
        let html = Csrf::hidden_input("abc\"><script>");
        assert!(html.contains(r#"name="_csrf""#));
        assert!(!html.contains("<script>"), "escaped: {html}");
    }
}
