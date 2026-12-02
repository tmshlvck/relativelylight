//! examples/audit — **who called, and what they changed.**
//!
//! Two records every back-office keeps, neither shipped by relativelylight (the crate writes nothing
//! to stdout or stderr), over one value that makes them agree:
//!
//! | Record | The library gives you | The app writes |
//! |---|---|---|
//! | request log | [`RealIp`], resolved once at the edge | the line ([`access_log`], [`access_log_identify`]) |
//! | audit trail | a [`WriteEvent`] per committed write, with that same address | the record ([`AuditLog`]) |
//! | error log | an [`ErrorEvent`] per failure the response hides (a login's database error) | the line ([`ErrorLog`]) |
//!
//! ```text
//! cargo run -p audit-example                            # serve on :3000, log in as admin / password
//! NAME_EVERY_REQUEST=1 cargo run -p audit-example       # name the user on every request
//! TRUST_PROXY=1 cargo run -p audit-example              # behind a proxy: believe X-Forwarded-For
//! ```
//!
//! Edit a post at `/data/post`, change your password or create an API key at `/profile`, and watch:
//!
//! ```text
//! 127.0.0.1       admin  GET  /data/post   200 3ms
//! audit  autocrud    update post#1       admin@127.0.0.1  title: "Hello" → "Hello, world"
//! 127.0.0.1       admin  POST /data/post   303 12ms
//! audit  auth-profile create auth_api_key#1 admin@127.0.0.1  created {"expires_at":null,"name":"laptop",…}
//! ```
//!
//! Then call the machine endpoints with the key: its handler verifies the key, so it is the handler
//! that names the caller, key and all, in the request log — and a write it makes reaches the same
//! audit trail, reported with `WriteEvent::new`:
//!
//! ```text
//! curl -H "Authorization: Bearer audit_…" 127.0.0.1:3000/api/whoami
//! curl -X PUT -H "Authorization: Bearer audit_…" --data 'Retitled by a script' 127.0.0.1:3000/api/posts/1/title
//! audit  api          update post#1       admin@127.0.0.1  title: "Hello" → "Retitled by a script"
//! ```
//!
//! The audit line fires **after the commit**, for the CRUD panel's writes and `auth`'s own (one
//! observer, registered on both).
//!
//! The request log comes in two shapes:
//!
//! | Variant | Names the user on | Costs |
//! |---|---|---|
//! | [`access_log`] (default) | our routes, whose handlers return an [`Actor`] | nothing |
//! | [`access_log_identify`] (`NAME_EVERY_REQUEST=1`) | every request with a session cookie | one `Auth::identify` per request |
//!
//! Under the default, the library's routes (`/login`, `/profile`) print `-`. Neither variant can name
//! an API-key caller, which isn't verified until inside the handler: `/api/whoami` hands the name to
//! the log the same way our own pages do.

use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;
use relativelylight::auth::api_key::{ApiKeys, KeyError};
use relativelylight::auth::lockout::Lockout;
use relativelylight::auth::{self, Auth, GroupReadWrite, Identity, UserReadWrite};
use relativelylight::authz::Operation;
use relativelylight::crud::{Engine, Crud, MetaModel, esc_str, Admin, Outcome, Table, ViewState, CSS};
use relativelylight::middleware::{resolve_real_ip, RealIp, TrustProxy};
use relativelylight::observe::{ErrorEvent, ErrorObserver, WriteEvent, WriteObserver};
use sea_orm::IdenStatic; // `post::Column::Title.as_str()` — a column name the compiler checks
use serde_json::Value;
use std::sync::{Arc, OnceLock};

/// The group whose members manage accounts (and see them in the data panel).
const ADMIN_GROUP: &str = "admin";

/// The username to print for a request, put in the **response** extensions by a handler that has
/// already resolved one. That's the trick that makes the cheap variant work: the log line is written
/// *after* `next.run(req)`, so anything the handler learned on the way through is available by then.
///
/// It is a *response* extension rather than a request one because the handler is where identity
/// becomes known — an API key isn't verified until the handler checks it, which is precisely why
/// a library-level layer could never do this for you.
#[derive(Clone)]
struct Actor(String);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `model::setup()` is the shared demo schema (posts, authors, tags), seeded, on a pinned
    // single-connection in-memory SQLite — see its docs for why the pool is pinned.
    let db = model::setup().await?;
    auth::migrate(&db).await?;
    auth::make_admin(&db, ADMIN_GROUP, "admin", "password").await?;

    // **The audit sink, registered on both write paths.** One `Arc`, handed to `Auth::on_write` and
    // `Engine::on_write`, so a password change and a post edit land in the same place in the same
    // shape — which is the point of `WriteEvent::source` naming the emitter.
    //
    // The `OnceLock` is the chicken and the egg: the observer wants to name the actor, and naming
    // the actor means calling `Auth::identify`, and `Auth` is being built with the observer in it.
    // An app persisting audit rows hits exactly this and solves it exactly this way.
    let audit = Arc::new(AuditLog::default());

    let auth = Auth::new(db.clone(), Lockout::default())
        .secure_cookies(false)
        .profile_managers([ADMIN_GROUP])
        // The library renders login/profile as *fragments*; without these two the app gets the bare
        // default document and `auth`'s Bootstrap-classed validation errors show up as unstyled text.
        .login_shell(|form, _req| page("Log in", None, form))
        .profile_shell(|frag, who, _req| wide_page("Profile", Some(who), frag))
        .on_write(audit.clone())
        // API keys on /profile: minting and revoking one are `auth` writes, so they reach the same
        // audit sink; `/api/whoami` below accepts them.
        .api_keys(ApiKeys::new("audit_"))
        // A login whose database lookup failed still answers "Invalid username or password"; this is
        // where the real cause goes.
        .on_error(Arc::new(ErrorLog));
    audit.attach(auth.clone());

    // Something ordinary to edit, so there are CRUD writes to audit. Any logged-in user may read and
    // write; the gate is checked per request, and a refused write emits no event because it never
    // happened.
    let mut author = MetaModel::new(model::author::Entity);
    author.label_column(model::author::Column::Name.as_str());
    let mut post = MetaModel::new(model::post::Entity);
    post.relation("author").label = Some("Author".into());
    // A timestamp an operator can read, in their own zone.
    post.field(model::post::Column::PublishedAt.as_str()).datetime();
    let gate = Arc::new(UserReadWrite::new(&auth));
    let mut crud = Crud::new(db);
    crud.register(author, gate.clone());
    crud.register(post, gate.clone());
    crud.register(MetaModel::new(model::publisher::Entity), gate); // `post.publisher`'s target
    // `auth`'s own tables, for the admin group only (reads included), configured by the library
    // (docs/AUTH.md §5j). An operator's edit to an account is a CRUD write like any other, so it
    // reaches the same audit sink.
    let admins = Arc::new(GroupReadWrite::new(&auth, [ADMIN_GROUP]));
    crud.register(auth::user::meta_model(&auth), admins.clone());
    crud.register(auth::group::meta_model(), admins.clone());
    crud.register(auth::api_key::meta_model(), admins.clone());
    crud.register(auth::lockout::username_meta_model(), admins.clone());
    crud.register(auth::lockout::ip_meta_model(), admins.clone());
    let mut engine = crud.into_engine();
    engine.csrf(auth.csrf());
    engine.on_write(audit.clone());
    let engine = Arc::new(engine);

    let state = AppState { auth: auth.clone(), engine, audit: audit.clone(), accounts: admins };
    let app = Router::new()
        .route("/", get(public))
        .route("/private", get(private))
        .route("/data", get(|| async { Redirect::to("/data/post") }))
        .route("/data/{entity}", get(panel_show).post(panel_save))
        .route("/api/whoami", get(whoami))
        .route("/api/posts/{id}/title", axum::routing::put(set_title))
        .with_state(state.clone())
        .merge(auth.routes()); // /login, /logout, /profile

    // The layer order that matters. `Router::layer` **wraps**, so the layer added *last* is outermost
    // and runs *first* — which means the request log has to be added **before** `resolve_real_ip` in
    // order to run **inside** it and see the address. Get this backwards and every line reads `-`.
    let name_everyone = std::env::var("NAME_EVERY_REQUEST").is_ok_and(|v| v == "1");
    let app = if name_everyone {
        app.layer(axum::middleware::from_fn_with_state(state, access_log_identify))
    } else {
        app.layer(axum::middleware::from_fn(access_log))
    };
    let trust_proxy = std::env::var("TRUST_PROXY").is_ok_and(|v| v == "1");
    let app = app.layer(axum::middleware::from_fn_with_state(
        TrustProxy(trust_proxy),
        resolve_real_ip, // OUTERMOST — mandatory; `auth`'s login routes 500 without it
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    println!("audit demo on http://127.0.0.1:3000/   (log in as admin / password)");
    println!("edit something at /data/post, or change your password or create an API key at /profile, and watch the audit lines");
    println!(
        "naming: {}",
        if name_everyone {
            "every request with a session — one Auth::identify per request, including /login and /profile"
        } else {
            "this app's own routes (/ and /private), which name themselves for free; the library's \
             routes (/login, /profile, /logout) log `-` — set NAME_EVERY_REQUEST=1 to name those too"
        }
    );
    println!("{:<15} {:<6} {:<4} {:<12} status ms", "address", "user", "verb", "path");
    // `into_make_service_with_connect_info` is what gives `resolve_real_ip` a socket peer to fall back
    // on. Without it, a request carrying no usable forwarded header is refused with a 500 that says so.
    axum::serve(listener, app.into_make_service_with_connect_info::<std::net::SocketAddr>()).await?;
    Ok(())
}

// ─────────────────────────────── the audit trail ───────────────────────────────

/// The whole audit sink: print one line per **committed** write. Swap the `println!` for an insert
/// into your own table and this is a real audit log.
///
/// What the library hands you and why each piece is there:
///
/// - **`source`** — which surface wrote (`"autocrud"` for the admin panel, `"auth-profile"` /
///   `"auth-admin"` for `auth`'s own pages). One sink normally takes all of them plus the app's own
///   events, so this is what tells them apart.
/// - **`before` / `after`** — the row either side of the change, secrets already redacted by the
///   emitter. `before` is `None` on a create, `after` is `None` on a delete.
/// - **`actor`** — the username, on `auth`'s own events (it authenticated the caller itself).
/// - **`headers`** — otherwise resolve the actor from these. `crud` deliberately does *not* name
///   one for you: an app may authenticate by session, by API key, or by a service account, and
///   only it knows which.
/// - **`client_ip`** — already resolved by `resolve_real_ip`, so this line's address is the same one
///   the request log printed and the lockout counted.
///
/// `on_write` is `async` and runs **in the request**, after the commit and before the response. Keep
/// it short: a slow sink is slow writes. An app doing real work here (a remote log, an expensive
/// insert) should hand the event to a channel and return.
#[derive(Default)]
struct AuditLog {
    /// Set once, after `Auth` is built — see the chicken-and-egg note at the call site.
    auth: OnceLock<Auth>,
}

impl AuditLog {
    fn attach(&self, auth: Auth) {
        let _ = self.auth.set(auth);
    }
}

#[async_trait::async_trait]
impl WriteObserver for AuditLog {
    async fn on_write(&self, ev: &WriteEvent<'_>) {
        // `auth`'s events name their actor. A self-service password change has to: it rotates the
        // session before this runs, so its cookie identifies nobody. Otherwise resolving the actor
        // is the app's job, from the headers; `-` is a write with no session at all (a seeder, or
        // a route authenticating some other way).
        let who = match (ev.actor, self.auth.get()) {
            (Some(actor), _) => actor.to_string(),
            (None, Some(auth)) => match auth.identify(ev.headers).await {
                Some(id) => id.username,
                None => "-".to_string(),
            },
            (None, None) => "-".to_string(),
        };
        let key = ev.key.clone().unwrap_or_else(|| "*".into()); // `*` = a bulk delete: no single row
        println!(
            "audit  {:<12} {:<6} {}#{key:<6} {who}@{}  {}",
            ev.source,
            format!("{:?}", ev.op).to_lowercase(),
            ev.entity,
            ev.client_ip,
            changes(ev),
        );
    }
}

/// One stderr line per error the crate kept from the caller. The visitor saw an ordinary `401`; an
/// operator watching only the request log would see a run of failed logins and suspect the users.
struct ErrorLog;

#[async_trait::async_trait]
impl ErrorObserver for ErrorLog {
    async fn on_error(&self, ev: &ErrorEvent<'_>) {
        eprintln!("error  {:<12} {} from {}: {}", ev.source, ev.during, ev.client_ip, ev.error);
    }
}

/// What actually changed, as `field: before → after`. An update usually touches one column out of
/// twenty, and a line that prints all twenty is a line nobody reads. (A real audit **row** would
/// store the whole `before`/`after` JSON and compute this at display time — a diff is cheap to
/// recompute and impossible to un-discard.)
fn changes(ev: &WriteEvent<'_>) -> String {
    let (before, after) = (ev.before.as_ref(), ev.after.as_ref());
    let (Some(Value::Object(b)), Some(Value::Object(a))) = (before, after) else {
        // One side is absent. On a create or a delete that is the whole row, and the operation says
        // which. `auth`'s own events are the third shape: an update whose `after` is a summary of
        // what happened ("password_changed") rather than a row, because the row is mostly secrets.
        return match (ev.op, before, after) {
            (Operation::Delete, _, _) => match ev.before_rows {
                [one] => format!("removed {}", one_line(one)),
                rows => format!("removed {} rows", rows.len()),
            },
            (Operation::Create, None, Some(v)) => format!("created {}", one_line(v)),
            (_, None, Some(v)) => one_line(v),
            _ => String::new(),
        };
    };
    let diff: Vec<String> = a
        .iter()
        .filter(|(k, v)| b.get(*k) != Some(*v))
        .map(|(k, v)| format!("{k}: {} → {}", scalar(b.get(k)), scalar(Some(v))))
        .collect();
    match diff.is_empty() {
        true => "(no visible change)".into(), // e.g. only a redacted column moved
        false => diff.join(", "),
    }
}

fn one_line(row: &Value) -> String {
    clip(&row.to_string(), 72)
}

fn scalar(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "∅".into(),
        Some(Value::String(s)) => format!("\"{}\"", clip(s, 24)),
        Some(other) => other.to_string(),
    }
}

/// Truncate to `n` **characters** — not bytes. Row data is arbitrary text, and slicing it by byte
/// index panics the moment a column holds an em dash or an accent. (Asked how this was found: a
/// seeded post whose body contains "—".)
fn clip(s: &str, n: usize) -> String {
    match s.char_indices().nth(n) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

// ─────────────────────────── the CRUD panel being audited ───────────────────────────

/// Two handlers, as every `crud` surface has: this one renders.
async fn panel_show(
    State(app): State<AppState>,
    Path(entity): Path<String>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let Some(who) = app.auth.identify(&headers).await else {
        return Redirect::to(app.auth.login_path()).into_response();
    };
    let mut state = ViewState::from_uri(&uri);
    state.entity = Some(entity);
    let mut res = match panel(&app, &who).render_for(&headers, &state).await {
        Ok(body) => Html(wide_page("Data", Some(&who), &body)).into_response(),
        Err(e) => e.into_response(),
    };
    res.extensions_mut().insert(Actor(who.username));
    res
}

/// …and this one writes, which is what produces the audit lines.
async fn panel_save(
    State(app): State<AppState>,
    Path(entity): Path<String>,
    headers: HeaderMap,
    uri: Uri,
    RealIp(ip): RealIp,
    body: Bytes,
) -> Response {
    let Some(who) = app.auth.identify(&headers).await else {
        return Redirect::to(app.auth.login_path()).into_response();
    };
    let mut state = ViewState::from_uri(&uri);
    state.entity = Some(entity);
    let ui = panel(&app, &who);
    let mut res = match ui.submit(&headers, ip, &body, &state).await {
        Ok(Outcome::Done(to)) => Redirect::to(&to).into_response(),
        Ok(Outcome::Invalid(state)) => match ui.render_for(&headers, &state).await {
            Ok(body) => {
                (StatusCode::UNPROCESSABLE_ENTITY, Html(wide_page("Data", Some(&who), &body))).into_response()
            }
            Err(e) => e.into_response(),
        },
        Err(e) => e.into_response(),
    };
    // Variant 1 again: this handler knew who was calling, so the request log gets the name for free.
    res.extensions_mut().insert(Actor(who.username));
    res
}

/// The data panel, for this caller: the accounts section only when its gate admits them (anyone else
/// would get 403 reading it).
fn panel<'a>(app: &'a AppState, who: &Identity) -> Admin<'a> {
    let mut admin = Admin::new(&app.engine).title("Data").base("/data").table(Table::new(&app.engine, "post")).table(Table::new(&app.engine, "author"));
    if app.accounts.admits(who) {
        // The id opens the account's credentials page (password reset, 2FA off): the link comes
        // with `auth::user::meta_model`.
        admin = admin
            .separator()
            .group("Accounts")
            .table(Table::new(&app.engine, "auth_user").title("Users"))
            .table(Table::new(&app.engine, "auth_group").title("Groups"))
            // Minted on /profile, where the raw value can be shown once.
            .table(Table::new(&app.engine, "auth_api_key").title("API keys").create(false))
            // Deleting a row is the unlock.
            .table(Table::new(&app.engine, "auth_username_lockout").title("Locked accounts").create(false).edit(false))
            .table(Table::new(&app.engine, "auth_ip_lockout").title("Locked addresses").create(false).edit(false));
    }
    admin
}

/// **One page wrapper for every page in this example**, the library's own included — see
/// `login_shell` / `profile_shell` at the call site. The navbar is the one way around the app: its
/// pages on the left, the account (Profile, Log out) under the user's name on the right.
///
/// Bootstrap is loaded here, by the app, because that is the only place it can be: the library
/// contributes *fragments* and never a document. Its fragments carry Bootstrap class names, so
/// without this `<link>` they still render and still work — as unstyled HTML, which is the trap this
/// example fell into: `auth`'s validation errors are `<div class="alert alert-danger">`, and with no
/// stylesheet a wrong-password message is plain black text in the middle of the form, easy to
/// mistake for body copy. Style the shell, or your users won't see the errors.
fn shell(title: &str, who: Option<&Identity>, body: &str) -> String {
    let (left, right) = match who {
        Some(w) => (
            r#"<a class="nav-link" href="/data/post">Data</a><a class="nav-link" href="/private">Private</a>"#
                .to_string(),
            // A `<details>` disclosure rather than a Bootstrap dropdown, so it needs no JavaScript.
            format!(
                r#"<details class="user-menu">
<summary class="link-body-emphasis fw-medium" title="Your account">{} <span aria-hidden="true">&#9662;</span></summary>
<div class="position-absolute end-0 mt-1 py-1 bg-body border rounded shadow-sm">
<a class="dropdown-item px-3 py-1" href="/profile">Profile</a>
<a class="dropdown-item px-3 py-1" href="/logout">Log out</a>
</div></details>"#,
                esc_str(&w.username)
            ),
        ),
        None => (String::new(), r#"<a class="nav-link" href="/login">Log in</a>"#.to_string()),
    };
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{title} — audit demo</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
<style>{CSS}</style>
<style>details.user-menu{{position:relative}}details.user-menu>summary{{cursor:pointer;list-style:none}}
details.user-menu>summary::-webkit-details-marker{{display:none}}details.user-menu>div{{min-width:9rem;z-index:1050}}</style></head>
<body class="bg-body-tertiary">
<nav class="navbar bg-body border-bottom px-3 gap-3">
<div class="d-flex align-items-center gap-3"><a class="navbar-brand" href="/">audit demo</a>{left}</div>
<div class="d-flex align-items-center gap-3 ms-auto">{right}</div></nav>
<main class="container-fluid py-3">{body}</main>
</body></html>"#
    )
}

/// A page of prose: a narrow column under a title.
fn page(title: &str, who: Option<&Identity>, body: &str) -> String {
    shell(
        title,
        who,
        &format!(r#"<div class="mx-auto" style="max-width:52rem"><h1 class="h4 mb-3">{title}</h1>{body}</div>"#),
    )
}

/// A page at full width: the data panel, and the library's profile (it brings its own heading and a
/// grid of cards).
fn wide_page(title: &str, who: Option<&Identity>, body: &str) -> String {
    shell(title, who, body)
}

// ─────────────────────────── the log line: variant 1, free ───────────────────────────

/// One line per request: address, user, method, target, status, latency.
///
/// This is the whole of it — copy it, then change what you print. Things worth changing that the
/// library could not have chosen for you:
///
/// - **`println!` → `tracing::info!`** with these as fields, if the app has a subscriber (most do).
///   That buys structured output in journald and, more importantly, a **level**: a high-volume
///   endpoint you can turn down is the main thing a hardcoded `eprintln!` can't give you.
/// - **`uri().path()` → `path_and_query()`** where the query *is* the request. A DDNS or webhook
///   endpoint logged without its query says almost nothing.
/// - **The User-Agent**, when you care which client is misbehaving.
///
/// `RealIp` is taken as an extractor, so a missing [`resolve_real_ip`] layer is a `500` naming it
/// rather than a log full of `-`. Read `req.extensions().get::<RealIp>()` instead if you'd rather
/// degrade than fail — an app shouldn't necessarily fall over because a log field is unavailable.
async fn access_log(RealIp(ip): RealIp, req: Request, next: Next) -> Response {
    let started = std::time::Instant::now();
    let method = req.method().to_string();
    let target = req.uri().path().to_string();

    let res = next.run(req).await;

    // Whatever the handler decided to tell us about itself. Anonymous routes — and any request
    // rejected *before* reaching a handler — leave it unset and print `-`, which is honest.
    let who = res.extensions().get::<Actor>().map(|a| a.0.as_str()).unwrap_or("-");
    println!(
        "{ip:<15} {who:<6} {method:<4} {target:<12} {} {}ms",
        res.status().as_u16(),
        started.elapsed().as_millis()
    );
    res
}

// ────────────────────── the log line: variant 2, a lookup per request ──────────────────────

/// The same line, but the **middleware** resolves the user instead of waiting for a handler to
/// volunteer one — so `/login`, `/profile` and every other library-owned route get named too.
///
/// The cost is exactly one [`Auth::identify`] per request: a session lookup, a user lookup and a group
/// query, on requests that never needed an identity. For an operator console at a handful of requests
/// per second that is nothing; for a public API at thousands it is a real bill, which is why the
/// library refuses to make the choice for you.
///
/// Note what it still cannot name: a caller authenticating with an **API key**. That credential
/// isn't checked until the handler checks it, so identity doesn't exist yet out here — and a request
/// that *fails* authentication, the one most worth naming, never produces a name at all. For those,
/// variant 1 plus a line from the handler is not a workaround, it is the better answer.
async fn access_log_identify(
    State(app): State<AppState>,
    RealIp(ip): RealIp,
    req: Request,
    next: Next,
) -> Response {
    let started = std::time::Instant::now();
    let method = req.method().to_string();
    let target = req.uri().path().to_string();
    let who = match app.auth.identify(req.headers()).await {
        Some(id) => id.username,
        None => "-".to_string(),
    };

    let res = next.run(req).await;

    println!(
        "{ip:<15} {who:<6} {method:<4} {target:<12} {} {}ms",
        res.status().as_u16(),
        started.elapsed().as_millis()
    );
    res
}

// ─────────────────────────────────── the demo app ───────────────────────────────────

#[derive(Clone)]
struct AppState {
    auth: Auth,
    engine: Arc<Engine>,
    /// The audit sink, for the app's own writes (`set_title`) — the same one `Auth` and `Crud` report to.
    audit: Arc<AuditLog>,
    /// The accounts tables' gate: it decides who may read them, so it also decides who sees them.
    accounts: Arc<GroupReadWrite>,
}

/// The app's own landing page, and the first thing you see after logging in — so this is where the
/// mechanism has to be visible. It resolves the caller because the page greets them, and hands that
/// name to the log rather than letting the log go and find it again.
async fn public(State(app): State<AppState>, req: Request) -> Response {
    let who = app.auth.identify(req.headers()).await;
    let body = Html(page(
        "audit demo",
        who.as_ref(),
        &format!(
            r#"<p>{}</p>
<p>Watch the terminal — two records, one address:</p>
<ul>
  <li>a <b>request log</b> line per request, and an <b>audit</b> line per committed write. Edit
      something at <a href="/data/post">/data/post</a>, or change your password or create an API key
      at <a href="/profile">/profile</a>, to produce one.</li>
  <li><code>/api/whoami</code> takes that key (<code>curl -H "Authorization: Bearer audit_…"</code>):
      its handler verifies it, so its log line names you and the key.</li>
  <li><b>this page</b> and <a href="/private">/private</a> are <i>ours</i> — their log lines name you
      once you are logged in, at no extra cost: the handler already knew.</li>
  <li><a href="/profile">/profile</a>, <a href="/login">/login</a> and <a href="/logout">/logout</a>
      are the <i>library's</i> — no handler of ours is in them to volunteer a name, so they log
      <code>-</code>. Restart with <code>NAME_EVERY_REQUEST=1</code> to name those too, at one
      session lookup per request.</li>
</ul>
"#,
            match &who {
                Some(id) => {
                    format!("Signed in as <b>{}</b> — this request's log line says so.", id.username)
                }
                None => "Not signed in, so this request's log line names nobody.".to_string(),
            }
        ),
    ));
    let mut res = (StatusCode::OK, body).into_response();
    if let Some(id) = who {
        res.extensions_mut().insert(Actor(id.username));
    }
    res
}

/// `GET /api/whoami` — a machine endpoint taking an **API key** (mint one on `/profile`). The key is
/// verified here, not in a layer, so this is where the caller becomes known — and where it is handed to
/// the request log, exactly as [`private`] does for a session. The name says which key: a request made
/// with a key is its owner's request, and the key is what an operator revokes if it was not them.
///
/// A rejected key names nobody (`-`) and counts against the caller's address on the same lockout
/// counter as `/login`.
async fn whoami(State(app): State<AppState>, RealIp(ip): RealIp, headers: HeaderMap) -> Response {
    let token = auth::bearer_token(&headers).unwrap_or_default();
    match app.auth.identify_key(token, ip).await {
        Ok(k) => {
            let mut res = format!("ok: {} (key {} \"{}\")\n", k.identity.username, k.key_prefix, k.key_name)
                .into_response();
            res.extensions_mut().insert(Actor(format!("{}/key#{}", k.identity.username, k.key_id)));
            res
        }
        Err(KeyError::Invalid) => (StatusCode::UNAUTHORIZED, "send a valid API key\n").into_response(),
        Err(KeyError::Locked(retry)) => (
            StatusCode::TOO_MANY_REQUESTS,
            [(axum::http::header::RETRY_AFTER, retry.to_string())],
            "too many failed attempts\n",
        )
            .into_response(),
        Err(KeyError::Internal) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// `PUT /api/posts/{id}/title` — the app's **own write**, authenticated by an API key, and reported to
/// the same audit sink as the panel's and `auth`'s writes. `Engine::update` is ungated (the gate guards
/// the UI's write path), so this handler authorizes the caller itself: here any valid key, as the
/// panel's gate admits any signed-in user. And since `Engine::update` fires no event, the handler
/// builds one: `source` names this surface, and `actor` is the key's owner, whom `auth.identify`
/// would not find in these headers.
async fn set_title(
    State(app): State<AppState>,
    RealIp(ip): RealIp,
    Path(id): Path<String>,
    headers: HeaderMap,
    title: String,
) -> Response {
    let token = auth::bearer_token(&headers).unwrap_or_default();
    let caller = match app.auth.identify_key(token, ip).await {
        Ok(k) => k,
        Err(KeyError::Locked(_)) => return StatusCode::TOO_MANY_REQUESTS.into_response(),
        Err(_) => return (StatusCode::UNAUTHORIZED, "send a valid API key\n").into_response(),
    };
    let Ok(before) = app.engine.get("post", &id).await else {
        return (StatusCode::NOT_FOUND, "no such post\n").into_response();
    };
    let body = serde_json::json!({ model::post::Column::Title.as_str(): title.trim() });
    let after = match app.engine.update("post", &id, &body).await {
        Ok(row) => row,
        Err(e) => return e.into_response(),
    };
    let ev = WriteEvent::new("api", Operation::Update, "post", &headers, ip)
        .key(id)
        .before(before)
        .after(after)
        .actor(&caller.identity.username);
    app.audit.on_write(&ev).await;
    let mut res = "ok\n".into_response();
    res.extensions_mut().insert(Actor(format!("{}/key#{}", caller.identity.username, caller.key_id)));
    res
}

/// Login-gated, and the worked example of variant 1: it already resolved an identity to decide whether
/// to serve the page, so it hands that name to the log by returning an [`Actor`] alongside the body.
/// **No second lookup** — the point of putting it on the response rather than asking for it up front.
async fn private(State(app): State<AppState>, req: Request) -> Response {
    let Some(who) = app.auth.identify(req.headers()).await else {
        return Redirect::to("/login").into_response();
    };
    let body = Html(page(
        &format!("hello {}", who.username),
        Some(&who),
        "<p>The log line for this request names you, because this handler resolved an identity \
         anyway and handed it to the log on the way out.</p>",
    ));
    // The whole mechanism: attach the name, and the layer outside picks it up on the way out.
    let mut res = (StatusCode::OK, body).into_response();
    res.extensions_mut().insert(Actor(who.username));
    res
}
