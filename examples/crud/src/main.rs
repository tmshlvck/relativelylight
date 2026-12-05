//! crud example — the server-rendered UI, ungated.
//!
//! One page per entity (`/{slug}`), the **standalone `Form`** on the app's own pages
//! (`/post/new`, `/post/{id}/edit`), a row's own page behind View (`/post/{id}`), a table *about one value* at `/author/{id}/posts`,
//! a table pinned to a *set* of values at `/queue`, date-range filters on `/event`, money columns
//! (`NUMERIC`, exact) on `/product`, CSV export, posts labelled by their author's name (`label_sql`) on `/tag`,
//! and a create/edit `<dialog>` that opens from the URL. No JavaScript framework, no JSON API: the
//! scripts are `crud::JS` (dialogs, the relation picker) and `time::JS` — a post's `author` and `tag` have more rows
//! than `picker_threshold` (50), so the form shows the selection and edits it in a dialog served by
//! `/_rl/pick`. Delete six authors and `author` is a plain `<select>` again. Beside each relation is
//! a "+": the author you need doesn't exist yet, so create it in a dialog over the half-filled post
//! and come back with it chosen.
//!
//! **A choice that depends on another field**: a post's publishing house must be one its author
//! works with (`author_publisher`, N:M). `/post/new` creates the post without one and lands on its
//! edit page, which offers only the author's houses (`Form::choices`) — create in two steps,
//! because the second choice depends on the first.
//!
//! The shape to copy is the **two handlers per surface** at the bottom of this file: a `get` that
//! renders a fragment into the app's shell, and a `post` that hands the body to the library and
//! redirects. `examples/adminpanel` is the gated counterpart.
//!
//! Try:  open http://127.0.0.1:3000/   ·   /post/new   ·   /author/1/posts   ·   /queue   ·   Export CSV
//!
//! `/dashboard` is the other half of the story (see docs/APP.md): a page of the app's own, built
//! from the same engine — counts read straight off `Engine::list`, and a read-only `Table` embedded
//! as a panel rather than an admin.

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::Router;
use model::{author, event, post, product, profile, publisher, tag, user};
use relativelylight::authz::{Decision, Open, Operation};
use relativelylight::crud::{
    Engine, Error, Result as CrudResult, Crud, MetaModel, esc, parse_decimal, truncate, FmtCtx, Form, Outcome,
    Picker, Table, ViewState, CSS, JS,
};
use relativelylight::middleware::RealIp;
use relativelylight::time::{picker, Tz};
use relativelylight::validate;
use sea_orm::IdenStatic; // `post::Column::Title.as_str()` — a column name the compiler checks
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Template)]
#[template(path = "shell.html")]
struct Shell {
    title: String,
    entities: Vec<String>,
    current: String,
    body: String,
    css: &'static str,
    /// `crud::JS` on every page: the dialogs become real modals (Esc closes) and the relation
    /// dialogs (picker, "+ New", linked rows) work.
    js: &'static str,
    /// The navbar timezone picker (`time::picker`), and `time::JS`, which sets the zone cookie from
    /// it (and from the browser's own zone on a first visit).
    tz_picker: String,
    tz_js: &'static str,
    /// Wrap the body in a card. The table pages want it; a `Form` renders its own card, and two
    /// nested ones look like a mistake.
    boxed: bool,
}

struct App {
    engine: Arc<Engine>,
    entities: Vec<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let db = model::setup().await?;

    let mut author_mm = MetaModel::new(author::Entity);
    let user_mm = MetaModel::new(user::Entity);
    let profile_mm = MetaModel::new(profile::Entity);
    let mut post_mm = MetaModel::new(post::Entity);
    let mut tag_mm = MetaModel::new(tag::Entity);
    post_mm.relate(&tag_mm);
    tag_mm.relate(&post_mm);
    // Per relation: "+ New" is on app-wide (below), but a whole post is too much to write from a
    // tag's form, so a tag's `post` field offers only existing posts. (Its labels still link.)
    tag_mm.relation("post").picker_create(false);
    // Tags come alphabetically wherever they are listed with no sort asked for: a post's tag
    // multi-select, the picker, the tag table, its filter menus and exports.
    tag_mm.default_sort(tag::Column::Name.as_str());
    // Authors work with publishing houses, N:M through `author_publisher`. Declared on both sides:
    // an author's form edits its houses, and a house's `author` is what `filter[author]=3` on the
    // publisher table goes through — the filter the post's edit page narrows its house by.
    let mut publisher_mm = MetaModel::new(publisher::Entity);
    author_mm.relate(&publisher_mm);
    publisher_mm.relate(&author_mm);
    author_mm.relation("publisher").label = Some("Publishing houses".into());
    publisher_mm.relation("author").label = Some("Authors".into());

    // Label authors "Name, Country". Declared in SQL, so a post's `author` column sorts by it
    // (?sort=author) and the search box finds posts by it ("Czech"). `{self}` is the author's table.
    author_mm.label_sql("{self}.name || ', ' || {self}.country");

    // Label posts "Title — Author": the author is another table, so the label is SQL the database
    // computes beside each post (`{self}` is the post's table). A tag's posts read "Engines — Ada";
    // a tag's `post` field offers them by it, and the tag table sorts and searches by it (a tag found
    // by its posts' author). It costs no query: it is read in the same `SELECT` as the posts.
    post_mm.label_sql(
        "{self}.title || coalesce(' — ' || (SELECT a.name FROM author a WHERE a.id = {self}.author_id), '')",
    );

    // Per-field presentation config (labels / help text / create defaults).
    post_mm.field(post::Column::Title.as_str()).label = Some("Title".into());
    post_mm.field(post::Column::Title.as_str()).description =
        Some("The post headline (required).".into());
    post_mm.field(post::Column::Body.as_str()).description = Some("Full text of the post.".into());
    // **Per-field widget overrides.** The default input is derived from the column type; these pick a
    // different one where the type alone can't know better. Cells are unaffected — a table row is no
    // place for a slider.
    post_mm.field(post::Column::Body.as_str()).textarea(8); // prose wants more than a one-line input
    // **Display formatters**, declared once on the model: every table of posts shows them, and so do
    // its View dialog and a post opened from a tag's link (the linked-row dialog). The output is HTML
    // inserted verbatim, so every value goes through `esc`: an unescaped one is a stored XSS.
    //
    // The title links to the post's own edit page. `target="_top"`, so that from the linked-row
    // dialog (an iframe) it takes the whole window; "→", so it reads as leaving the page, unlike a
    // relation's label, which opens a dialog. A plain `<a href>`: a new tab and no-script work.
    let to_edit = |cx: &FmtCtx| {
        format!(r#"<a href="/post/{}/edit" target="_top">{}</a> →"#, esc(&cx.row()["id"]), esc(cx.value()))
    };
    post_mm.field(post::Column::Title.as_str()).format_cell(to_edit).format_view(to_edit);
    // The listing shows the start of the body (whole in the tooltip); View and the post's own page
    // show all of it.
    post_mm.field(post::Column::Body.as_str()).format_cell(truncate(60));
    // A post has a page of this app's own (`post_page` below, its own template): every table's View
    // opens it instead of the built-in dialog, and a post's link from a tag goes there without the
    // script.
    post_mm.view_path("/post/{id}");
    // A row can say something no column does, on every table of posts: the admin's and the
    // dashboard's.
    post_mm.row_class(|cx| match cx.row()["status"].as_str() {
        Some("draft") => Some("table-warning".into()),
        Some("archived") => Some("text-body-secondary".into()),
        _ => None,
    });
    post_mm.field(post::Column::Views.as_str()).default = Some(serde_json::json!(0));
    post_mm.field(post::Column::Views.as_str()).range(0.0, 500.0, 1.0);
    post_mm.field(post::Column::Views.as_str()).description =
        Some("View counter — defaults to 0 on create.".into());
    // A **closed set of values**, with nothing declared here: `status` is a `DeriveActiveEnum` with
    // `db_type = "Enum"` (see `post::Status`), so its variants are introspected — on SQLite as on
    // Postgres — and anything else is a validation error instead of a stored typo.
    post_mm.field(post::Column::Status.as_str()).description =
        Some("Editorial state — a closed set.".into());
    // Shown as a **radio group** rather than the default dropdown: four choices worth seeing at once.
    post_mm.field(post::Column::Status.as_str()).radio();
    // **Shown by label, stored by value**: the enum's `Display` (`DeriveDisplay`), so `review` reads
    // "In review" in the form, the cells, the filter and its chip — and stays `review` in the
    // database, the URL and the CSV.
    post_mm.field(post::Column::Status.as_str()).options_from_display::<post::Status>();
    post_mm.field(post::Column::Published.as_str()).label = Some("Published".into());
    post_mm.field(post::Column::Published.as_str()).default = Some(serde_json::json!(true));
    // An int column holding **Unix seconds** → a datetime picker in the form and a readable cell in
    // the table, storage staying integer UTC. Both are rendered **server-side** in the caller's zone;
    // this example sets no timezone cookie, so that zone is UTC (see `examples/time`).
    post_mm.field(post::Column::PublishedAt.as_str()).datetime();
    post_mm.field(post::Column::PublishedAt.as_str()).label = Some("Published at".into());
    post_mm.field(post::Column::PublishedAt.as_str()).description =
        Some("When it went live.".into());
    post_mm.relation("author").label = Some("Author".into());
    post_mm.relation("tag").label = Some("Tags".into());
    post_mm.relation("publisher").label = Some("Publishing house".into());

    // Demo validators from `relativelylight::validate` — typed predicates wired via the
    // `validate_str` / `validate_int` sugar (see docs/DATAINPUT.md). The same predicates are callable
    // from a hand-written endpoint; here they plug into the auto-CRUD write path, and a failure comes
    // back in the dialog beside the field that caused it.
    post_mm.field(post::Column::Title.as_str()).validate_str(validate::all_of(vec![
        Box::new(validate::non_empty),
        Box::new(validate::length(1, 80)),
    ]));
    // A view count is never negative.
    post_mm.field(post::Column::Views.as_str()).validate_int(validate::int_min(0));

    // A normalizer (on_write transform) + a validator on the author: trim the name, require a
    // 2-letter ISO country code.
    author_mm.field(author::Column::Name.as_str()).on_write_str(validate::normalize::trim);
    author_mm.field(author::Column::Name.as_str()).validate_str(validate::non_empty);
    author_mm.field(author::Column::Country.as_str()).description =
        Some("ISO 3166-1 alpha-2 country code, e.g. \"US\".".into());
    author_mm.field(author::Column::Country.as_str()).validate_str(validate::length(2, 2));
    // `email`/`url` widgets: the browser's own check plus the right mobile keyboard. That check is a
    // convenience, not the control — the validator beside each one is what actually runs.
    author_mm.field(author::Column::Email.as_str()).email();
    author_mm
        .field(author::Column::Email.as_str())
        .validate_str(validate::optional(Box::new(validate::email)));
    author_mm.field(author::Column::Homepage.as_str()).url();
    author_mm
        .field(author::Column::Homepage.as_str())
        .validate_str(validate::optional(Box::new(validate::url)));

    // "+ New" on a post's author asks for what a new author needs on the spot; the rest waits
    // for the author's own form.
    author_mm.picker_create_fields([author::Column::Name.as_str(), author::Column::Country.as_str()]);

    // A cross-field row validator → the dialog's banner rather than one field's message.
    post_mm.validate_row(|fields| {
        let get = |k: &str| fields.get(k).and_then(|v| v.as_str()).unwrap_or("");
        let mut errs = relativelylight::crud::ValidationErrors::new();
        if !get("title").is_empty() && get("title") == get("body") {
            errs.general("Title and body must differ.");
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    });

    // The timezone demo's table: one name, one integer-UTC timestamp. `.datetime()` is the whole
    // configuration — the cell, the form input and the CSV cell are then rendered in the caller's
    // zone, server-side (see docs/TIME.md).
    let mut event_mm = MetaModel::new(event::Entity);
    event_mm.field(event::Column::Name.as_str()).label = Some("Event".into());
    event_mm.field(event::Column::HappensAt.as_str()).label = Some("Happens at".into());
    event_mm.field(event::Column::HappensAt.as_str()).description =
        Some("Type a wall-clock time in the selected zone; it is stored as integer UTC seconds.".into());
    event_mm.field(event::Column::HappensAt.as_str()).datetime();
    // A calendar date beside it: a native `DATE`, a date input, and the same day in every zone.
    event_mm.field(event::Column::RsvpBy.as_str()).label = Some("RSVP by".into());
    event_mm.field(event::Column::RsvpBy.as_str()).description =
        Some("A calendar date: it reads the same whichever zone is selected.".into());

    // The money demo: `NUMERIC` columns, exact from the form to the database and back. Nothing to
    // configure — a `Decimal` field is a decimal input, a decimal filter and a decimal CSV cell. A
    // formatter is handed the decimal's text (`"12.5"`), and reads it with `parse_decimal` to show
    // it with its cents (SQLite keeps `12.50` as `12.5`; PostgreSQL keeps the scale) — exactly, as
    // the column holds no more than two places.
    let mut product_mm = MetaModel::new(product::Entity);
    product_mm.field(product::Column::Price.as_str()).label = Some("Price (EUR)".into());
    product_mm.field(product::Column::Price.as_str()).format_cell(|cx| {
        match cx.value().as_str().and_then(parse_decimal) {
            Some(d) => format!("€&nbsp;{d:.2}"),
            None => esc(cx.value()),
        }
    });
    product_mm.field(product::Column::WeightKg.as_str()).label = Some("Weight (kg)".into());

    // Ungated demo: every model takes the `Open` gate (no auth). See `adminpanel` for a gated app.
    let mut crud = Crud::new(db);
    crud.register(author_mm, Open);
    crud.register(post_mm, Open);
    crud.register(publisher_mm, Open);
    crud.register(user_mm, Open);
    crud.register(profile_mm, Open);
    crud.register(tag_mm, Open);
    crud.register(event_mm, Open);
    crud.register(product_mm, Open);
    // A database checks the SQL of a label only when it runs it: run each once now, so a broken one
    // stops the startup with the model's name instead of failing the first page that shows it.
    crud.check().await?;
    let mut engine = crud.into_engine();
    // Where the relation picker is served (the `/_rl/pick` route below). Without it a relation past
    // `picker_threshold` stays a `<select>` of every row.
    engine.picker_path("/_rl/pick");
    // And "+ New" for every relation field the operator may create the target of: a new author or
    // tag made in a dialog over the half-filled post form, and chosen in it when saved. Below a
    // `<select>`, or in the picker's dialog for a large relation. The `/_rl/pick` route answers
    // `POST` for it (`pick_write` below).
    engine.picker_create(true);
    // And each relation's label is a link: a post's author opens that author in a dialog over the
    // table, with Edit, and closing it is back where you were. Without the script (or in a new
    // tab) the link goes to the row's own page where the model names one (a post's,
    // `post_mm.view_path` above), else to the dialog's page.
    engine.picker_view(true);

    let engine = Arc::new(engine);
    let entities = engine.tables();
    let app = Arc::new(App { engine, entities: entities.clone() });

    let router = Router::new()
        .route("/", get(home))
        .route("/dashboard", get(dashboard))
        // Two handlers per surface: render on GET, hand the body to the library on POST.
        // The collection is the entity's own path: /post, /tag, /author. The app's other pages
        // (/dashboard, /post/new) are static and win over the parameter, so they still route.
        .route("/{slug}", get(entity_page).post(entity_write))
        .route("/post/new", get(new_post).post(save_new_post))
        .route("/post/{id}", get(post_page))
        .route("/post/{id}/edit", get(edit_post).post(save_post))
        .route("/author/{id}/posts", get(author_posts).post(author_posts_write))
        .route("/queue", get(queue).post(queue_write))
        // The relation picker's page, which the form's dialog loads in an iframe — and, for "+",
        // the target's create form, which posts back here. Plumbing, not a page: under `/_rl/`,
        // the prefix this app keeps it in (docs/APP.md → Your URL namespace).
        .route("/_rl/pick", get(pick).post(pick_write))
        .with_state(app)
        // One resolution of the caller's address for the whole app (see relativelylight::middleware).
        // Mandatory: the write handlers read `RealIp` for the audit trail.
        .layer(axum::middleware::from_fn_with_state(
            relativelylight::middleware::TrustProxy(false),
            relativelylight::middleware::resolve_real_ip,
        ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    println!("relativelylight on  http://127.0.0.1:3000/");
    println!("Standalone form     http://127.0.0.1:3000/post/new");
    println!("Pinned filter       http://127.0.0.1:3000/author/1/posts");
    println!("Pinned set          http://127.0.0.1:3000/queue   (drafts and posts in review)");
    println!("Timezones + DST     http://127.0.0.1:3000/event   (pick a zone in the navbar)");
    println!("Money (NUMERIC)     http://127.0.0.1:3000/product");
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await?;
    Ok(())
}

// ---- the per-entity table pages ----

/// This app's table configuration, in one place: both handlers below build it the same way, so the
/// links a page renders and the writes it accepts can't drift apart.
fn table<'a>(engine: &'a Engine, slug: &str) -> Table<'a> {
    let t = Table::new(engine, slug)
        .title(capitalize(slug))
        .per_page(5); // small, so the example exercises the pager (post → 9 pages)
    // Each table switches off something different. A switched-off write is refused on submit, not
    // just left undrawn — and what stays on is still up to the model's gate.
    match slug {
        // Authors go one at a time: no checkboxes, no "delete all". Every column is already in the
        // listing, so there is no View either.
        "author" => t.bulk_delete(false).detail(false).sort(author::Column::Name.as_str()),
        // Tags are added and removed, never renamed (a rename would retag every post at once), and
        // not exported. A name is unique in the database (`#[sea_orm(unique)]`): adding "rust"
        // again reopens the dialog with the name still typed and the refusal in its banner — SQLite
        // names no column, so it can't go under the field as it would on PostgreSQL.
        "tag" => t.edit(false).export(false),
        // A calendar: events are created, moved and imported (TIME.md's CSV round trip), never
        // deleted. Listed in time order, and narrowed by a from/to pair of **dates in the zone the
        // navbar picked** — "to" is inclusive, the whole of that day there.
        "event" => t
            .delete(false)
            .sort(event::Column::HappensAt.as_str())
            .range_filter(event::Column::HappensAt.as_str())
            .range_filter(event::Column::RsvpBy.as_str()),
        // A price list, cheapest first, narrowed by a price range — compared as exact decimals.
        "product" => t
            .sort(product::Column::Price.as_str())
            .range_filter(product::Column::Price.as_str()),
        // A profile comes with its user: edited here, never added. Six rows: no search, and no
        // page-size control beside the pager.
        "profile" => t.create(false).search(false).per_page_choices([]),
        // Display only, and not for export.
        "user" => t.read_only(true).export(false),
        "post" => post_table(t),
        _ => t,
    }
}

/// The post table shows the rest: a relation filter, a default sort, and a View that opens a page
/// of the app's own. (Its title link and shortened body come from the model, above.)
fn post_table(t: Table<'_>) -> Table<'_> {
    t
        // A filter on a *relation*: the toolbar gets an author picker, and choosing one narrows
        // the listing, the CSV export and "delete all matching" alike. Sorting by `author` orders
        // by the name shown in the cell rather than the foreign key.
        .filter("author")
        // A number range beside it: from/to inputs, either end optional, in the URL like the rest.
        .range_filter(post::Column::Views.as_str())
        .sort(post::Column::Title.as_str())
}

/// The page inside the picker dialog: the target's own table, with a radio or a checkbox per row.
/// A **bare** shell — no navbar, it is inside a dialog — with the stylesheet and nothing else: the
/// page that opened the dialog does the scripting.
#[derive(Template)]
#[template(path = "bare.html")]
struct Bare {
    body: String,
    css: &'static str,
}

/// A picker page (the list, a form, a row) in the bare shell, or the library's error.
fn bare(status: StatusCode, page: CrudResult<String>) -> Response {
    match page.map(|body| Bare { body, css: CSS }.render()) {
        Ok(Ok(html)) => (status, Html(html)).into_response(),
        Ok(Err(e)) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn pick(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    let state = ViewState::from_uri(&uri);
    bare(StatusCode::OK, Picker::new(&app.engine).render_for(&headers, &state).await)
}

/// The "+" dialog's create form posts here. Saved: a `303` into the same iframe, onto a page that
/// reports the new row, which the dialog's script chooses in the form underneath. Rejected: the
/// form again, with its messages.
async fn pick_write(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    RealIp(ip): RealIp,
    body: Bytes,
) -> Response {
    let state = ViewState::from_uri(&uri);
    let picker = Picker::new(&app.engine);
    match picker.submit(&headers, ip, &body, &state).await {
        Ok(Outcome::Done(to)) => Redirect::to(&to).into_response(),
        Ok(Outcome::Invalid(state)) => {
            bare(StatusCode::UNPROCESSABLE_ENTITY, picker.render_for(&headers, &state).await)
        }
        Err(e) => e.into_response(),
    }
}

async fn home() -> Redirect {
    Redirect::to("/post")
}

// ---- a page of the app's own: a dashboard (docs/APP.md §6) ----
//
// Nothing here is a library feature. The counts are `Engine::list` asked for one row — the backend
// still runs a COUNT, and `Page::total` is the answer — and the panel is an ordinary `Table` with
// its chrome turned off. The point of the example is that a custom page and the admin read the same
// model, so a status renders the same way in both.

#[derive(Template)]
#[template(path = "dashboard.html")]
struct Dashboard {
    cards: Vec<(&'static str, u64)>,
    recent: String,
}

async fn dashboard(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    // The panel below renders links — View, and the sortable headers — and they are relative, so
    // they come back *here*. A page that embedded a table and then rendered it from
    // `ViewState::default()` would drop them on the floor: the link would navigate, the URL would
    // change, and nothing on the page would move.
    let state = ViewState::from_uri(&uri);

    let count = |slug: &'static str, query: &str| {
        let engine = app.engine.clone();
        let q = ViewState::from_query(query).to_list_query(1);
        async move { engine.list(slug, &q, true).await.map(|p| p.total).unwrap_or(0) }
    };

    // A read-only `Table` is the cheapest way to get consistent cells, relation labels and
    // timezone-correct timestamps on a page that isn't an admin.
    let recent = Table::new(&app.engine, "post")
        .title("Recently published")
        .read_only(true)
        .search(false)
        .pagination(false)
        .per_page(5)
        .sort_desc(post::Column::PublishedAt.as_str())
        // A dashboard wants five columns, not twenty — `columns` picks them and orders them, and
        // is the table's own business: the admin's dialog still edits every writable field.
        .columns([
            post::Column::Title.as_str(),
            "author",
            post::Column::Status.as_str(),
            post::Column::PublishedAt.as_str(),
        ])
        // (A draft's row is marked by the model's `row_class`, as on every table of posts.)
        .render_for(&headers, &state)
        .await;

    let body = Dashboard {
        cards: vec![
            ("Posts", count("post", "").await),
            ("Published", count("post", "filter[status]=published").await),
            ("Drafts", count("post", "filter[status]=draft").await),
            ("Authors", count("author", "").await),
        ],
        recent: match recent {
            Ok(html) => html,
            Err(e) => return e.into_response(),
        },
    }
    .render();

    match body {
        Ok(body) => render(&app, "dashboard", &headers, Ok(body), false),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn entity_page(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    Path(slug): Path<String>,
) -> Response {
    let state = ViewState::from_uri(&uri);
    let table = table(&app.engine, &slug);
    // The toolbar's Export link is `?format=csv` on this same page, so the export is this handler's
    // other answer — and it exports the view on screen, filters and sort included.
    if state.csv {
        return match table.csv(&headers, &state).await {
            Ok(csv) => (
                [
                    (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
                    (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{slug}.csv\"")),
                ],
                csv,
            )
                .into_response(),
            Err(e) => e.into_response(),
        };
    }
    render(&app, &slug, &headers, table.render_for(&headers, &state).await, true)
}

async fn entity_write(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    RealIp(ip): RealIp,
    Path(slug): Path<String>,
    body: Bytes,
) -> Response {
    let state = ViewState::from_uri(&uri);
    let table = table(&app.engine, &slug);
    match table.submit(&headers, ip, &body, &state).await {
        // Relative, so it comes back to this page — the library never learns its path.
        Ok(Outcome::Done(to)) => Redirect::to(&to).into_response(),
        // Refused: re-render with the messages and the typed values in place.
        Ok(Outcome::Invalid(state)) => {
            let html = table.render_for(&headers, &state).await;
            let page = render(&app, &slug, &headers, html, true);
            (StatusCode::UNPROCESSABLE_ENTITY, page).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// One author's posts — a page that is *about* one value, so the filter is pinned rather than offered.
///
/// `fixed_filter` gives no control to change it; the table shows it as a chip so the listing can't be
/// mistaken for the whole set. It holds for the writes too: the form has no author field, a post
/// created or saved here belongs to this author, and another author's post isn't found here. Who may
/// write at all is still [`authz`](relativelylight::authz)'s business, not the table's.
fn pinned<'a>(engine: &'a Engine, author_id: &str) -> Table<'a> {
    Table::new(engine, "post")
        .title("Posts")
        .fixed_filter("author", author_id)
        .sort(post::Column::Title.as_str())
        .per_page(5)
}

async fn author_posts(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    Path(id): Path<String>,
) -> Response {
    let state = ViewState::from_uri(&uri);
    let html = pinned(&app.engine, &id).render_for(&headers, &state).await;
    render(&app, "post", &headers, html, true)
}

async fn author_posts_write(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    RealIp(ip): RealIp,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let state = ViewState::from_uri(&uri);
    let table = pinned(&app.engine, &id);
    match table.submit(&headers, ip, &body, &state).await {
        Ok(Outcome::Done(to)) => Redirect::to(&to).into_response(),
        Ok(Outcome::Invalid(state)) => {
            let html = table.render_for(&headers, &state).await;
            let page = render(&app, "post", &headers, html, true);
            (StatusCode::UNPROCESSABLE_ENTITY, page).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// The editorial queue: every post still being worked on, pinned to a **set** of statuses.
///
/// `fixed_in` is `fixed_filter` for several values. There is no control to lift it and a chip says
/// it is there; a post outside it isn't found here; and the form's `status` offers only the two
/// statuses in the set, so a post can be moved from draft to review here but not published — a
/// save with any other status is refused beside the field. In a real app the set is usually
/// computed per request (the zones this operator manages); an empty one shows no rows.
fn queue_table(engine: &Engine) -> Table<'_> {
    Table::new(engine, "post")
        .title("Editorial queue")
        .description("Drafts and posts in review. Publishing happens on /post.")
        .fixed_in(post::Column::Status.as_str(), ["draft", "review"])
        .columns([post::Column::Title.as_str(), post::Column::Status.as_str(), "author"])
        .fields([
            post::Column::Title.as_str(),
            post::Column::Status.as_str(),
            post::Column::Body.as_str(),
            post::Column::Views.as_str(), // required, so a create form must show them
            post::Column::Published.as_str(),
            "author",
        ])
        .sort(post::Column::Title.as_str())
        .per_page(10)
}

async fn queue(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    let state = ViewState::from_uri(&uri);
    let html = queue_table(&app.engine).render_for(&headers, &state).await;
    render(&app, "post", &headers, html, true)
}

async fn queue_write(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    RealIp(ip): RealIp,
    body: Bytes,
) -> Response {
    let state = ViewState::from_uri(&uri);
    let table = queue_table(&app.engine);
    match table.submit(&headers, ip, &body, &state).await {
        Ok(Outcome::Done(to)) => Redirect::to(&to).into_response(),
        Ok(Outcome::Invalid(state)) => {
            let html = table.render_for(&headers, &state).await;
            let page = render(&app, "post", &headers, html, true);
            (StatusCode::UNPROCESSABLE_ENTITY, page).into_response()
        }
        Err(e) => e.into_response(),
    }
}

// ---- the standalone form on the app's own pages (crud::Form) ----
//
// The building block the admin table is assembled from, used directly. Note what *isn't* here: no
// field list in HTML, no input types, no validation wiring, no relation lookups. The form is built
// from the model's columns, so `status` is a radio group of its four values, `published_at` gets a
// datetime picker, `author` a `<select>` and `tag` a multi-select — and a validation failure lands on
// the field that caused it.

/// A user-facing form shows a chosen subset, in a chosen order — not every writable column, which is
/// the admin's job. `views` has to be among them even though it has a default of 0: the default
/// pre-fills the *input*, so the field must be rendered for the value to be sent. Drop it and
/// rendering fails here, naming the column, instead of the save failing in the browser.
fn new_form(engine: &Engine) -> Form<'_> {
    Form::new(engine, "post")
        .title("New post")
        .description(
            "The same form the admin table opens in a dialog — on a page of your own. Step 1 of 2: \
             the publishing house is chosen next, among the author's.",
        )
        .fields([
            post::Column::Title.as_str(),
            post::Column::Body.as_str(),
            post::Column::Status.as_str(),
            post::Column::Views.as_str(),
            post::Column::Published.as_str(),
            post::Column::PublishedAt.as_str(),
            "author", // relations have no column enum: their names stay strings
            "tag",
        ])
        .submit_label("Create post")
        .cancel("/post")
        .redirect("/post/{id}/edit")
        // Pre-filled for this request, unlike a column's static `default`: a new post starts as a
        // draft, dated now (Unix seconds, shown in the caller's zone). Only a pre-fill — the
        // operator can change either, and the save is checked like any other.
        .initial(post::Column::Status.as_str(), "draft")
        .initial(post::Column::PublishedAt.as_str(), now_secs())
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn new_post(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    let state = ViewState::from_uri(&uri);
    let html = new_form(&app.engine).render_for(&headers, &state).await;
    render(&app, "post", &headers, html, false)
}

async fn save_new_post(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    RealIp(ip): RealIp,
    body: Bytes,
) -> Response {
    let state = ViewState::from_uri(&uri);
    let form = new_form(&app.engine);
    match form.submit(&headers, ip, &body, &state).await {
        Ok(Outcome::Done(to)) => Redirect::to(&to).into_response(),
        Ok(Outcome::Invalid(state)) => {
            let html = form.render_for(&headers, &state).await;
            let page = render(&app, "post", &headers, html, false);
            (StatusCode::UNPROCESSABLE_ENTITY, page).into_response()
        }
        Err(e) => e.into_response(),
    }
}

/// Step 2 of a new post, and its edit page: the **publishing house is one its author works with**.
/// The author is fixed here (shown in the description, not as an input), so `publisher` can be
/// narrowed by it: `choices("publisher", [("author", id)])` is `filter[author]=<id>` on the
/// publisher table, through the `author_publisher` link table. The `<select>` lists only those
/// houses (past `picker_threshold` the picker would open with the same filter), a house the post
/// has that the author no longer works with stays chosen and marked, and a crafted save naming
/// another house is refused under the field — both handlers build this same form.
///
/// Why two steps: the choice depends on another field, and a form is narrowed when it renders. On
/// `/post/new` the author isn't known until the operator picks one, so the house is left out there,
/// and the create lands here. Only this page narrows: the `/post` table's dialogs are the generic
/// admin and offer every house. The rule itself is the database's (a composite foreign key,
/// `examples/model`), which every surface meets — a wrong pair from a dialog is refused there.
async fn edit_form<'a>(engine: &'a Engine, id: &str) -> Form<'a> {
    let form = Form::new(engine, "post")
        .edit(id)
        .title(format!("Edit post #{id}"))
        .omit(["author"])
        .cancel("/post")
        .saved_message("Saved.");
    match author_of(engine, id).await {
        Some((author, name)) => form
            .description(format!("By {name}. The publishing house is one {name} works with."))
            .choices("publisher", [("author", author)]),
        None => form,
    }
}

/// Post `id`'s author: its id and its label. (This example is ungated; an app with gates asks
/// `Engine::decide` before reading through `Engine` itself.)
async fn author_of(engine: &Engine, id: &str) -> Option<(String, String)> {
    let post = engine.get("post", id).await.ok()?;
    let author = post.get("author").filter(|a| !a.is_null())?;
    Some((author["id"].to_string(), author["label"].as_str().unwrap_or_default().to_string()))
}

async fn edit_post(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    Path(id): Path<String>,
) -> Response {
    let state = ViewState::from_uri(&uri);
    let html = edit_form(&app.engine, &id).await.render_for(&headers, &state).await;
    render(&app, "post", &headers, html, false)
}

async fn save_post(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    uri: Uri,
    RealIp(ip): RealIp,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let state = ViewState::from_uri(&uri);
    let form = edit_form(&app.engine, &id).await;
    match form.submit(&headers, ip, &body, &state).await {
        Ok(Outcome::Done(to)) => Redirect::to(&to).into_response(),
        Ok(Outcome::Invalid(state)) => {
            let html = form.render_for(&headers, &state).await;
            let page = render(&app, "post", &headers, html, false);
            (StatusCode::UNPROCESSABLE_ENTITY, page).into_response()
        }
        Err(e) => e.into_response(),
    }
}

// ---- a row's own page: what a post's View opens (`MetaModel::view_path`) ----

/// One post, laid out by this app's template rather than the built-in dialog's label/value list.
#[derive(Template)]
#[template(path = "post.html")]
struct PostPage {
    id: String,
    title: String,
    author: String,
    tags: Vec<String>,
    published: String,
    paragraphs: Vec<String>,
}

async fn post_page(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    // `Engine` is ungated; the table asks the gate before its own dialog, so this page does too.
    // (`Open` here, so it always allows; a gated app gets 401/403.)
    let html = match app.engine.decide("post", Operation::Read, &headers).await {
        Decision::Allow => post_html(&app.engine, &id, &Tz::from_headers(&headers)).await,
        Decision::NeedsLogin => Err(Error::Unauthorized),
        Decision::Denied => Err(Error::Forbidden),
    };
    render(&app, "post", &headers, html, true)
}

async fn post_html(engine: &Engine, id: &str, tz: &Tz) -> CrudResult<String> {
    // The finished row: relations already resolved to `{id, label}`, as in the table's cells.
    let row = engine.get("post", id).await?;
    let text = |k: &str| row[k].as_str().unwrap_or_default().to_string();
    PostPage {
        id: id.to_string(),
        title: text("title"),
        author: row["author"]["label"].as_str().unwrap_or_default().to_string(),
        tags: row["tag"]
            .as_array()
            .map(|t| t.iter().filter_map(|t| t["label"].as_str().map(str::to_string)).collect())
            .unwrap_or_default(),
        published: row["published_at"].as_i64().map(|s| tz.format(s)).unwrap_or_default(),
        paragraphs: text("body").split("\n\n").map(str::to_string).collect(),
    }
    .render()
    .map_err(|e| Error::Backend(e.to_string()))
}

// ---- the shell ----

/// Wrap a rendered fragment in the app's shell — or report why it couldn't render. A misconfigured
/// table or form (unknown column, a create missing a required one) is a programming error, and the
/// message says which column; in a gated app `Unauthorized` would redirect to the login page instead.
fn render(app: &App, current: &str, headers: &HeaderMap, fragment: CrudResult<String>, boxed: bool) -> Response {
    match fragment {
        Ok(body) => {
            let page = Shell {
                title: "relativelylight".into(),
                entities: app.entities.clone(),
                current: current.into(),
                body,
                css: CSS,
                js: JS,
                tz_picker: picker(&Tz::from_headers(headers)),
                tz_js: relativelylight::time::JS,
                boxed,
            }
            .render();
            match page {
                Ok(html) => Html(html).into_response(),
                Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
            }
        }
        Err(e) => e.into_response(),
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}
