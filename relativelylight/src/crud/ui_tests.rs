//! Tests for the rendered UI — `Table`, `Form`, `Admin`.
//!
//! These drive a **hand-written `Accessor`** rather than a database: everything the UI decides, it
//! decides from the typed columns, so a mock entity pins the behaviour exactly and the suite stays
//! instant. (`list_tests` covers what only a real database can show, and `gate_tests` the negative
//! authorization cases.) What's covered here:
//!
//! - the render-time checks that turn a *silently broken screen* into an error naming the column: an
//!   unknown field, a read-only one, a create that omits a required column, an unsortable sort key, a
//!   filter on a column that doesn't exist, a widget that can't render its column;
//! - that each `Column` shape renders the right cell and the right form input, in the caller's
//!   timezone where that applies;
//! - **escaping**, on every path where a value reaches the page (server rendering makes it this
//!   crate's problem);
//! - the URL as state: `?edit=7` renders the dialog, `?entity=` picks one panel, headers link to the
//!   next sort, the pager carries the view;
//! - form decoding, including the cases a browser makes unavoidable (empty vs null, an unchecked
//!   checkbox, a blank write-only field) and a crafted body naming a column the form never rendered;
//! - the write path's outcomes: a redirect that lands on the row, and a rejection that comes back with
//!   the messages *and* the operator's input.

use super::fmt::{esc, esc_str, truncate, Fmt, FmtCtx, RowClass};
use super::ui::{Admin, Form, Mode, Outcome, Picker, RelationField, Table, ViewState};
use crate::authz::{Authz, Caller, Decision, Open, Operation};
use crate::crud::{
    Accessor, Cardinality, Column, Engine, EntityMeta, Error, FieldDisplay, ListQuery, LogicalType, Page,
    Result, RowItem, ValidationErrors,
};
use async_trait::async_trait;
use http::HeaderMap;
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

// ---------- fixtures ----------

fn field(name: &str, required: bool, read_only: bool, default: Option<Value>) -> Column {
    Column::Field {
        name: name.into(),
        logical_type: LogicalType::Text,
        read_only,
        write_only: false,
        create_only: false,
        nullable: !required,
        required,
        options: Vec::new(),
        option_labels: Vec::new(),
        label: None,
        description: None,
        default,
        display: None,
        sortable: true,
        format_cell: None,
        format_view: None,
    }
}

fn typed(name: &str, lt: LogicalType, nullable: bool) -> Column {
    Column::Field {
        name: name.into(),
        logical_type: lt,
        read_only: false,
        write_only: false,
        create_only: false,
        nullable,
        required: false,
        options: Vec::new(),
        option_labels: Vec::new(),
        label: None,
        description: None,
        default: None,
        display: None,
        sortable: true,
        format_cell: None,
        format_view: None,
    }
}

fn with_display(name: &str, lt: LogicalType, options: Vec<String>, d: Option<FieldDisplay>) -> Column {
    Column::Field {
        name: name.into(),
        logical_type: lt,
        read_only: false,
        write_only: false,
        create_only: false,
        nullable: true,
        required: false,
        options,
        option_labels: Vec::new(),
        label: None,
        description: None,
        default: None,
        display: d,
        sortable: true,
        format_cell: None,
        format_view: None,
    }
}

/// `col` with these display formatters, as `MetaField::format_cell` / `format_view` report them.
fn formatted(mut col: Column, cell: Option<Fmt>, view: Option<Fmt>) -> Column {
    if let Column::Field { format_cell, format_view, .. } = &mut col {
        (*format_cell, *format_view) = (cell, view);
    }
    col
}

/// What a write reached the backend as — so a test can assert on the decoded body, and a gate test can
/// assert nothing arrived at all.
#[derive(Default)]
struct Log {
    writes: Mutex<Vec<(String, Value)>>,
}

impl Log {
    fn record(&self, what: &str, body: &Value) {
        self.writes.lock().unwrap().push((what.to_string(), body.clone()));
    }
    fn last(&self) -> (String, Value) {
        self.writes.lock().unwrap().last().cloned().expect("a write reached the backend")
    }
    fn count(&self) -> usize {
        self.writes.lock().unwrap().len()
    }
}

struct Mock {
    slug: String,
    cols: Vec<Column>,
    rows: Vec<Value>,
    /// A column name whose write is always refused, to exercise the `422` path.
    reject: Option<String>,
    log: Arc<Log>,
    /// What the "model" says about the entity as a whole (`MetaModel::view_path`, `row_class`…).
    meta: EntityMeta,
}

impl Mock {
    fn new(slug: &str, cols: Vec<Column>) -> Self {
        Self {
            slug: slug.into(),
            cols,
            rows: Vec::new(),
            reject: None,
            log: Arc::default(),
            meta: EntityMeta::default(),
        }
    }
    fn meta(mut self, meta: EntityMeta) -> Self {
        self.meta = meta;
        self
    }
    fn rows(mut self, rows: Vec<Value>) -> Self {
        self.rows = rows;
        self
    }
    fn rejecting(mut self, field: &str) -> Self {
        self.reject = Some(field.into());
        self
    }
}

#[async_trait]
impl Accessor for Mock {
    fn slug(&self) -> &str {
        &self.slug
    }
    fn pk(&self) -> String {
        "id".into()
    }
    fn columns(&self) -> Vec<Column> {
        self.cols.clone()
    }
    fn meta(&self) -> EntityMeta {
        self.meta.clone()
    }
    /// Honours `pk_in`, `per_page` and `all` — what the UI leans on (an exact id lookup for a
    /// filter's label, the cap that decides whether a relation can be listed at all, and the uncapped
    /// listing a to-many needs). Search, filters and sort are a real backend's job and `list_tests`
    /// covers them there.
    async fn list(&self, q: &ListQuery, terse: bool) -> Result<Page> {
        let key = |r: &Value| match r.get("id") {
            Some(Value::String(s)) => s.clone(),
            Some(other) => other.to_string(),
            None => String::new(),
        };
        let matching: Vec<&Value> = self
            .rows
            .iter()
            .filter(|r| q.pk_in.is_empty() || q.pk_in.contains(&key(r)))
            .collect();
        let per_page = if q.per_page == 0 { 30 } else { q.per_page };
        let data = matching
            .iter()
            .take(if q.all { usize::MAX } else { per_page as usize })
            .map(|r| {
                let id = r.get("id").cloned().unwrap_or(Value::Null);
                let label = crate::crud::engine::default_label(r);
                RowItem::new(id, label, (!terse).then(|| (*r).clone()))
            })
            .collect::<Vec<_>>();
        Ok(Page::new(matching.len() as u64, q.page.max(1), per_page, data))
    }
    async fn get(&self, pk: &str) -> Result<Option<Value>> {
        let key = |v: &Value| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        Ok(self.rows.iter().find(|r| r.get("id").map(key) == Some(pk.to_string())).cloned())
    }
    async fn create(&self, body: &Value) -> Result<Value> {
        if let Some(bad) = &self.reject {
            let mut errs = ValidationErrors::new();
            errs.field(bad, "not allowed");
            errs.general("the row as a whole is wrong");
            return Err(Error::Validation(errs));
        }
        self.log.record("create", body);
        let mut row = body.clone();
        row["id"] = json!(99);
        Ok(row)
    }
    async fn update(&self, pk: &str, body: &Value) -> Result<Option<Value>> {
        if let Some(bad) = &self.reject {
            let mut errs = ValidationErrors::new();
            errs.field(bad, "not allowed");
            return Err(Error::Validation(errs));
        }
        self.log.record("update", body);
        let mut row = body.clone();
        row["id"] = json!(pk);
        Ok(Some(row))
    }
    async fn delete(&self, pk: &str) -> Result<Option<Value>> {
        self.log.record("delete", &json!(pk));
        Ok(Some(json!({ "id": pk })))
    }
    async fn delete_many(&self, q: &ListQuery) -> Result<Vec<Value>> {
        self.log.record("delete_many", &json!({ "ids": q.pk_in, "eq": q.eq, "all": q.all }));
        // One row per id, so a caller reading `before_rows` sees what a real backend would return.
        Ok(q.pk_in.iter().map(|id| json!({ "id": id })).collect())
    }
}

/// The `post` entity used by most tests: one of every interesting shape.
fn post_columns() -> Vec<Column> {
    vec![
        field("id", false, true, None),                             // read-only PK
        field("title", true, false, None),                          // required, no default
        field("slug", true, false, Some(json!("x"))),               // required *with* a default
        field("body", false, false, None),                          // optional
        field("created_at", false, true, None),                     // read-only (hook-stamped)
        typed("views", LogicalType::Int, false),
        typed("published", LogicalType::Bool, false),
        with_display("published_at", LogicalType::Int, vec![], Some(FieldDisplay::DateTime)),
        Column::Field {
            name: "status".into(),
            logical_type: LogicalType::Enum,
            read_only: false,
            write_only: false,
            create_only: false,
            nullable: true,
            required: false,
            options: vec!["draft".into(), "published".into()],
            option_labels: Vec::new(),
            label: None,
            description: None,
            default: None,
            display: None,
            sortable: true,
            format_cell: None,
            format_view: None,
        },
        Column::Field {
            name: "secret".into(),
            logical_type: LogicalType::Text,
            read_only: false,
            write_only: true,
            create_only: false,
            nullable: true,
            required: false,
            options: Vec::new(),
            option_labels: Vec::new(),
            label: None,
            description: None,
            default: None,
            display: None,
            sortable: false,
            format_cell: None,
            format_view: None,
        },
        Column::Field {
            name: "pin".into(),
            logical_type: LogicalType::Text,
            read_only: false,
            write_only: false,
            create_only: true, // set by a create, never by an edit
            nullable: true,
            required: false,
            options: Vec::new(),
            option_labels: Vec::new(),
            label: None,
            description: None,
            default: None,
            display: None,
            sortable: true,
            format_cell: None,
            format_view: None,
        },
        Column::Relation {
            name: "author".into(),
            target: "author".into(),
            cardinality: Cardinality::ToOne,
            fk_column: Some("author_id".into()),
            read_only: false,
            required: false,
            label: Some("Author".into()),
            description: None,
            sortable: true,
            picker_view: None,
            picker_create: None,
            picker_threshold: None,
        },
        Column::Relation {
            name: "tag".into(),
            target: "tag".into(),
            cardinality: Cardinality::ToMany,
            fk_column: None,
            read_only: false,
            required: false,
            label: Some("Tags".into()),
            description: None,
            sortable: false,
            picker_view: None,
            picker_create: None,
            picker_threshold: None,
        },
    ]
}

fn post_rows() -> Vec<Value> {
    vec![json!({
        "id": 7,
        "title": "First post",
        "slug": "first",
        "body": "hello",
        "created_at": "yesterday",
        "views": 12,
        "published": true,
        "published_at": 1_733_050_800i64,     // 2024-12-01 11:00 UTC
        "status": "draft",
        "author": { "id": 3, "label": "Ada" },
        "tag": [{ "id": 1, "label": "rust" }, { "id": 2, "label": "web" }],
    })]
}

/// A gate that always answers the same thing.
struct Always(Decision);

#[async_trait]
impl Authz for Always {
    async fn authorize(&self, _op: Operation, _: &Caller<'_>) -> Decision {
        self.0
    }
}

/// A gate that allows reads and refuses writes — the `editor` case.
struct ReadOnlyGate;

#[async_trait]
impl Authz for ReadOnlyGate {
    async fn authorize(&self, op: Operation, _: &Caller<'_>) -> Decision {
        if op.is_write() {
            Decision::Denied
        } else {
            Decision::Allow
        }
    }
}

/// An engine with `post` (rows and relations), plus the two relation targets it points at.
fn engine_with(gate: Arc<dyn Authz>) -> (Engine, Arc<Log>) {
    engine_of(post_columns(), gate)
}

/// [`engine_with`]'s entities, with `post`'s columns as given.
fn engine_of(post_cols: Vec<Column>, gate: Arc<dyn Authz>) -> (Engine, Arc<Log>) {
    engine_full(post_cols, gate, EntityMeta::default())
}

/// [`engine`], with `post`'s model saying `meta` about the entity.
fn engine_meta(meta: EntityMeta) -> Engine {
    engine_full(post_columns(), Arc::new(Open), meta).0
}

fn engine_full(post_cols: Vec<Column>, gate: Arc<dyn Authz>, meta: EntityMeta) -> (Engine, Arc<Log>) {
    let post = Mock::new("post", post_cols).rows(post_rows()).meta(meta);
    let log = post.log.clone();
    let mut e = Engine::new();
    e.add(Arc::new(post), gate);
    e.add(
        Arc::new(
            Mock::new("author", vec![field("id", false, true, None), field("name", true, false, None)])
                .rows(vec![json!({"id": 3, "name": "Ada"}), json!({"id": 4, "name": "Grace"})]),
        ),
        Arc::new(Open),
    );
    e.add(
        Arc::new(
            Mock::new("tag", vec![field("id", false, true, None), field("name", true, false, None)])
                .rows(vec![json!({"id": 1, "name": "rust"}), json!({"id": 2, "name": "web"})]),
        ),
        Arc::new(Open),
    );
    // A second entity with an `author` relation, so a shared filter has somewhere to follow *to*.
    e.add(
        Arc::new(
            Mock::new(
                "note",
                vec![
                    field("id", false, true, None),
                    field("body", true, false, None),
                    Column::Relation {
                        name: "author".into(),
                        target: "author".into(),
                        cardinality: Cardinality::ToOne,
                        fk_column: Some("author_id".into()),
                        read_only: false,
                        required: false,
                        label: Some("Author".into()),
                        description: None,
                        sortable: true,
                        picker_view: None,
                        picker_create: None,
                        picker_threshold: None,
                    },
                ],
            )
            .rows(vec![json!({"id": 1, "body": "a note", "author": {"id": 3, "label": "Ada"}})]),
        ),
        Arc::new(Open),
    );
    (e, log)
}

fn engine() -> (Engine, Arc<Log>) {
    engine_with(Arc::new(Open))
}

fn no_headers() -> HeaderMap {
    HeaderMap::new()
}

fn zone(name: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(http::header::COOKIE, format!("rl_tz={name}").parse().unwrap());
    h
}

fn list() -> ViewState {
    ViewState::default()
}

async fn render(table: &Table<'_>, state: &ViewState) -> String {
    table.render_for(&no_headers(), state).await.expect("renders")
}

// ---------- render-time checks: a broken screen is an error, naming the column ----------

#[tokio::test]
async fn a_misspelled_field_name_is_an_error_naming_the_known_columns() {
    let (e, _) = engine();
    let err = Form::new(&e, "post")
        .fields(["title", "ttile"])
        .render_for(&no_headers(), &list())
        .await
        .expect_err("a typo must not render");
    let msg = err.to_string();
    assert!(msg.contains("no column 'ttile'"), "{msg}");
    assert!(msg.contains("known columns:") && msg.contains("title"), "{msg}");
}

#[tokio::test]
async fn a_read_only_column_cannot_be_put_in_a_form() {
    let (e, _) = engine();
    let err = Form::new(&e, "post")
        .fields(["title", "created_at"])
        .render_for(&no_headers(), &list())
        .await
        .expect_err("read-only is not writable");
    assert!(err.to_string().contains("'created_at' is read-only"), "{err}");
}

#[tokio::test]
async fn creating_without_a_required_column_is_refused_before_it_can_fail() {
    let (e, _) = engine();
    let err = Form::new(&e, "post")
        .fields(["body"])
        .render_for(&no_headers(), &list())
        .await
        .expect_err("title and slug are required");
    let msg = err.to_string();
    assert!(msg.contains("title") && msg.contains("slug"), "{msg}");
    assert!(msg.contains("pre-fills the input"), "explains why a default doesn't excuse it: {msg}");
}

#[tokio::test]
async fn editing_may_omit_a_required_column_because_the_row_already_has_one() {
    let (e, _) = engine();
    Form::new(&e, "post")
        .edit("7")
        .fields(["body"])
        .render_for(&no_headers(), &list())
        .await
        .expect("an edit needs only what it shows");
}

#[tokio::test]
async fn a_widget_that_cannot_render_its_column_is_refused_by_name() {
    for (display, expected) in [
        (FieldDisplay::Radio, "there is nothing to list"),
        (FieldDisplay::Range { min: 0.0, max: 1.0, step: 0.1 }, "needs a numeric column"),
        (FieldDisplay::Textarea { rows: 2 }, "needs a text column"),
        (FieldDisplay::DateTime, "integer column"),
    ] {
        let mut e = Engine::new();
        let cols = vec![field("id", false, true, None), with_display("n", LogicalType::Uuid, vec![], Some(display))];
        e.add(Arc::new(Mock::new("thing", cols)), Arc::new(Open));
        let err = Table::new(&e, "thing")
            .render_for(&no_headers(), &list())
            .await
            .expect_err("a widget that can't fit must not render");
        let msg = err.to_string();
        assert!(msg.contains("field 'n'") && msg.contains(expected), "{msg}");
    }
}

#[tokio::test]
async fn a_table_refuses_a_default_sort_the_backend_would_reject() {
    let (e, _) = engine();
    let err = Table::new(&e, "post")
        .sort("nope")
        .render_for(&no_headers(), &list())
        .await
        .expect_err("unknown sort key");
    assert!(err.to_string().contains("cannot sort by 'nope'"), "{err}");

    let err = Table::new(&e, "post")
        .sort("tag") // a to-many has many labels per row, so there is no ordering to give
        .render_for(&no_headers(), &list())
        .await
        .expect_err("unsortable column");
    assert!(err.to_string().contains("'tag' is not sortable"), "{err}");
}

#[tokio::test]
async fn a_filter_on_a_column_that_does_not_exist_is_refused_but_a_shared_one_is_skipped() {
    let (e, _) = engine();
    let err = Table::new(&e, "post")
        .filter("zone")
        .render_for(&no_headers(), &list())
        .await
        .expect_err("a control that filtered nothing would look like it worked");
    assert!(err.to_string().contains("cannot filter by 'zone'"), "{err}");

    // An Admin-wide filter is offered to every table; the ones without the column skip it silently,
    // which is the whole point of the shape.
    let html = Admin::new(&e)
        .filter("author")
        .table(Table::new(&e, "post"))
        .table(Table::new(&e, "tag"))
        .render_for(&no_headers(), &ViewState::from_query("entity=tag"))
        .await
        .expect("tag has no author column, and that is fine");
    assert!(!html.contains("filter[author]"), "no control where there is no column");
}

#[tokio::test]
async fn an_admin_filter_no_listed_entity_has_is_an_error() {
    let (e, _) = engine();
    let err = Admin::new(&e)
        .filter("zone")
        .table(Table::new(&e, "post"))
        .render_for(&no_headers(), &list())
        .await
        .expect_err("every table would drop it, so the panel would render no control at all");
    assert!(err.to_string().contains("no listed entity"), "{err}");
}

#[tokio::test]
async fn an_unregistered_entity_is_an_error() {
    let (e, _) = engine();
    assert!(Table::new(&e, "ghost").render_for(&no_headers(), &list()).await.is_err());
    assert!(Form::new(&e, "ghost").render_for(&no_headers(), &list()).await.is_err());
}

// ---------- cells: one `match` per column shape ----------

#[tokio::test]
async fn each_column_shape_renders_its_own_cell() {
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post"), &list()).await;
    assert!(html.contains("First post"), "a text cell is its value");
    assert!(html.contains(r#"<span class="badge text-bg-success">Yes</span>"#), "a bool is a badge");
    assert!(html.contains("Ada"), "a to-one relation shows the label the backend resolved");
    assert!(
        html.contains(r#"<span class="badge text-bg-secondary">rust</span>"#),
        "a to-many is badges: {html}"
    );
    assert!(html.contains("2024-12-01 11:00"), "an int-seconds datetime column is readable");
}

#[tokio::test]
async fn a_bool_cell_distinguishes_false_from_unset() {
    let cols = vec![field("id", false, true, None), typed("flag", LogicalType::Bool, true)];
    let mut e = Engine::new();
    e.add(
        Arc::new(Mock::new("thing", cols).rows(vec![
            json!({"id": 1, "flag": true}),
            json!({"id": 2, "flag": false}),
            json!({"id": 3, "flag": null}),
        ])),
        Arc::new(Open),
    );
    let html = render(&Table::new(&e, "thing"), &list()).await;
    assert!(html.contains(">Yes<") && html.contains(">No<"), "{html}");
    assert!(html.contains("—"), "null is neither yes nor no: {html}");
}

#[tokio::test]
async fn a_datetime_cell_and_input_follow_the_callers_zone() {
    let (e, _) = engine();
    let html = Table::new(&e, "post")
        .render_for(&zone("Asia/Tokyo"), &ViewState::from_query("edit=7"))
        .await
        .expect("renders");
    assert!(html.contains("2024-12-01 20:00"), "the cell is in the caller's zone: {html}");
    assert!(html.contains(r#"value="2024-12-01T20:00""#), "and so is the form input");
    assert!(html.contains("Times are Asia/Tokyo."), "the form says which zone it means");
}

#[tokio::test]
async fn a_format_closure_replaces_the_cell_and_escaping_is_its_job() {
    let link = Fmt::new(|cx: &FmtCtx| {
        format!(r#"<a href="/post/{}">{}</a>"#, esc(&cx.row()["id"]), esc(cx.value()))
    });
    let mut cols = post_columns();
    cols[1] = formatted(cols[1].clone(), Some(link), None);
    let (e, _) = engine_of(cols, Arc::new(Open));
    let html = render(&Table::new(&e, "post"), &list()).await;
    assert!(html.contains(r#"<a href="/post/7">First post</a>"#), "{html}");
    // Display only: the edit form is filled with the stored value.
    let form = render(&Table::new(&e, "post"), &ViewState::from_query("edit=7")).await;
    assert!(form.contains(r#"value="First post""#), "{form}");
}

#[tokio::test]
async fn a_formatter_sees_the_request_and_escaping_holds_at_its_boundary() {
    // The viewer's zone reaches the closure through the headers; a value it escapes stays text.
    let fmt = Fmt::new(|cx: &FmtCtx| {
        let zone = crate::time::Tz::from_headers(cx.headers());
        format!("<i>{}</i> in {}", esc(cx.value()), esc_str(zone.name()))
    });
    let cols = vec![
        field("id", false, true, None),
        formatted(field("body", true, false, None), Some(fmt.clone()), Some(fmt)),
    ];
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("thing", cols).rows(vec![json!({"id": 1, "body": NASTY})])), Arc::new(Open));
    let html = Table::new(&e, "thing")
        .render_for(&zone("Asia/Tokyo"), &ViewState::from_query("show=1"))
        .await
        .unwrap();
    let escaped = "<i>&lt;script&gt;alert(1)&lt;/script&gt;</i> in Asia/Tokyo";
    assert_eq!(html.matches(escaped).count(), 2, "the cell and the View dialog: {html}");
    assert!(!html.contains("<script>"), "{html}");
}

// ---------- escaping: server-rendering makes this ours ----------

const NASTY: &str = "<script>alert(1)</script>";

#[tokio::test]
async fn nothing_that_reaches_the_page_can_carry_markup() {
    let mut cols = post_columns();
    // A label and an option set an app controls, and row data a user controls.
    cols.push(with_display("mood", LogicalType::Text, vec![NASTY.to_string()], None));
    let rows = vec![json!({
        "id": NASTY,
        "title": NASTY,
        "author": { "id": NASTY, "label": NASTY },
        "tag": [{ "id": 1, "label": NASTY }],
        "mood": NASTY,
    })];
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("post", cols).rows(rows)), Arc::new(Open));
    e.add(Arc::new(Mock::new("author", vec![field("id", false, true, None)]).rows(vec![json!({"id": NASTY})])), Arc::new(Open));
    e.add(Arc::new(Mock::new("tag", vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));

    // Twice: the author as a `<select>`, then as the id input with the current label beside it.
    for picker in [20, 0] {
        e.picker_threshold(picker);
        let table = Table::new(&e, "post").title(NASTY).description(NASTY).filter("mood");
        for state in [
            ViewState::from_query(&format!("q={NASTY}&filter[mood]={NASTY}")),
            ViewState::from_query("edit=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
        ] {
            let html = table.render_for(&no_headers(), &state).await.expect("renders");
            assert!(
                !html.contains("<script>"),
                "unescaped markup reached the page from {:?}:\n{html}",
                state.mode
            );
            assert!(
                html.contains("&#60;script") || html.contains("&lt;script"),
                "…and it should still be *shown*, escaped: {html}"
            );
        }
    }
}

#[tokio::test]
async fn a_row_error_message_is_escaped_too() {
    // Validation messages can quote user input, so they are on the same footing as a cell.
    let post = Mock::new("post", post_columns()).rejecting("title");
    let mut e = Engine::new();
    e.add(Arc::new(post), Arc::new(Open));
    e.add(Arc::new(Mock::new("author", vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));
    e.add(Arc::new(Mock::new("tag", vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));
    let table = Table::new(&e, "post");
    let body = format!("_op=create&title={NASTY}&slug=s");
    let Outcome::Invalid(state) = table.submit(&no_headers(), IP, body.as_bytes(), &list()).await.unwrap()
    else {
        panic!("the mock rejects every write");
    };
    let html = table.render_for(&no_headers(), &state).await.expect("re-renders");
    assert!(!html.contains("<script>"), "{html}");
}

// ---------- the URL is the state ----------

#[tokio::test]
async fn the_dialog_is_opened_by_the_url_and_carries_the_rows_values() {
    let (e, _) = engine();
    let table = Table::new(&e, "post");

    let plain = render(&table, &list()).await;
    assert!(!plain.contains("<dialog"), "no dialog unless the URL asks for one");

    let editing = render(&table, &ViewState::from_query("edit=7")).await;
    assert!(editing.contains("<dialog open"), "?edit=7 renders it server-side");
    assert!(editing.contains(r#"value="First post""#), "with the row's values in the inputs");
    assert!(editing.contains(r#"name="_op" value="update""#));
    assert!(editing.contains(r#"name="_id" value="7""#));

    let creating = render(&table, &ViewState::from_query("new=1")).await;
    assert!(creating.contains(r#"name="_op" value="create""#));
    assert!(creating.contains(r#"value="x""#), "a column default pre-fills the input");
    assert!(!creating.contains(r#"value="First post""#), "and no row's values leak into a create");
}

#[tokio::test]
async fn a_sortable_header_links_to_the_next_sort_and_says_which_way_it_is_going() {
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post"), &ViewState::from_query("sort=title")).await;
    assert!(html.contains(r#"aria-sort="ascending""#), "{html}");
    assert!(html.contains("▲"), "the mark a sighted user reads");
    assert!(html.contains("sort=title%3Adesc"), "clicking again reverses it");
    assert!(html.contains("title=\"Add as a secondary sort key\""), "multi-key is discoverable");
    // A to-many is not sortable, so its header is text, not a link.
    let head = html.split("Tags").next().unwrap();
    assert!(!head.ends_with("<a "), "{html}");
}

#[tokio::test]
async fn the_pager_carries_the_view_and_disappears_when_there_is_one_page() {
    let rows: Vec<Value> = (1..=95).map(|i| json!({"id": i, "title": format!("row {i}")})).collect();
    let cols = vec![field("id", false, true, None), field("title", true, false, None)];
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("thing", cols).rows(rows)), Arc::new(Open));

    let html = Table::new(&e, "thing")
        .per_page(10)
        .render_for(&no_headers(), &ViewState::from_query("q=row&page=3"))
        .await
        .unwrap();
    assert!(html.contains("Page 3 / 10") && html.contains("Total: 95"), "{html}");
    let link = html.split(">4</a>").next().unwrap().rsplit("href=\"").next().unwrap();
    assert!(link.contains("q=row") && link.contains("page=4"), "a page link keeps the search: {link}");
    let jump = html.split("»</a>").next().unwrap().rsplit("href=\"").next().unwrap();
    assert!(jump.contains("page=4"), "» steps by a tenth of the table: {jump}");

    let one_page = Table::new(&e, "thing").per_page(100).render_for(&no_headers(), &list()).await.unwrap();
    assert!(!one_page.contains("<ul class=\"pagination"), "nothing to page through");
    assert!(one_page.contains("Total: 95"), "but the count is still worth having");
}

#[tokio::test]
async fn a_filtered_view_says_so_and_offers_a_way_out() {
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post").filter("status"), &ViewState::from_query("filter[status]=draft")).await;
    assert!(html.contains(r#"<option value="*">status: all</option>"#), "a way back to everything");
    assert!(html.contains("<strong>draft</strong>"), "the chip that stops 'where did my rows go': {html}");
    assert!(html.contains("Clear status filter"), "and a way to remove it");
    assert!(html.contains(r#"value="draft" selected"#), "the control shows the active value");
}

#[tokio::test]
async fn choosing_all_clears_the_filter_rather_than_asking_for_the_orphans() {
    // `filter[author]=` means "rows with no author", so the toolbar's "all" cannot submit an empty
    // value: it did, and choosing it filtered a table down to nothing.
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post").filter("author"), &list()).await;
    assert!(html.contains(r#"<option value="*">Author: all</option>"#), "{html}");

    let all = ViewState::from_query("filter[author]=*");
    assert!(all.filters.is_empty(), "`*` is no filter at all");
    assert!(all.to_list_query(30).eq.is_empty(), "so nothing reaches the query");
    assert!(!all.to_query().contains("filter"), "and it doesn't linger in the URL");

    // The documented meaning of an empty value is untouched.
    let orphans = ViewState::from_query("filter[author]=");
    assert_eq!(orphans.to_list_query(30).eq, vec![("author".to_string(), String::new())]);
}

#[tokio::test]
async fn a_filter_is_a_menu_of_every_value_however_large_its_target() {
    // Never a typed-id box past `picker_threshold`: empty, in the same GET form as the search, it
    // would post `filter[author]=` ("rows with no author") with every search. A declared filter is
    // the app's choice, so it lists everything; one too long to use is the app's to fix.
    let rows: Vec<Value> = (1..=50).map(|i| json!({"id": i, "name": format!("author {i}")})).collect();
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("post", post_columns()).rows(post_rows())), Arc::new(Open));
    e.add(
        Arc::new(
            Mock::new("author", vec![field("id", false, true, None), field("name", true, false, None)])
                .rows(rows),
        ),
        Arc::new(Open),
    );
    e.add(Arc::new(Mock::new("tag", vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));

    e.picker_threshold(20);
    let table = Table::new(&e, "post").filter("author");
    let html = render(&table, &ViewState::from_query("filter[author]=42")).await;
    assert!(html.contains(r#"<option value="*">Author: all</option>"#), "{html}");
    assert!(html.contains(r#"<option value="42" selected>author 42</option>"#), "{html}");
    assert!(html.contains(r#"<option value="50">author 50</option>"#), "every value, past the cap: {html}");
    assert!(!html.contains(r#"<input type="text" class="form-control form-control-sm" style="width:11rem""#),
            "no typed-id box: {html}");
    assert!(html.contains("<strong>author 42</strong>"), "the chip resolves its label: {html}");

    // Unfiltered, the menu says "all" — so searching posts `*`, never the empty "rows with none".
    let html = render(&table, &ViewState::from_query("q=rust")).await;
    assert!(!html.contains(" selected>author"), "{html}");

    // A value the target doesn't have (a stale link) is still the one shown, not a silent "all".
    let html = render(&table, &ViewState::from_query("filter[author]=999")).await;
    assert!(html.contains(r#"<option value="999" selected>"#), "{html}");
}

#[tokio::test]
async fn a_pinned_filter_is_shown_but_not_offered_and_cannot_be_cleared() {
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post").fixed_filter("status", "draft"), &list()).await;
    assert!(html.contains("<strong>draft</strong>"), "{html}");
    assert!(!html.contains("Clear status filter"), "it isn't this table's to clear");
    assert!(!html.contains(r#"name="filter[status]""#), "and there is no control for it");
}

// ---------- Admin ----------

#[tokio::test]
async fn a_refused_write_under_a_path_re_renders_the_same_entity() {
    // The table writes without the entity (the path has it); the state it hands back for the
    // re-render gets it again, or the panel would show its first entity with the messages lost.
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("tag", vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));
    e.add(Arc::new(Mock::new("post", post_columns()).rejecting("title")), Arc::new(Open));
    e.add(Arc::new(Mock::new("author", vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));
    let admin = Admin::new(&e).base("/admin").table(Table::new(&e, "tag")).table(Table::new(&e, "post"));
    let state = ViewState { entity: Some("post".into()), ..Default::default() };
    let Outcome::Invalid(back) =
        admin.submit(&no_headers(), IP, b"_op=create&title=x&slug=s", &state).await.unwrap()
    else {
        panic!("the mock rejects every write");
    };
    assert_eq!(back.entity.as_deref(), Some("post"));
    let html = admin.render_for(&no_headers(), &back).await.unwrap();
    assert!(html.contains("<dialog open") && !html.contains("entity="), "{html}");
}

#[tokio::test]
async fn an_admin_can_address_its_entities_by_path() {
    let (e, _) = engine();
    let admin = Admin::new(&e).base("/admin").filter("author").table(Table::new(&e, "post")).table(Table::new(&e, "note")).table(Table::new(&e, "tag"));

    // The app routes `/admin/{entity}` and tells the panel which one from the path.
    let mut state = ViewState::from_query("filter[author]=3&page=2");
    state.entity = Some("post".into());
    let html = admin.render_for(&no_headers(), &state).await.unwrap();

    assert!(html.contains(r#"href="/admin/tag""#), "a path, not a query: {html}");
    assert!(
        html.contains(r#"href="/admin/note?filter%5Bauthor%5D=3""#),
        "and what travels still travels: {html}"
    );
    assert!(html.contains(r#"class="nav-link py-1 active" href="/admin/post"#), "{html}");
    assert!(!html.contains("entity=tag"), "no query-addressed links left: {html}");

    // Everything *inside* the table stays relative, so it resolves against /admin/post — the panel
    // never needs to know where it is mounted.
    let panel = html.split("<main").nth(1).expect("the panel");
    assert!(!panel.contains("/admin/"), "the table knows nothing about the mount: {panel}");
    assert!(panel.contains(r#"href="?"#) || panel.contains(r#"href="?filter"#), "{panel}");
    assert!(panel.contains("edit=7"), "and its row links still work: {panel}");
    assert!(!panel.contains("entity="), "the path names the entity, the query doesn't: {panel}");
    assert!(panel.contains(r#"href="?filter%5Bauthor%5D=3&#38;page=2&#38;show=7""#), "{panel}");

    // A write lands back on the list without it too.
    let done = admin.submit(&no_headers(), IP, b"_op=update&_id=7&title=t&slug=s", &state).await.unwrap();
    let Outcome::Done(to) = done else { panic!("saved: {done:?}") };
    assert!(to.starts_with('?') && !to.contains("entity="), "{to}");

    // Without `base` it is one page addressed by query, as before.
    let one_page = Admin::new(&e).table(Table::new(&e, "post")).table(Table::new(&e, "tag"));
    let html = one_page.render_for(&no_headers(), &ViewState::default()).await.unwrap();
    assert!(html.contains(r#"href="?entity=tag""#), "{html}");
}

#[tokio::test]
async fn an_admin_renders_exactly_one_panel() {
    let (e, _) = engine();
    let admin = Admin::new(&e).title("Admin").group("Content").table(Table::new(&e, "post")).table(Table::new(&e, "tag")).separator().link("Out", "/logout");
    let html = admin.render_for(&no_headers(), &ViewState::from_query("entity=tag")).await.unwrap();
    assert_eq!(html.matches("<table").count(), 1, "one table, not one per registered entity");
    assert!(html.contains("entity=post"), "the others are links");
    assert!(html.contains(r#"class="nav-link py-1 active" href="?entity=tag""#), "{html}");
    assert!(html.contains("/logout"), "custom links render");
    assert!(!html.contains("First post"), "the post rows are not in the response at all");
}

#[tokio::test]
async fn a_shared_filter_follows_the_operator_only_where_it_means_something() {
    let (e, _) = engine();
    let admin = Admin::new(&e).filter("author").table(Table::new(&e, "post")).table(Table::new(&e, "note")).table(Table::new(&e, "tag"));
    let html = admin
        .render_for(&no_headers(), &ViewState::from_query("entity=post&filter[author]=3"))
        .await
        .unwrap();
    let link_to = |slug: &str, html: &str| {
        html.split(&format!(">{slug}</a>")).next().unwrap().rsplit("href=\"").next().unwrap().to_string()
    };

    // `note` has an author, so the operator keeps their zone when they go there.
    let note = link_to("note", &html);
    assert!(note.contains("entity=note") && note.contains("filter%5Bauthor%5D=3"), "{note}");

    // `tag` has none. A link that carried it would narrow nothing and name a column that isn't
    // there — which is what made the other tables' endpoints fail.
    let tag = link_to("tag", &html);
    assert!(tag.contains("entity=tag") && !tag.contains("author"), "{tag}");

    assert!(html.contains("<strong>Ada</strong>"), "and the chip names it, not its id: {html}");
    assert!(!html.contains("Clear Author filter"), "a shared filter is cleared where it was set");

    // …and landing on `tag` *with* the filter still in the URL is harmless: it is ignored, not
    // passed to a backend that would refuse the whole listing.
    let on_tag = admin
        .render_for(&no_headers(), &ViewState::from_query("entity=tag&filter[author]=3"))
        .await
        .expect("a filter this entity can't honour must not break its panel");
    assert!(on_tag.contains("rust"), "the rows are there: {on_tag}");
}

// ---------- gating ----------

#[tokio::test]
async fn a_form_refuses_rather_than_rendering_something_that_cannot_submit() {
    for (decision, expect) in
        [(Decision::NeedsLogin, "unauthorized"), (Decision::Denied, "forbidden")]
    {
        let (e, _) = engine_with(Arc::new(Always(decision)));
        let err = Form::new(&e, "post")
            .render_for(&no_headers(), &list())
            .await
            .expect_err("a form nobody may submit is not a form");
        assert_eq!(err.to_string(), expect);
    }
}

#[tokio::test]
async fn an_edit_form_is_gated_on_update_not_create() {
    struct CreateOnly;
    #[async_trait]
    impl Authz for CreateOnly {
        async fn authorize(&self, op: Operation, _: &Caller<'_>) -> Decision {
            match op {
                Operation::Update => Decision::Denied,
                _ => Decision::Allow,
            }
        }
    }
    let (e, _) = engine_with(Arc::new(CreateOnly));
    Form::new(&e, "post").render_for(&no_headers(), &list()).await.expect("create is allowed");
    let err = Form::new(&e, "post").edit("7").render_for(&no_headers(), &list()).await.unwrap_err();
    assert_eq!(err.to_string(), "forbidden", "an edit asks about Update");
}

#[tokio::test]
async fn a_reader_gets_a_table_with_no_write_controls_at_all() {
    let (e, _) = engine_with(Arc::new(ReadOnlyGate));
    let html = render(&Table::new(&e, "post"), &ViewState::from_query("edit=7")).await;
    for control in ["+ New", "Delete", "Edit", "<dialog", "_csrf", "name=\"ids\""] {
        assert!(!html.contains(control), "a reader must not be offered '{control}':\n{html}");
    }
    assert!(html.contains("First post"), "but they can still read");

    // `read_only(true)` does the same for everyone, gate or no gate.
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post").read_only(true), &list()).await;
    assert!(!html.contains("+ New"), "{html}");
}

/// Each table control, by a piece of markup only it renders.
const CONTROLS: [(&str, &str); 7] = [
    ("create", "+ New"),
    ("edit", ">Edit</a>"),
    ("delete", "name=\"_del\""),
    ("checkboxes", "name=\"ids\""),
    ("delete selected", "delete_selected"),
    ("delete all", "delete_all"),
    ("export", "Export CSV"),
];

fn drawn(html: &str) -> Vec<&'static str> {
    let mut on: Vec<_> =
        CONTROLS.iter().filter(|(_, m)| html.contains(m)).map(|(c, _)| *c).collect();
    if html.contains("Import CSV") {
        on.push("import");
    }
    on
}

#[tokio::test]
async fn each_switch_removes_its_own_controls_and_only_those() {
    let (e, _) = engine();
    let all = vec![
        "create",
        "edit",
        "delete",
        "checkboxes",
        "delete selected",
        "delete all",
        "export",
        "import",
    ];
    let without = |gone: &[&str]| -> Vec<&'static str> {
        all.iter().copied().filter(|c| !gone.contains(c)).collect()
    };
    let t = || Table::new(&e, "post");
    let bulk = ["checkboxes", "delete selected", "delete all"];
    for (switch, table, expect) in [
        // The positive control: every marker is found when everything is on.
        ("all on", t(), all.clone()),
        ("create(false)", t().create(false), without(&["create"])),
        ("edit(false)", t().edit(false), without(&["edit"])),
        ("delete(false)", t().delete(false), without(&["delete", bulk[0], bulk[1], bulk[2]])),
        ("bulk_delete(false)", t().bulk_delete(false), without(&bulk)),
        ("import(false)", t().import(false), without(&["import"])),
        ("export(false)", t().export(false), without(&["export"])),
        ("read_only(true)", t().read_only(true), vec!["export"]),
    ] {
        assert_eq!(drawn(&render(&table, &list()).await), expect, "{switch}");
    }
}

#[tokio::test]
async fn a_dialog_switched_off_is_not_opened_by_typing_its_url() {
    let (e, _) = engine();
    let t = || Table::new(&e, "post");
    for (url, on, off) in [
        ("new=1", t(), t().create(false)),
        ("edit=7", t(), t().edit(false)),
        ("import=1", t(), t().import(false)),
    ] {
        assert!(render(&on, &ViewState::from_query(url)).await.contains("<dialog"), "{url}");
        assert!(!render(&off, &ViewState::from_query(url)).await.contains("<dialog"), "{url}");
    }
}

#[tokio::test]
async fn each_control_follows_its_own_operations_permission() {
    // A gate that allows editing but neither creating nor deleting: only Edit is drawn.
    struct UpdateOnly;
    #[async_trait]
    impl Authz for UpdateOnly {
        async fn authorize(&self, op: Operation, _: &Caller<'_>) -> Decision {
            match op {
                Operation::Create | Operation::Delete => Decision::Denied,
                _ => Decision::Allow,
            }
        }
    }
    let (e, _) = engine_with(Arc::new(UpdateOnly));
    let on = drawn(&render(&Table::new(&e, "post"), &list()).await);
    assert_eq!(on, ["edit", "export"]);
}

// ---------- decoding a posted form ----------

/// Submit a body and return what the backend actually received.
async fn decoded(body: &str) -> Value {
    let (e, log) = engine();
    let table = Table::new(&e, "post");
    match table.submit(&no_headers(), IP, body.as_bytes(), &list()).await.expect("accepted") {
        Outcome::Done(_) => log.last().1,
        Outcome::Invalid(_) => panic!("the mock accepts every write"),
    }
}

#[tokio::test]
async fn empty_means_null_or_nothing_depending_on_the_column() {
    let body = decoded("_op=create&title=t&slug=s&body=&views=&published_at=&status=").await;
    // `""`, which the engine stores as NULL unless the field's `blank_is_null` is off — the form
    // leaves that call to the engine (see `transform_tests` for the stored result both ways).
    assert_eq!(body["body"], json!(""), "a nullable text column sends the empty string");
    assert_eq!(body["status"], Value::Null, "so does a nullable enum");
    assert!(
        !body.as_object().unwrap().contains_key("views"),
        "an empty NOT NULL number is left to the column's default, not sent as zero: {body}"
    );
    assert_eq!(body["published_at"], Value::Null, "a nullable datetime clears to null");
    assert_eq!(body["title"], json!("t"), "and a value is a value");
}

#[tokio::test]
async fn an_unchecked_checkbox_is_false_not_missing() {
    let on = decoded("_op=create&title=t&slug=s&published=true").await;
    assert_eq!(on["published"], json!(true));
    let off = decoded("_op=create&title=t&slug=s").await;
    assert_eq!(off["published"], json!(false), "a browser posts nothing for an unchecked box");
}

#[tokio::test]
async fn a_blank_write_only_field_keeps_the_stored_value() {
    let blank = decoded("_op=update&_id=7&title=t&slug=s&secret=").await;
    assert!(!blank.as_object().unwrap().contains_key("secret"), "blank means keep: {blank}");
    let typed = decoded("_op=update&_id=7&title=t&slug=s&secret=hunter2").await;
    assert_eq!(typed["secret"], json!("hunter2"));
}

#[tokio::test]
async fn a_write_only_column_has_no_place_in_the_list() {
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post"), &list()).await;
    assert!(html.contains("sort=title"), "the positive control: the other headers are there");
    assert!(html.contains("\">body"), "and an unsortable one's label: {html}");
    assert!(!html.contains("\">secret"), "{html}");
    let creating = render(&Table::new(&e, "post"), &ViewState::from_query("new=1")).await;
    assert!(creating.contains(r#"name="secret""#), "while the form still takes it");
}

#[tokio::test]
async fn a_create_only_field_is_in_the_new_form_and_not_in_the_edit_form() {
    let (e, _) = engine();
    let table = Table::new(&e, "post");
    let creating = render(&table, &ViewState::from_query("new=1")).await;
    assert!(
        creating.contains(r#"name="pin""#),
        "a create sets it: {creating}"
    );
    let editing = render(&table, &ViewState::from_query("edit=7")).await;
    assert!(
        editing.contains(r#"name="title""#),
        "the edit form renders the rest"
    );
    assert!(
        !editing.contains(r#"name="pin""#),
        "an edit has no say in it: {editing}"
    );
}

#[tokio::test]
async fn a_create_only_field_posted_with_an_update_never_reaches_the_backend() {
    let created = decoded("_op=create&title=t&slug=s&pin=1234").await;
    assert_eq!(
        created["pin"],
        json!("1234"),
        "the positive control: a create writes it"
    );
    let updated = decoded("_op=update&_id=7&title=t&slug=s&pin=1234").await;
    assert!(
        !updated.as_object().unwrap().contains_key("pin"),
        "dropped from an update: {updated}"
    );
    assert_eq!(updated["title"], json!("t"), "and the rest is saved");
}

#[tokio::test]
async fn relations_decode_to_ids() {
    let body = decoded("_op=create&title=t&slug=s&author=3&tag=1&tag=2").await;
    assert_eq!(body["author"], json!(3), "a to-one is one id");
    assert_eq!(body["tag"], json!([1, 2]), "a to-many collects every posted value");
    let cleared = decoded("_op=create&title=t&slug=s&author=").await;
    assert_eq!(cleared["author"], Value::Null, "and blank clears it");
    assert_eq!(cleared["tag"], json!([]), "an empty multi-select clears the set");
}

#[tokio::test]
async fn a_datetime_input_is_read_in_the_callers_zone() {
    let (e, log) = engine();
    let table = Table::new(&e, "post");
    let body = "_op=create&title=t&slug=s&published_at=2024-12-01T12:00";
    table.submit(&zone("Europe/Prague"), IP, body.as_bytes(), &list()).await.unwrap();
    assert_eq!(log.last().1["published_at"], json!(1_733_050_800i64), "12:00 Prague is 11:00 UTC");
}

#[tokio::test]
async fn a_crafted_body_cannot_reach_a_column_the_form_never_rendered() {
    let (e, log) = engine();
    // This form shows two fields; the POST claims six.
    let table = Table::new(&e, "post").fields(["title", "slug"]);
    let body = "_op=create&title=t&slug=s&body=sneaky&views=999&created_at=1999&secret=x&author=4";
    table.submit(&no_headers(), IP, body.as_bytes(), &list()).await.unwrap();
    let got = log.last().1;
    let keys: Vec<&String> = got.as_object().unwrap().keys().collect();
    assert_eq!(keys, vec!["slug", "title"], "only the rendered fields are written: {got}");
}

#[tokio::test]
async fn a_tables_defaults_stay_out_of_its_links() {
    // Positive control: a sort the operator chose rides in every link, so the view comes back.
    let (e, _) = engine();
    let chosen = render(&Table::new(&e, "post"), &ViewState::from_query("sort=views")).await;
    assert!(chosen.contains("sort=views&#38;edit=7"), "{chosen}");

    // The table's own default sort is applied, and marked, but not written into the links.
    let table = Table::new(&e, "post").sort("title").fixed_filter("status", "draft");
    let html = render(&table, &list()).await;
    assert!(html.contains(r#"href="?edit=7""#), "{html}");
    assert!(!html.contains("sort=title&#38;") && !html.contains("sort=title\""), "{html}");
    assert!(!html.contains("filter%5Bstatus%5D"), "nor the pinned filter: {html}");
    assert!(html.contains("<strong>draft</strong>"), "which is still chipped: {html}");
    // The header still cycles from the default: ascending is in force, so a click reverses it.
    assert!(html.contains("sort=title%3Adesc"), "{html}");
}

#[tokio::test]
async fn the_toolbar_form_carries_only_what_the_operator_chose() {
    let (e, _) = engine();
    let table = Table::new(&e, "post").sort("title").per_page(30).fixed_filter("status", "draft");
    let hidden = |html: &str| -> Vec<String> {
        html.split(r#"<input type="hidden" name=""#).skip(1).map(|s| s.split('"').next().unwrap().to_string()).collect()
    };
    // Positive control: a chosen sort and page size ride through a new search; the page doesn't.
    let chosen = render(&table, &ViewState::from_query("sort=views&per_page=10&page=3")).await;
    let toolbar = chosen.split("</form>").next().unwrap();
    assert_eq!(hidden(toolbar), ["sort", "per_page"], "{toolbar}");

    // The table's defaults and its pin are its own: no hidden input repeats them.
    let html = render(&table, &list()).await;
    let toolbar = html.split("</form>").next().unwrap();
    assert!(hidden(toolbar).is_empty(), "{toolbar}");
}

#[tokio::test]
async fn the_export_link_is_the_view_without_its_page() {
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post"), &ViewState::from_query("q=x&sort=views&per_page=10&page=3")).await;
    let link = html.split("format=csv").next().unwrap().rsplit("href=\"").next().unwrap();
    assert!(link.contains("q=x") && link.contains("sort=views"), "the rows and their order: {link}");
    assert!(!link.contains("page="), "not which page of them: {link}");
}

// ---------- the write path ----------

#[tokio::test]
async fn a_save_lands_back_on_the_row_it_changed() {
    let (e, _) = engine();
    let table = Table::new(&e, "post");
    let state = ViewState::from_query("page=2&sort=title&edit=7");
    let outcome = table
        .submit(&no_headers(), IP, b"_op=update&_id=7&title=t&slug=s", &state)
        .await
        .unwrap();
    let Outcome::Done(to) = outcome else { panic!("accepted") };
    assert!(to.starts_with('?'), "relative, so the library never learns the page's path: {to}");
    assert!(to.contains("page=2") && to.contains("sort=title"), "the view comes back: {to}");
    assert!(!to.contains("edit="), "but not the dialog");
    assert!(to.ends_with("#row-7"), "and the browser lands on the row: {to}");
}

#[tokio::test]
async fn a_rejected_save_comes_back_with_the_messages_and_the_typed_values() {
    let post = Mock::new("post", post_columns()).rejecting("title");
    let mut e = Engine::new();
    e.add(Arc::new(post), Arc::new(Open));
    for target in ["author", "tag"] {
        e.add(Arc::new(Mock::new(target, vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));
    }
    let table = Table::new(&e, "post");
    let body = "_op=create&title=Kept&slug=s&body=also+kept";
    let Outcome::Invalid(state) = table.submit(&no_headers(), IP, body.as_bytes(), &list()).await.unwrap()
    else {
        panic!("validation refused this write");
    };
    assert_eq!(state.mode, Mode::New, "the dialog reopens where it was");
    let html = table.render_for(&no_headers(), &state).await.unwrap();
    assert!(html.contains("<dialog open"), "{html}");
    assert!(html.contains("not allowed"), "the field message is beside its field");
    assert!(html.contains("the row as a whole is wrong"), "the row message is in the banner");
    assert!(html.contains(r#"value="Kept""#), "and the input the operator typed is still there");
    assert!(html.contains("also kept"));
}

#[tokio::test]
async fn one_row_deletes_by_its_own_button() {
    let (e, log) = engine();
    let table = Table::new(&e, "post");
    table.submit(&no_headers(), IP, b"_del=7", &list()).await.unwrap();
    assert_eq!(log.last(), ("delete".into(), json!("7")));
}

/// One observed `WriteEvent`, reduced to the parts the delete contract is about.
#[derive(Clone)]
struct Observed {
    op: Operation,
    key: Option<String>,
    rows: Vec<Value>,
    before_or_after: bool,
}

/// Records every `WriteEvent` a test provokes, so the delete contract can be asserted.
#[derive(Default)]
struct Seen(std::sync::Mutex<Vec<Observed>>);

#[async_trait]
impl crate::observe::WriteObserver for Seen {
    async fn on_write(&self, ev: &crate::observe::WriteEvent<'_>) {
        self.0.lock().unwrap().push(Observed {
            op: ev.op,
            key: ev.key.clone(),
            rows: ev.before_rows.to_vec(),
            before_or_after: ev.before.is_some() || ev.after.is_some(),
        });
    }
}

/// **A delete tells the observer what it removed — all three of them, in one shape**: the rows in
/// `before_rows`, and nothing in `before` or `after`. An app with derived state (a search index, a
/// cache, a parent row) can act on a bulk delete only this way: by the time it is called the rows
/// are gone.
#[tokio::test]
async fn every_delete_hands_the_observer_the_rows_it_removed() {
    let seen = Arc::new(Seen::default());
    let (mut e, _log) = engine();
    e.on_write(seen.clone());
    let table = Table::new(&e, "post");

    table.submit(&no_headers(), IP, b"_del=7", &list()).await.unwrap();
    table.submit(&no_headers(), IP, b"_op=delete_selected&ids=1&ids=2", &list()).await.unwrap();

    let events = seen.0.lock().unwrap().clone();
    assert_eq!(events.len(), 2);

    assert_eq!(events[0].op, Operation::Delete);
    assert_eq!(events[0].key.as_deref(), Some("7"), "a single delete still names its row");
    assert_eq!(events[0].rows.len(), 1, "and carries it in before_rows, like a bulk one");

    assert_eq!(events[1].op, Operation::Delete);
    assert_eq!(events[1].key, None, "a bulk delete names no single row — hence before_rows");
    assert_eq!(events[1].rows.len(), 2, "one entry per row actually removed");
    assert!(
        events.iter().all(|ev| !ev.before_or_after),
        "a delete has one shape: before and after stay empty"
    );

    // A create is not a delete, and must not look like one.
    table.submit(&no_headers(), IP, b"_op=create&title=x", &list()).await.unwrap();
    let last = seen.0.lock().unwrap().last().unwrap().clone();
    assert_eq!(last.op, Operation::Create);
    assert!(last.rows.is_empty(), "before_rows is empty for anything that is not a delete");
    assert!(last.before_or_after, "positive control: a create carries its row in after");
}

#[tokio::test]
async fn bulk_delete_never_acts_on_more_than_the_view_shows() {
    let (e, log) = engine();
    let table = Table::new(&e, "post").filter("status");
    let state = ViewState::from_query("filter[status]=draft");

    table
        .submit(&no_headers(), IP, b"_op=delete_selected&ids=1&ids=2", &state)
        .await
        .unwrap();
    let selected = log.last().1;
    assert_eq!(selected["ids"], json!(["1", "2"]), "only what was ticked");
    assert_eq!(selected["all"], json!(false), "and no permission to wipe the table");

    table.submit(&no_headers(), IP, b"_op=delete_all", &state).await.unwrap();
    let all = log.last().1;
    assert_eq!(all["eq"], json!([["status", "draft"]]), "'delete all' means all *matching*");
    assert_eq!(all["all"], json!(true));

    // Nothing ticked: don't fall through to deleting everything.
    let before = log.count();
    table.submit(&no_headers(), IP, b"_op=delete_selected", &state).await.unwrap();
    assert_eq!(log.count(), before, "an empty selection deletes nothing");
}

#[tokio::test]
async fn a_delete_reports_what_it_removed_and_an_edit_does_not() {
    let (e, _) = engine();
    let table = Table::new(&e, "post");

    // Deletes report: the rows are gone, so the count is the only feedback there is.
    let Outcome::Done(one) = table.submit(&no_headers(), IP, b"_del=7", &list()).await.unwrap()
    else {
        panic!("accepted")
    };
    assert!(one.contains("done=deleted:1"), "{one}");
    let Outcome::Done(many) = table
        .submit(&no_headers(), IP, b"_op=delete_selected&ids=1&ids=2", &list())
        .await
        .unwrap()
    else {
        panic!("accepted")
    };
    assert!(many.contains("done=deleted:2"), "{many}");

    // An edit doesn't: the redirect already lands on the row it changed.
    let Outcome::Done(edit) = table
        .submit(&no_headers(), IP, b"_op=update&_id=7&title=t&slug=s", &list())
        .await
        .unwrap()
    else {
        panic!("accepted")
    };
    assert!(!edit.contains("done="), "no alert for a one-row save: {edit}");
    assert!(edit.ends_with("#row-7"));

    // The alert renders above the table, once, with a way to dismiss it.
    let html = render(&table, &ViewState::from_query("done=deleted:17")).await;
    assert!(html.contains("17 records deleted."), "{html}");
    assert!(html.contains(r#"class="alert alert-success"#), "{html}");
    let after = render(&table, &ViewState::default()).await;
    assert!(!after.contains("records deleted"), "and not on the next page view");
}

#[tokio::test]
async fn a_message_about_a_column_the_form_hides_still_reaches_the_operator() {
    // Otherwise it is a refused form with nothing marked and no stated reason.
    let post = Mock::new("post", post_columns()).rejecting("views"); // not in `fields` below
    let mut e = Engine::new();
    e.add(Arc::new(post), Arc::new(Open));
    for target in ["author", "tag"] {
        e.add(Arc::new(Mock::new(target, vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));
    }
    let table = Table::new(&e, "post").fields(["title", "slug"]);
    let Outcome::Invalid(state) = table
        .submit(&no_headers(), IP, b"_op=create&title=t&slug=s", &list())
        .await
        .unwrap()
    else {
        panic!("refused")
    };
    let html = table.render_for(&no_headers(), &state).await.unwrap();
    assert!(html.contains("views: not allowed"), "promoted to the banner: {html}");
    assert!(html.contains("alert alert-danger"), "{html}");
}

#[tokio::test]
async fn an_unknown_operation_is_a_bad_request_not_a_guess() {
    let (e, log) = engine();
    let err = Table::new(&e, "post")
        .submit(&no_headers(), IP, b"_op=drop_database", &list())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("unknown form operation"), "{err}");
    assert_eq!(log.count(), 0);
}

#[tokio::test]
async fn an_admin_refuses_a_write_to_an_entity_it_does_not_list() {
    let (e, log) = engine();
    let admin = Admin::new(&e).table(Table::new(&e, "tag")); // `post` is registered, but not listed here
    let err = admin
        .submit(&no_headers(), IP, b"_op=create&_entity=post&title=t&slug=s", &list())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NotFound), "{err}");
    assert_eq!(log.count(), 0, "and it never reached the backend");
}

#[tokio::test]
async fn a_standalone_form_redirects_where_it_was_told_to() {
    let (e, _) = engine();
    let form = Form::new(&e, "post")
        .fields(["title", "slug"])
        .redirect("/post/{id}/edit");
    let Outcome::Done(to) = form
        .submit(&no_headers(), IP, b"_op=create&title=t&slug=s", &list())
        .await
        .unwrap()
    else {
        panic!("accepted")
    };
    assert_eq!(to, "/post/99/edit", "with the new row's id filled in");

    // A text key goes into the URL encoded, so `/`, `?`, `#` or a space can't reshape it.
    let edit = Form::new(&e, "post").fields(["title", "slug"]).edit("a b/c?d#e").redirect("/post/{id}/edit");
    let body = "_op=update&_id=a%20b%2Fc%3Fd%23e&title=t&slug=s";
    let Outcome::Done(to) = edit.submit(&no_headers(), IP, body.as_bytes(), &list()).await.unwrap() else {
        panic!("accepted")
    };
    assert_eq!(to, "/post/a%20b%2Fc%3Fd%23e/edit");

    // Without a redirect it comes back to itself and says so.
    let plain = Form::new(&e, "post").fields(["title", "slug"]);
    let Outcome::Done(to) = plain.submit(&no_headers(), IP, b"_op=create&title=t&slug=s", &list()).await.unwrap()
    else {
        panic!("accepted")
    };
    assert_eq!(to, "?saved=1");
    let html = plain.render_for(&no_headers(), &ViewState::from_query("saved=1")).await.unwrap();
    assert!(html.contains("Saved."), "{html}");
}

// ---------- initial values for a create ----------

#[tokio::test]
async fn a_create_form_is_prefilled_with_this_requests_initial_values() {
    let (e, _) = engine();
    let form = Form::new(&e, "post")
        .fields(["title", "slug", "author", "tag", "published_at"])
        .initial("title", "Re: hello")
        .initial("slug", "reply") // over the column's static default ("x")
        .initial("author", 4)
        .initial("tag", json!([2]))
        .initial("published_at", 1_733_050_800i64);
    let html = form.render_for(&zone("Asia/Tokyo"), &list()).await.unwrap();
    assert!(html.contains(r#"value="Re: hello""#), "{html}");
    assert!(html.contains(r#"value="reply""#) && !html.contains(r#"value="x""#), "initial beats default: {html}");
    assert!(html.contains(r#"<option value="4" selected>Grace</option>"#), "a to-one by id: {html}");
    assert!(html.contains(r#"<option value="2" selected>web</option>"#), "a to-many by ids: {html}");
    assert!(!html.contains(r#"<option value="1" selected>"#), "and nothing else chosen: {html}");
    assert!(html.contains(r#"value="2024-12-01T20:00""#), "seconds, shown in the caller's zone: {html}");

    // Control: without it, the column default and nothing chosen.
    let html = Form::new(&e, "post").fields(["title", "slug", "author"]).render_for(&no_headers(), &list()).await.unwrap();
    assert!(html.contains(r#"value="x""#) && !html.contains(" selected>"), "{html}");
}

#[tokio::test]
async fn an_initial_value_gives_way_to_the_row_and_to_what_was_typed() {
    let (e, _) = engine();
    // Editing: the row's own value.
    let html = Form::new(&e, "post").edit("7").fields(["title"]).initial("title", "Re: hello")
        .render_for(&no_headers(), &list()).await.unwrap();
    assert!(html.contains(r#"value="First post""#) && !html.contains("Re: hello"), "{html}");

    // A rejected create: what the operator typed.
    let mut posted = std::collections::BTreeMap::new();
    posted.insert("title".to_string(), vec!["typed".to_string()]);
    let state = list().with_rejection(ValidationErrors::new(), posted, Mode::New);
    let html = Form::new(&e, "post").fields(["title", "slug"]).initial("title", "Re: hello")
        .render_for(&no_headers(), &state).await.unwrap();
    assert!(html.contains(r#"value="typed""#) && !html.contains("Re: hello"), "{html}");
}

#[tokio::test]
async fn a_tables_create_dialog_takes_initial_values_and_its_edit_dialog_does_not() {
    let (e, _) = engine();
    let table = || Table::new(&e, "post").fields(["title", "slug", "author"]).initial("author", 3).initial("title", "Draft");
    let html = render(&table(), &ViewState::from_query("new=1")).await;
    assert!(html.contains(r#"<option value="3" selected>Ada</option>"#) && html.contains(r#"value="Draft""#), "{html}");
    let html = render(&table(), &ViewState::from_query("edit=7")).await;
    assert!(html.contains(r#"value="First post""#) && !html.contains("Draft"), "{html}");
    // Nothing is written from it: the write is the posted body, as from any form.
    let (e, log) = engine();
    let table = Table::new(&e, "post").fields(["title", "slug"]).initial("title", "Draft");
    table.submit(&no_headers(), IP, b"_op=create&title=Mine&slug=s", &list()).await.unwrap();
    assert_eq!(log.last().1["title"], "Mine");
}

#[tokio::test]
async fn an_initial_value_for_a_field_the_form_does_not_show_is_refused_by_name() {
    let (e, _) = engine();
    for (field, why) in [("body", "doesn't show"), ("created_at", "doesn't show"), ("nope", "no such column")] {
        let err = Form::new(&e, "post")
            .fields(["title", "slug"])
            .initial(field, "v")
            .render_for(&no_headers(), &list())
            .await
            .expect_err("refused");
        assert!(err.to_string().contains(&format!("'{field}'")) && err.to_string().contains(why), "{err}");
        assert!(!err.to_string().contains("  "), "one line, no source indentation: {err}");
    }
    // A table checks it where it matters — the create dialog — and still lists without one open.
    let table = Table::new(&e, "post").fields(["title", "slug"]).initial("body", "v");
    assert!(table.render_for(&no_headers(), &ViewState::from_query("new=1")).await.is_err());
    assert!(table.render_for(&no_headers(), &list()).await.is_ok());
}

// ---------- the read-only row ----------

#[tokio::test]
async fn a_row_can_be_read_whole_including_what_no_form_shows() {
    let (e, _) = engine();
    let table = Table::new(&e, "post");
    let html = render(&table, &ViewState::from_query("show=7")).await;

    let dialog = html.split("<dialog").nth(1).expect("the dialog").split("</dialog>").next().unwrap();
    assert!(dialog.contains("<dl class=\"row mb-0\">"), "a definition list, not a form: {dialog}");
    assert!(!dialog.contains("<input") && !dialog.contains("<form"), "nothing editable: {dialog}");

    // Columns a form never renders: the generated id, and a read-only hook-stamped column.
    assert!(dialog.contains(">id</dt>") && dialog.contains("7</dd>"), "{dialog}");
    assert!(dialog.contains("created_at") && dialog.contains("yesterday"), "{dialog}");
    // …rendered by the same code as the cells: labels, badges and the caller's timezone.
    assert!(dialog.contains("Ada"), "a relation shows its label");
    assert!(dialog.contains(r#"<span class="badge text-bg-secondary">rust</span>"#), "to-many badges");
    assert!(dialog.contains("badge text-bg-success"), "a bool shows its badge");
    assert!(dialog.contains("2024-12-01 11:00"), "a datetime is formatted");
}

#[tokio::test]
async fn the_detail_view_is_a_read_so_a_reader_gets_it_without_the_edit_button() {
    let (e, _) = engine_with(Arc::new(ReadOnlyGate));
    let table = Table::new(&e, "post");

    let list = render(&table, &list()).await;
    assert!(list.contains(">View</a>"), "a reader is offered the one action they may take: {list}");
    assert!(!list.contains(">Edit</a>"), "{list}");

    let shown = render(&table, &ViewState::from_query("show=7")).await;
    assert!(shown.contains("<dialog open"), "and the dialog opens for them: {shown}");
    assert!(!shown.contains(">Edit</a>"), "with no button they would be refused: {shown}");

    // A writer gets the button, pointing at the same row's editor.
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post"), &ViewState::from_query("show=7")).await;
    assert!(html.contains("edit=7"), "{html}");
}

#[tokio::test]
async fn a_table_can_decline_the_detail_view() {
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post").detail(false).read_only(true), &list()).await;
    assert!(!html.contains(">View</a>"), "{html}");
    assert!(!html.contains("<th class=\"text-end\">Actions</th>"), "and loses the column: {html}");
    assert!(html.contains("First post"), "but still shows its rows");
}

#[tokio::test]
async fn a_declined_detail_view_does_not_open_from_the_url_either() {
    let (e, _) = engine();
    let shown = ViewState::from_query("show=7");
    // Positive control: the same URL opens the dialog on a table that offers it.
    let html = render(&Table::new(&e, "post"), &shown).await;
    assert!(html.contains("<dialog open") && html.contains("post #7"), "{html}");

    let html = render(&Table::new(&e, "post").detail(false), &shown).await;
    assert!(!html.contains("<dialog"), "a typed ?show= opens nothing: {html}");
    assert!(!html.contains("post #7"), "and the row is not shown: {html}");
    assert!(html.contains("First post"), "the listing renders as usual");
}

/// An `EntityMeta` with its rows' own page at `template`.
fn viewed_at(template: &str) -> EntityMeta {
    EntityMeta { view_path: Some(template.into()), ..Default::default() }
}

#[tokio::test]
async fn view_can_link_to_a_page_of_the_apps_own() {
    // Positive control: without a page of its own, View opens the built-in dialog.
    let (plain, _) = engine();
    let html = render(&Table::new(&plain, "post"), &list()).await;
    assert!(html.contains("show=7"), "{html}");

    let e = engine_meta(viewed_at("/post/{id}"));
    let table = Table::new(&e, "post");
    let html = render(&table, &list()).await;
    assert!(html.contains(r#"href="/post/7">View</a>"#), "{html}");
    assert!(!html.contains("show=7"), "no link to the built-in dialog: {html}");

    let html = render(&table, &ViewState::from_query("show=7")).await;
    assert!(!html.contains("<dialog"), "the view lives elsewhere, so ?show= opens nothing: {html}");

    // `detail(false)` still wins: no View at all.
    let html = render(&Table::new(&e, "post").detail(false), &list()).await;
    assert!(!html.contains(">View</a>"), "{html}");

    // The id goes into a path, so it is percent-encoded — a space as %20, not a query's `+`.
    let cols = vec![field("id", false, true, None), field("title", true, false, None)];
    let mut e = Engine::new();
    let rows = vec![json!({"id": "a b/\"c", "title": "odd"})];
    e.add(Arc::new(Mock::new("thing", cols).rows(rows).meta(viewed_at("/thing/{id}"))), Arc::new(Open));
    let html = render(&Table::new(&e, "thing"), &list()).await;
    assert!(html.contains(r#"href="/thing/a%20b%2F%22c">View</a>"#), "{html}");
}

/// One `thing` with a `body`, for the renderers below: (the listing's cell, the View dialog's value).
async fn cell_and_detail(cell: Option<Fmt>, view: Option<Fmt>, body: &str) -> (String, String) {
    let cols = vec![field("id", false, true, None), formatted(field("body", true, false, None), cell, view)];
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("thing", cols).rows(vec![json!({"id": 1, "body": body})])), Arc::new(Open));
    let html = render(&Table::new(&e, "thing"), &ViewState::from_query("show=1")).await;
    let (listing, dialog) = html.split_once("<dialog").expect("the dialog");
    // The cells: the selection checkbox, `id`, `body`.
    let cell = listing.split("<td>").nth(3).expect("the body cell").split("</td>").next().unwrap();
    let dd = dialog.split("<dd class=\"col-sm-8\">").nth(2).expect("the body value").split("</dd>").next().unwrap();
    (cell.trim().to_string(), dd.trim().to_string())
}

#[tokio::test]
async fn format_cell_and_format_view_each_render_one_place() {
    let mark = |tag: &'static str| Some(Fmt::new(move |cx: &FmtCtx| format!("[{tag}:{}]", esc(cx.value()))));

    // Neither: the default rendering in both places (the control for the cases below).
    let (cell, dd) = cell_and_detail(None, None, "x").await;
    assert_eq!((cell.as_str(), dd.as_str()), ("x", "x"));

    // Each applies where it says and nowhere else — no inheritance either way.
    let (cell, dd) = cell_and_detail(mark("cell"), None, "x").await;
    assert_eq!((cell.as_str(), dd.as_str()), ("[cell:x]", "x"));
    let (cell, dd) = cell_and_detail(None, mark("view"), "x").await;
    assert_eq!((cell.as_str(), dd.as_str()), ("x", "[view:x]"));

    // Both.
    let (cell, dd) = cell_and_detail(mark("cell"), mark("view"), "x").await;
    assert_eq!((cell.as_str(), dd.as_str()), ("[cell:x]", "[view:x]"));
}

#[tokio::test]
async fn truncate_shortens_the_cell_and_leaves_the_view_whole() {
    let long = "Ünïcödé <script>alert(1)</script> and a good deal more after it";
    let (cell, dd) = cell_and_detail(Some(Fmt::new(truncate(10))), None, long).await;
    // Cut at ten *characters* (not bytes — the accents are two each), trailing space dropped, the
    // whole value in the tooltip; everything escaped, in the text and in the attribute.
    assert_eq!(
        cell,
        r#"<span title="Ünïcödé &lt;script&gt;alert(1)&lt;/script&gt; and a good deal more after it">Ünïcödé &lt;s…</span>"#
    );
    assert!(!cell.contains("<script"), "{cell}");
    // (askama's escaping, so `&#60;` rather than `&lt;`.)
    assert_eq!(dd, "Ünïcödé &#60;script&#62;alert(1)&#60;/script&#62; and a good deal more after it", "the view: all of it");

    // A value that fits is shown as is — no ellipsis, no tooltip.
    let (cell, _) = cell_and_detail(Some(Fmt::new(truncate(10))), None, "<b>short").await;
    assert_eq!(cell, "&lt;b&gt;short");
}

// ---------- how many rows a page shows ----------

#[tokio::test]
async fn the_toolbar_offers_page_sizes_and_marks_the_one_in_force() {
    let rows: Vec<Value> = (1..=500).map(|i| json!({"id": i, "title": format!("row {i}")})).collect();
    let cols = vec![field("id", false, true, None), field("title", true, false, None)];
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("thing", cols).rows(rows)), Arc::new(Open));

    // Links beside the pager, where a page size belongs — no form, no script, and the size in
    // force is text rather than a link to where you already are.
    let table = Table::new(&e, "thing").per_page(30);
    let html = table.render_for(&no_headers(), &ViewState::from_query("per_page=100")).await.unwrap();
    assert!(html.contains("<strong>100</strong>"), "the size in force is marked: {html}");
    assert!(html.contains(">30</a>"), "the others are links: {html}");
    let back = html.split(">30</a>").next().unwrap().rsplit("href=\"").next().unwrap();
    assert!(!back.contains("per_page"), "back to the table's own size needs no saying: {back}");
    assert!(html.contains("Page 1 / 5"), "and it is the size actually used: {html}");
    assert!(html.contains("Total: 500"), "the count shows even on one page");

    // Changing the size starts at the first page — page 9 of a 250-row listing may not exist.
    let deep = table.render_for(&no_headers(), &ViewState::from_query("per_page=10&page=9")).await.unwrap();
    let link = deep.split(">250</a>").next().unwrap().rsplit("href=\"").next().unwrap();
    assert!(link.contains("per_page=250") && !link.contains("page=9"), "{link}");

    // A configured size that isn't among the choices is still offered, so the size in force can
    // always be seen.
    let odd = Table::new(&e, "thing").per_page(42);
    let html = odd.render_for(&no_headers(), &list()).await.unwrap();
    assert!(html.contains("<strong>42</strong>"), "{html}");

    // …and a table can decline them entirely.
    let none = Table::new(&e, "thing").per_page_choices([]);
    let html = none.render_for(&no_headers(), &list()).await.unwrap();
    assert!(!html.contains("per_page="), "no sizes offered: {html}");
}

#[tokio::test]
async fn a_page_size_from_the_url_is_clamped() {
    // `?per_page=` is user input: unclamped it is a cheap way to make the server read a whole table
    // into memory and render it.
    let rows: Vec<Value> = (1..=500).map(|i| json!({"id": i, "title": format!("row {i}")})).collect();
    let cols = vec![field("id", false, true, None), field("title", true, false, None)];
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("thing", cols).rows(rows)), Arc::new(Open));

    let greedy = ViewState::from_query("per_page=100000000");
    let table = Table::new(&e, "thing").per_page_max(50);
    let html = table.render_for(&no_headers(), &greedy).await.unwrap();
    assert!(html.contains("Page 1 / 10"), "500 rows at the capped 50: {html}");
    assert!(!html.contains("100000000"), "and the greedy size is not offered back: {html}");
    assert!(html.contains("<strong>50</strong>"), "the cap is what's marked in force: {html}");

    // The default cap is 2,000 — a page no honest console asks past (see `DEFAULT_PER_PAGE_MAX`).
    assert_eq!(Table::DEFAULT_PER_PAGE_MAX, 2000);
    let defaulted = Table::new(&e, "thing").render_for(&no_headers(), &greedy).await.unwrap();
    assert!(!defaulted.contains("100000000"), "the URL's number is not echoed back: {defaulted}");

    // A bulk delete acts on the view, so it is bounded by the same clamp rather than the URL.
    let (e2, log) = engine();
    Table::new(&e2, "post")
        .per_page_max(5)
        .submit(&no_headers(), IP, b"_op=delete_all", &greedy)
        .await
        .unwrap();
    assert_eq!(log.last().1["all"], json!(true));
}

// ---------- choosing and marking what the table shows ----------

#[tokio::test]
async fn columns_narrows_and_orders_the_table_without_touching_the_form() {
    let (e, _) = engine();
    let table = Table::new(&e, "post").columns(["title", "author", "published"]);
    let html = render(&table, &list()).await;

    // Read the header row itself rather than guessing: `title` and `published` carry no label in
    // this fixture, so they render as their names; `author` has one.
    let head = html.split("<thead>").nth(1).unwrap().split("</thead>").next().unwrap();
    let order: Vec<&str> = ["title", "Author", "published", "body", "views", "status"]
        .into_iter()
        .filter(|h| head.contains(&format!(">{h}")))
        .collect();
    assert_eq!(order, ["title", "Author", "published"], "only these, in the order given");
    assert!(html.contains("First post"), "and their cells");
    assert!(!html.contains("hello"), "not the body column's: {html}");

    // The dialog still edits everything writable — `columns` is the table, `fields` is the form.
    let dialog = render(&table, &ViewState::from_query("edit=7")).await;
    assert!(dialog.contains(r#"id="f-body""#), "the form is unaffected: {dialog}");
}

#[tokio::test]
async fn an_unknown_column_is_refused_by_name() {
    let (e, _) = engine();
    let err = Table::new(&e, "post")
        .columns(["title", "ttile"])
        .render_for(&no_headers(), &list())
        .await
        .expect_err("a typo must not silently drop a column");
    let msg = err.to_string();
    assert!(msg.contains("cannot show column 'ttile'") && msg.contains("known:"), "{msg}");
}

/// An `EntityMeta` with a row class.
fn classed<F>(f: F) -> EntityMeta
where
    F: Fn(&crate::crud::RowCtx) -> Option<String> + Send + Sync + 'static,
{
    EntityMeta { row_class: Some(RowClass::new(f)), ..Default::default() }
}

#[tokio::test]
async fn a_row_can_be_marked_from_its_own_data() {
    let e = engine_meta(classed(|cx| match cx.row()["status"].as_str() {
        Some("draft") => Some("table-warning".into()),
        _ => None,
    }));
    let html = render(&Table::new(&e, "post"), &list()).await;
    assert!(html.contains(r#"<tr id="row-7" class="table-warning">"#), "{html}");

    // No closure, no attribute — an entity that wants none pays nothing.
    let (plain, _) = engine();
    let plain = render(&Table::new(&plain, "post"), &list()).await;
    assert!(plain.contains(r#"<tr id="row-7">"#), "{plain}");
}

#[tokio::test]
async fn a_row_class_sees_the_request() {
    // The viewer's zone reaches the closure, for "due today" where they are.
    let e = engine_meta(classed(|cx| {
        Some(crate::time::Tz::from_headers(cx.headers()).name().replace('/', "-"))
    }));
    let html = Table::new(&e, "post").render_for(&zone("Europe/Prague"), &list()).await.unwrap();
    assert!(html.contains(r#"class="Europe-Prague""#), "{html}");
}

#[tokio::test]
async fn a_row_class_shows_in_every_table_of_the_entity() {
    let e = engine_meta(classed(|_| Some("rl-marked".into())));
    let html = Admin::new(&e).table(Table::new(&e, "post")).render_for(&no_headers(), &list()).await.unwrap();
    assert!(html.contains(r#"class="rl-marked""#), "the Admin's table too: {html}");
}

#[tokio::test]
async fn a_row_class_cannot_break_out_of_its_attribute() {
    let e = engine_meta(classed(|_| Some(NASTY.to_string())));
    let html = render(&Table::new(&e, "post"), &list()).await;
    assert!(!html.contains("<script>"), "{html}");
}

// ---------- CSV: the menu, the dialog, the two ways in ----------

#[tokio::test]
async fn delete_all_is_a_table_operation_in_the_menu_posting_the_rows_form() {
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post"), &list()).await;
    let menu = html.split(r#"<details class="rl-menu">"#).nth(1).expect("a menu").split("</details>").next().unwrap();
    assert!(menu.contains(r#"aria-label="Table operations""#), "{menu}");
    assert!(menu.contains(r#"value="delete_all""#) && menu.contains("Delete all 1 matching"), "{menu}");
    // It lives outside the rows' form, so it must name it — or it would post nothing, CSRF included.
    assert!(menu.contains(r#"form="rl-post-rows""#), "{menu}");
    assert!(html.contains(r#"<form method="post" id="rl-post-rows">"#), "{html}");
    assert_eq!(html.matches(r#"value="delete_all""#).count(), 1, "and only there: {html}");
    assert!(!menu.contains("delete_selected"), "Delete selected stays by the checkboxes it acts on");

    // A reader has nothing to delete with; neither does an empty table.
    let (e, _) = engine_with(Arc::new(ReadOnlyGate));
    let html = render(&Table::new(&e, "post"), &list()).await;
    assert!(!html.contains("delete_all"), "{html}");
}

#[tokio::test]
async fn csv_lives_in_a_menu_that_needs_no_javascript_to_open() {
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post"), &list()).await;
    // A `<details>` is the dropdown: the browser opens and closes it.
    assert!(html.contains(r#"<details class="rl-menu">"#), "{html}");
    assert!(html.contains("Export CSV") && html.contains("Import CSV"), "{html}");
    assert!(html.contains("format=csv") && html.contains("import=1"), "{html}");

    // A reader is offered the export and not the import.
    let (e, _) = engine_with(Arc::new(ReadOnlyGate));
    let html = render(&Table::new(&e, "post"), &list()).await;
    assert!(html.contains("Export CSV"), "reading is still reading: {html}");
    assert!(!html.contains("Import CSV"), "but importing is a write: {html}");
}

#[tokio::test]
async fn the_import_dialog_offers_a_file_and_a_paste_box() {
    let (e, _) = engine();
    let html = render(&Table::new(&e, "post"), &ViewState::from_query("import=1")).await;
    assert!(html.contains("<dialog open"), "?import=1 opens it, like every other dialog: {html}");
    // Two independent actions, each with its own form and its own button: a file that goes
    // straight to the server…
    assert!(html.contains(r#"enctype="multipart/form-data""#), "{html}");
    assert!(html.contains(r#"type="file" name="file""#), "{html}");
    assert!(!html.contains("this.form.csv.value"), "and no JavaScript reading it first: {html}");
    // …and a paste, for the quick case.
    assert!(html.contains(r#"name="csv""#), "{html}");
    assert_eq!(html.matches(r#"name="_op" value="import""#).count(), 2, "one per form");
    // Each way in is headed and buttoned, and the divider says they are alternatives.
    assert!(html.contains("File import") && html.contains("Direct text import"), "{html}");
    assert!(html.contains(">Upload file</button>") && html.contains(">Import text</button>"), "{html}");
    assert!(html.contains(">or</span>"), "{html}");
    assert!(html.contains("id,title"), "the placeholder shows the columns an import reads");
    // No dialog for someone who may not write.
    let (e, _) = engine_with(Arc::new(ReadOnlyGate));
    let html = render(&Table::new(&e, "post"), &ViewState::from_query("import=1")).await;
    assert!(!html.contains("<dialog"), "{html}");
}

/// A body shaped the way a browser posts the dialog's upload form.
fn upload(file: &[u8]) -> (HeaderMap, Vec<u8>) {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        "multipart/form-data; boundary=----B".parse().unwrap(),
    );
    let mut body = Vec::new();
    body.extend(b"------B\r\nContent-Disposition: form-data; name=\"_op\"\r\n\r\nimport\r\n");
    body.extend(
        b"------B\r\nContent-Disposition: form-data; name=\"file\"; filename=\"rows.csv\"\r\n\r\n",
    );
    body.extend(file);
    body.extend(b"\r\n------B--\r\n");
    (headers, body)
}

#[tokio::test]
async fn a_file_is_uploaded_to_the_server_and_applied() {
    let (e, log) = engine();
    let table = Table::new(&e, "post");
    let (headers, body) = upload(b"title,slug\nalpha,a\nbeta,b\n");
    let Outcome::Done(to) = table.submit(&headers, IP, &body, &list()).await.unwrap() else {
        panic!("this mock accepts writes");
    };
    assert_eq!(log.count(), 2, "both rows reached the backend as bytes, not via the browser");
    assert!(to.contains("done=imported:2,0"), "and the page says so: {to}");
}

#[tokio::test]
async fn an_uploaded_file_that_is_not_utf8_is_refused_by_name() {
    // The operator can't see the file before it applies, so guessing an encoding would put mojibake
    // in the database unnoticed.
    let (e, log) = engine();
    let table = Table::new(&e, "post");
    let (headers, body) = upload(b"title,slug\nca\xe9,a\n"); // latin-1 'é'
    let Outcome::Invalid(state) = table.submit(&headers, IP, &body, &list()).await.unwrap() else {
        panic!("an unreadable file is a rejection");
    };
    assert_eq!(state.mode, Mode::Import);
    let html = table.render_for(&no_headers(), &state).await.unwrap();
    assert!(html.contains("isn&#39;t valid UTF-8") || html.contains("isn't valid UTF-8"), "{html}");
    assert_eq!(log.count(), 0, "and nothing was written");

    // A spreadsheet's UTF-8 BOM is stripped rather than treated as part of the first column name.
    let (headers, body) = upload("\u{feff}title,slug\nalpha,a\n".as_bytes());
    assert!(matches!(
        table.submit(&headers, IP, &body, &list()).await.unwrap(),
        Outcome::Done(_)
    ));
    assert_eq!(log.count(), 1);
}

#[tokio::test]
async fn a_refused_import_comes_back_with_its_report_and_the_text_still_in_it() {
    // `title` is rejected by this mock, so every row fails — and an import is all-or-nothing, so
    // redirecting to an unchanged list would look like it had worked.
    let post = Mock::new("post", post_columns()).rejecting("title");
    let mut e = Engine::new();
    e.add(Arc::new(post), Arc::new(Open));
    for target in ["author", "tag"] {
        e.add(Arc::new(Mock::new(target, vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));
    }
    let table = Table::new(&e, "post");
    let body = "_op=import&csv=title%2Cslug%0Aalpha%2Ca%0Abeta%2Cb%0A";
    let Outcome::Invalid(state) = table.submit(&no_headers(), IP, body.as_bytes(), &list()).await.unwrap()
    else {
        panic!("a rejected import is a rejection, not a redirect");
    };
    assert_eq!(state.mode, Mode::Import, "the import dialog reopens");

    let html = table.render_for(&no_headers(), &state).await.unwrap();
    assert!(html.contains("row(s) rejected — nothing was imported."), "{html}");
    assert!(html.contains("line 2:"), "each failure names its 1-based CSV line: {html}");
    assert!(html.contains("alpha,a"), "and the text is still there to fix: {html}");
}

#[tokio::test]
async fn a_good_import_applies_and_returns_to_the_list() {
    let (e, log) = engine();
    let table = Table::new(&e, "post");
    let body = "_op=import&csv=title%2Cslug%0Aalpha%2Ca%0A";
    let Outcome::Done(to) = table.submit(&no_headers(), IP, body.as_bytes(), &ViewState::from_query("page=2")).await.unwrap()
    else {
        panic!("this mock accepts writes");
    };
    assert!(to.contains("page=2") && !to.contains("import=1"), "back to the list: {to}");
    assert!(to.contains("done=imported:1,0"), "with the report the alert renders: {to}");
    assert_eq!(log.count(), 1, "one batch reached the backend");
}

// ---------- widgets, one input each ----------

#[tokio::test]
async fn every_widget_override_renders_its_own_input() {
    let cols = vec![
        field("id", false, true, None),
        with_display("body", LogicalType::Text, vec![], Some(FieldDisplay::Textarea { rows: 8 })),
        with_display("mood", LogicalType::Text, vec!["good".into()], Some(FieldDisplay::Radio)),
        with_display("weight", LogicalType::Float, vec![], Some(FieldDisplay::Range { min: 0.0, max: 10.0, step: 0.5 })),
        with_display("contact", LogicalType::Text, vec![], Some(FieldDisplay::Email)),
        with_display("link", LogicalType::Text, vec![], Some(FieldDisplay::Url)),
        with_display("at", LogicalType::Int, vec![], Some(FieldDisplay::DateTime)),
        typed("count", LogicalType::Int, true),
        typed("ratio", LogicalType::Float, true),
        typed("on", LogicalType::Bool, false),
    ];
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("thing", cols)), Arc::new(Open));
    let html = Form::new(&e, "thing").render_for(&no_headers(), &list()).await.unwrap();
    for expect in [
        r#"name="body" rows="8""#,
        r#"type="radio" id="f-mood-good" name="mood""#,
r#"min="0" max="10" step="0.5""#,
        r#"type="email" name="contact""#,
        r#"type="url" name="link""#,
        r#"type="datetime-local" step="60" name="at""#,
        r#"type="number" step="1" name="count""#,
        r#"type="number" step="any" name="ratio""#,
        r#"type="checkbox" role="switch""#,
        r#"name="on" value="true""#,
    ] {
        assert!(html.contains(expect), "missing {expect}:\n{html}");
    }
    assert!(html.contains("<textarea"), "and prose gets a textarea");
}

#[tokio::test]
async fn a_relation_is_a_select_until_its_target_outgrows_the_threshold_then_a_picker() {
    let (mut e, _) = engine();
    let edit = ViewState::from_query("edit=7");
    let small = render(&Table::new(&e, "post"), &edit).await;
    assert!(small.contains(r#"<option value="4">Grace</option>"#), "two authors fit in a select: {small}");
    assert!(!small.contains("rl-picked"), "{small}");

    // Past the threshold with no picker to open: still every row, rather than a page that broke
    // the day its table grew.
    e.picker_threshold(1);
    let capped = Table::new(&e, "post");
    let html = render(&capped, &edit).await;
    assert!(html.contains(r#"<option value="4">Grace</option>"#), "{html}");
    assert!(!html.contains("rl-picked"), "{html}");

    // With one: the selection, read-only, posted back as hidden inputs, and the dialog's address.
    e.picker_path("/pick");
    let capped = Table::new(&e, "post");
    let html = render(&capped, &edit).await;
    assert!(!html.contains(r#"<option value="4">"#), "no list past the threshold: {html}");
    for expect in [
        r#"data-rl-src="/pick?pick=post.author""#,
        r#"data-rl-many="false""#,
        r#"data-id="3">Ada</span>"#,
        r#"<input type="hidden" name="author" value="3">"#,
        r#"data-rl-src="/pick?pick=post.tag""#,
        r#"data-rl-many="true""#,
        r#"<input type="hidden" name="tag" value="1">"#,
        r#"<input type="hidden" name="tag" value="2">"#,
        r#"type="button" hidden title="Edit selection" aria-label="Edit selection""#,
        "2 author rows — too many to list here.",
    ] {
        assert!(html.contains(expect), "missing {expect}:\n{html}");
    }

    // Creating: nothing chosen, and nothing posted for it.
    let fresh = render(&capped, &ViewState::from_query("new=1")).await;
    assert!(fresh.contains(r#"data-rl-src="/pick?pick=post.author""#), "{fresh}");
    assert!(!fresh.contains(r#"type="hidden" name="author""#), "{fresh}");

    // The standalone form follows the same setting.
    let form = Form::new(&e, "post").fields(["title", "slug", "author"]);
    let html = form.render_for(&no_headers(), &list()).await.unwrap();
    assert!(html.contains(r#"data-rl-src="/pick?pick=post.author""#), "{html}");
}

#[tokio::test]
async fn a_relation_naming_no_row_is_a_field_error_before_the_backend() {
    // A picker posts its selection as hidden inputs, which are as editable as any typed id; the
    // database would make of a wrong one whatever a dangling foreign key makes. Positive control:
    // `relations_decode_to_ids` (author 3 exists).
    let (mut e, log) = engine();
    e.picker_path("/pick");
    e.picker_threshold(1);
    let table = Table::new(&e, "post");
    for (posted, field, message) in [
        ("author=Ada", "author", "no author matches 'Ada'"),
        ("author=99", "author", "no author matches '99'"),
        ("author=3&tag=1&tag=99", "tag", "no tag matches '99'"),
        ("author=3&tag=98&tag=99", "tag", "no tag matches '98', '99'"),
    ] {
        let body = format!("_op=create&title=t&slug=s&{posted}");
        let Outcome::Invalid(state) = table.submit(&no_headers(), IP, body.as_bytes(), &list()).await.unwrap()
        else {
            panic!("{posted}: refused");
        };
        let msg = state.field_error(field).unwrap_or_default();
        assert_eq!(msg, message, "{posted}");
        // The re-rendered field keeps what was posted, labelled where the id is a real row.
        let html = table.render_for(&no_headers(), &state).await.unwrap();
        for value in posted.split('&').filter_map(|kv| kv.split_once('=')).filter(|(k, _)| *k == field) {
            let input = format!(r#"<input type="hidden" name="{field}" value="{}">"#, value.1);
            assert!(html.contains(&input), "{posted}: kept {input}: {html}");
        }
        if posted.contains("tag=1") {
            assert!(html.contains(r#"data-id="1">rust</span>"#), "a known id keeps its label: {html}");
        }
    }
    assert_eq!(log.count(), 0, "nothing reached the backend");

    // The message quotes the operator's text, so it is escaped like everything else.
    let body = "_op=create&title=t&slug=s&author=%3Cscript%3E";
    let Outcome::Invalid(state) = table.submit(&no_headers(), IP, body.as_bytes(), &list()).await.unwrap() else {
        panic!("refused");
    };
    let html = table.render_for(&no_headers(), &state).await.unwrap();
    assert!(!html.contains("<script>"), "{html}");
}

/// `post` open, `author` behind `author_gate`, `tag` open — the target's gate, not the source's,
/// decides whether a relation's rows are listed.
fn engine_with_author_gate(author_gate: Arc<dyn Authz>) -> Engine {
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("post", post_columns()).rows(post_rows())), Arc::new(Open));
    e.add(
        Arc::new(
            Mock::new("author", vec![field("id", false, true, None), field("name", true, false, None)])
                .rows(vec![json!({"id": 3, "name": "Ada"}), json!({"id": 4, "name": "Grace"})]),
        ),
        author_gate,
    );
    e.add(
        Arc::new(
            Mock::new("tag", vec![field("id", false, true, None), field("name", true, false, None)])
                .rows(vec![json!({"id": 1, "name": "rust"}), json!({"id": 2, "name": "web"})]),
        ),
        Arc::new(Open),
    );
    e.picker_path("/pick");
    e
}

/// A gate that allows everything and counts what it was asked.
#[derive(Default)]
struct Counting(std::sync::Mutex<Vec<Operation>>);

#[async_trait]
impl Authz for Counting {
    async fn authorize(&self, op: Operation, _: &Caller<'_>) -> Decision {
        self.0.lock().unwrap().push(op);
        Decision::Allow
    }
}

#[tokio::test]
async fn a_render_asks_each_gate_once_per_operation() {
    let gate = Arc::new(Counting::default());
    let e = engine_with_author_gate(gate.clone());
    // The edit dialog asks the author gate from the relation's input, its "+ New" and its links.
    let html = render(&Table::new(&e, "post"), &ViewState::from_query("edit=7")).await;
    assert!(html.contains(r#"<option value="4">Grace</option>"#), "control: the gate was asked: {html}");
    let asked: Vec<String> = gate.0.lock().unwrap().iter().map(|op| format!("{op:?}")).collect();
    let n = asked.len();
    let mut once = asked.clone();
    once.sort();
    once.dedup();
    assert_eq!(once.len(), n, "each operation once: {asked:?}");

    // The next render is another request, and asks again.
    render(&Table::new(&e, "post"), &ViewState::from_query("edit=7")).await;
    assert_eq!(gate.0.lock().unwrap().len(), 2 * n);
}

#[tokio::test]
async fn a_relation_lists_its_target_only_if_the_caller_may_list_the_target() {
    // Positive control: an open target is a select of every author.
    let open = engine_with_author_gate(Arc::new(Open));
    let html = render(&Table::new(&open, "post"), &ViewState::from_query("edit=7")).await;
    assert!(html.contains(r#"<option value="4">Grace</option>"#), "{html}");

    // Denied: what the row already links to (its own read shows that label anyway), and no list
    // and no picker — a form for posts is no licence to read the author table.
    let shut = engine_with_author_gate(Arc::new(Always(Decision::Denied)));
    let table = Table::new(&shut, "post");
    let html = render(&table, &ViewState::from_query("edit=7")).await;
    assert!(!html.contains("Grace"), "no author the row doesn't link to: {html}");
    assert!(html.contains(r#"data-id="3">Ada</span>"#), "{html}");
    assert!(html.contains(r#"<input type="hidden" name="author" value="3">"#), "saving keeps it: {html}");
    assert!(!html.contains(r#"data-rl-src="/pick?pick=post.author""#), "and nothing to browse: {html}");
    assert!(html.contains(r#"<option value="2" selected>web</option>"#), "the open target is unaffected");

    // Nor does posting an id get it named: a rejected save shows the ids as posted.
    let body = "_op=create&title=t&slug=s&author=4&tag=99";
    let Outcome::Invalid(state) = table.submit(&no_headers(), IP, body.as_bytes(), &list()).await.unwrap() else {
        panic!("tag 99 doesn't exist");
    };
    let html = table.render_for(&no_headers(), &state).await.unwrap();
    assert!(html.contains(r#"data-id="4">4</span>"#) && !html.contains("Grace"), "{html}");
}

#[tokio::test]
async fn the_picker_is_the_targets_table_with_a_choice_per_row() {
    let (e, _) = engine();
    let pick = |q: &str| {
        let e = &e;
        let state = ViewState::from_query(q);
        async move { Picker::new(e).per_page(1).render_for(&no_headers(), &state).await }
    };

    let many = pick("pick=post.tag").await.unwrap();
    assert!(many.contains(r#"type="checkbox"
                     name="rl-pick" value="1" data-label="rust""#), "{many}");
    assert!(many.contains(r#"<input type="hidden" name="pick" value="post.tag">"#), "search keeps picking: {many}");
    assert!(many.contains(r#"href="?pick=post.tag&#38;page=2""#), "and so does the pager: {many}");
    assert!(many.contains(r#"href="?pick=post.tag&#38;sort=name""#), "and the headers: {many}");
    assert!(!many.contains("_op") && !many.contains("Delete"), "no write controls: {many}");

    let one = pick("pick=post.author").await.unwrap();
    assert!(one.contains(r#"type="radio"
                     name="rl-pick" value="3" data-label="Ada""#), "{one}");

    for bad in ["", "pick=post.nope", "pick=post.title", "pick=nope.author"] {
        assert!(pick(bad).await.is_err(), "{bad:?} names no relation");
    }

    // The target's gate, not the source's: shut the author table and its picker is refused.
    let shut = engine_with_author_gate(Arc::new(Always(Decision::Denied)));
    let state = ViewState::from_query("pick=post.author");
    let refused = Picker::new(&shut).render_for(&no_headers(), &state).await;
    assert!(matches!(refused, Err(Error::Forbidden)), "{refused:?}");
    let state = ViewState::from_query("pick=post.tag");
    assert!(Picker::new(&shut).render_for(&no_headers(), &state).await.is_ok(), "positive control");
}

#[tokio::test]
async fn a_picker_leaves_out_the_targets_to_many_columns() {
    // Choosing a post for a comment: each post's tags are a stack of badges per row, which says
    // nothing about which post to choose and makes every row a screen tall.
    let (mut e, _) = engine();
    let to_post = Column::Relation {
        name: "post".into(),
        target: "post".into(),
        cardinality: Cardinality::ToOne,
        fk_column: Some("post_id".into()),
        read_only: false,
        required: false,
        label: None,
        description: None,
        sortable: false,
        picker_view: None,
        picker_create: None,
        picker_threshold: None,
    };
    e.add(Arc::new(Mock::new("comment", vec![field("id", false, true, None), to_post])), Arc::new(Open));
    let state = ViewState::from_query("pick=comment.post");
    let html = Picker::new(&e).render_for(&no_headers(), &state).await.unwrap();
    assert!(html.contains(">Author<") && html.contains(">Ada<"), "a to-one stays: {html}");
    assert!(!html.contains("Tags") && !html.contains(">rust<"), "the to-many doesn't: {html}");
    // Positive control: the post's own table does show its tags.
    let table = render(&Table::new(&e, "post"), &list()).await;
    assert!(table.contains("Tags") && table.contains(">rust<"), "{table}");
}

#[tokio::test]
async fn a_pickers_list_applies_no_cell_formatter() {
    // A click in the picker's list chooses the row; a link a formatter drew there would take the
    // browser away from the form being filled in.
    let link = Fmt::new(|cx: &FmtCtx| {
        format!(r#"<a href="/post/{}" target="_top">{}</a> →"#, esc(&cx.row()["id"]), esc(cx.value()))
    });
    let mut cols = post_columns();
    cols[1] = formatted(cols[1].clone(), Some(link.clone()), Some(link));
    let (mut e, _) = engine_of(cols, Arc::new(Open));
    let to_post = Column::Relation {
        name: "post".into(),
        target: "post".into(),
        cardinality: Cardinality::ToOne,
        fk_column: Some("post_id".into()),
        read_only: false,
        required: false,
        label: None,
        description: None,
        sortable: false,
        picker_view: None,
        picker_create: None,
        picker_threshold: None,
    };
    e.add(Arc::new(Mock::new("comment", vec![field("id", false, true, None), to_post])), Arc::new(Open));
    let html = Picker::new(&e).render_for(&no_headers(), &ViewState::from_query("pick=comment.post")).await.unwrap();
    assert!(html.contains("First post") && !html.contains("/post/7"), "plain in the picker: {html}");
    // Positive control: the post's own table draws the link.
    let table = render(&Table::new(&e, "post"), &list()).await;
    assert!(table.contains(r#"<a href="/post/7" target="_top">First post</a> →"#), "{table}");
}

#[tokio::test]
async fn a_picker_escapes_what_its_rows_show() {
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("post", post_columns()).rows(vec![])), Arc::new(Open));
    e.add(Arc::new(Mock::new("author", vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));
    e.add(
        Arc::new(
            Mock::new("tag", vec![field("id", false, true, None), field("name", true, false, None)])
                .rows(vec![json!({"id": 1, "name": "<script>x</script>"})]),
        ),
        Arc::new(Open),
    );
    let state = ViewState::from_query("pick=post.tag&q=%3Cscript%3E");
    let html = Picker::new(&e).render_for(&no_headers(), &state).await.unwrap();
    assert!(!html.contains("<script>"), "{html}");
    assert!(html.contains(r#"data-label="&#60;script&#62;x&#60;/script&#62;""#), "{html}");
}

/// The field `Form` renders for `relation` — the `<div class="mb-3">` holding `name="{relation}"`.
fn form_field(html: &str, relation: &str) -> String {
    let at = html.find(&format!(r#"for="f-{relation}""#)).expect("the form has the field");
    let start = html[..at].rfind(r#"<div class="mb-3">"#).unwrap();
    // To the `</div>` that closes it: count the nesting.
    let (mut depth, mut i) = (0usize, start);
    loop {
        let (open, close) = (html[i..].find("<div"), html[i..].find("</div>").unwrap());
        match open {
            Some(o) if o < close => (depth, i) = (depth + 1, i + o + 4),
            _ => {
                (depth, i) = (depth - 1, i + close + 6);
                if depth == 0 {
                    return html[start..i].to_string();
                }
            }
        }
    }
}

#[tokio::test]
async fn a_relation_field_is_the_forms_own_field_select_or_picker() {
    // One decision, one template: the fragment an app embeds is the field `Form` renders for the
    // same relation and selection, byte for byte — small target, large target, to-one and to-many.
    let (mut e, _) = engine();
    for picker in [false, true] {
        if picker {
            e.picker_path("/pick");
        }
        for threshold in [50, 1] {
            e.picker_threshold(threshold);
            let row = e.get("post", "7").await.unwrap();
            let form = Form::new(&e, "post").edit("7").fields(["author", "tag"]);
            let form = form.render_for(&no_headers(), &list()).await.unwrap();
            for (relation, ids) in [("author", vec!["3"]), ("tag", vec!["1", "2"])] {
                let field = RelationField::new(&e, "post", relation)
                    .selected(&ids)
                    .render_for(&no_headers())
                    .await
                    .unwrap();
                assert_eq!(
                    field.trim(),
                    form_field(&form, relation),
                    "{relation}, threshold {threshold}, picker {picker}, row {row}"
                );
            }
        }
    }
    // And it is the picker past the threshold: the selection (labels looked up) and the dialog.
    e.picker_threshold(1);
    let html = RelationField::new(&e, "post", "tag").selected([1, 2]);
    let html = html.render_for(&no_headers()).await.unwrap();
    for expect in [
        r#"data-rl-src="/pick?pick=post.tag""#,
        r#"data-id="1">rust</span>"#,
        r#"<input type="hidden" name="tag" value="2">"#,
    ] {
        assert!(html.contains(expect), "missing {expect}:\n{html}");
    }
}

#[tokio::test]
async fn a_relation_field_takes_its_own_name_label_and_error() {
    let (mut e, _) = engine();
    e.picker_path("/pick");
    e.picker_threshold(1);
    let field = RelationField::new(&e, "post", "tag")
        .name("add_tags")
        .label("Tags to add")
        .help("Added to every post.")
        .required(true)
        .error("choose at least one")
        .selected(["2"]);
    let html = field.render_for(&no_headers()).await.unwrap();
    for expect in [
        r#"for="f-add_tags">Tags to add <span class="text-danger""#,
        r#"data-rl-name="add_tags" data-rl-title="Tags to add""#,
        r#"<input type="hidden" name="add_tags" value="2">"#,
        // The picker still browses the relation, whatever the input is called.
        r#"data-rl-src="/pick?pick=post.tag""#,
        r#"is-invalid"#,
        r#"<div class="invalid-feedback d-block">choose at least one</div>"#,
        r#"<div class="form-text">Added to every post.</div>"#,
    ] {
        assert!(html.contains(expect), "missing {expect}:\n{html}");
    }
    // A to-one shows one, however many it's given.
    let one = RelationField::new(&e, "post", "author").selected([3, 4]);
    let one = one.render_for(&no_headers()).await.unwrap();
    assert!(one.contains(r#"value="3">"#) && !one.contains(r#"value="4">"#), "{one}");
}

#[tokio::test]
async fn a_relation_field_reads_back_what_its_form_posted() {
    let (e, log) = engine();
    let tags = RelationField::new(&e, "post", "tag").name("add_tags");
    let body = b"title=x&add_tags=1&add_tags=&add_tags=2&tag=9";
    assert_eq!(tags.read(&no_headers(), body).await.unwrap(), ["1", "2"], "its own name, blanks dropped");
    let author = RelationField::new(&e, "post", "author");
    assert_eq!(author.read(&no_headers(), b"author=").await.unwrap(), Vec::<String>::new(), "the blank");
    assert_eq!(author.read(&no_headers(), b"author=3&author=4").await.unwrap(), ["3"], "a to-one is one");

    let mut multipart = HeaderMap::new();
    multipart.insert(http::header::CONTENT_TYPE, "multipart/form-data; boundary=XX".parse().unwrap());
    let body = b"--XX\r\nContent-Disposition: form-data; name=\"add_tags\"\r\n\r\n2\r\n--XX--\r\n";
    assert_eq!(tags.read(&multipart, body).await.unwrap(), ["2"], "multipart too");
    assert!(tags.read(&multipart, b"garbage").await.is_err(), "an unparseable body is refused, not empty");
    assert_eq!(log.count(), 0, "reading writes nothing");
}

#[tokio::test]
async fn a_relation_field_refuses_an_id_that_names_no_row() {
    // The picker's hidden inputs are as editable as a typed id, and nothing below the UI checks a
    // relation id exists (SQLite enforces no foreign key by default). Positive control: the test above.
    let (e, _) = engine();
    let tags = RelationField::new(&e, "post", "tag").name("add_tags");
    // `posted` is the unchecked view, for re-rendering: it keeps what `read` refuses.
    assert_eq!(tags.posted(&no_headers(), b"add_tags=1&add_tags=99").unwrap(), ["1", "99"]);
    for (body, message) in [
        ("add_tags=1&add_tags=99", "no tag matches '99'"),
        ("add_tags=98&add_tags=2&add_tags=99", "no tag matches '98', '99'"),
        ("add_tags=rust", "no tag matches 'rust'"),
    ] {
        match tags.read(&no_headers(), body.as_bytes()).await {
            Err(Error::Validation(v)) => assert_eq!(v.fields.get("add_tags").map(String::as_str), Some(message)),
            other => panic!("{body}: {other:?}"),
        }
    }
}

#[tokio::test]
async fn a_relation_field_names_a_real_relation_or_refuses() {
    let (e, _) = engine();
    for (slug, relation) in [("post", "nope"), ("post", "title"), ("nope", "author")] {
        let r = RelationField::new(&e, slug, relation).render_for(&no_headers()).await;
        assert!(matches!(r, Err(Error::BadRequest(_)) | Err(Error::NotFound)), "{slug}.{relation}: {r:?}");
    }
    assert!(RelationField::new(&e, "post", "author").render_for(&no_headers()).await.is_ok(), "positive control");
}

#[tokio::test]
async fn a_relation_field_lists_its_target_only_if_the_caller_may_list_the_target() {
    // Positive control: open, a select of every author.
    let open = engine_with_author_gate(Arc::new(Open));
    let html = RelationField::new(&open, "post", "author").selected([3]).render_for(&no_headers()).await.unwrap();
    assert!(html.contains(r#"<option value="4">Grace</option>"#), "{html}");

    // Shut: the selection as posted ids — not even its label, since an id an app (or an attacker's
    // query string) supplies is no reason to say what that row is called — and nothing to browse.
    let shut = engine_with_author_gate(Arc::new(Always(Decision::Denied)));
    let html = RelationField::new(&shut, "post", "author").selected([4]).render_for(&no_headers()).await.unwrap();
    assert!(!html.contains("Grace") && !html.contains("Ada"), "{html}");
    assert!(html.contains(r#"data-id="4">4</span>"#), "{html}");
    assert!(!html.contains("data-rl-src=\"/pick"), "{html}");
}

#[tokio::test]
async fn a_relation_field_escapes_labels_names_and_messages() {
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("post", post_columns()).rows(vec![])), Arc::new(Open));
    e.add(Arc::new(Mock::new("author", vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));
    e.add(
        Arc::new(
            Mock::new("tag", vec![field("id", false, true, None), field("name", true, false, None)])
                .rows(vec![json!({"id": 1, "name": "<script>x</script>"})]),
        ),
        Arc::new(Open),
    );
    for threshold in [50, 0] {
        if threshold == 0 {
            e.picker_path("/pick");
        }
        e.picker_threshold(threshold);
        let html = RelationField::new(&e, "post", "tag")
            .name("t\"><script>")
            .label("<script>l</script>")
            .help("<script>h</script>")
            .error("<script>e</script>")
            .selected(["1", "<script>"])
            .render_for(&no_headers())
            .await
            .unwrap();
        assert!(!html.contains("<script>"), "threshold {threshold}: {html}");
        assert!(html.contains("&#60;script&#62;x&#60;/script&#62;"), "the label, escaped: {html}");
    }
}

#[tokio::test]
async fn a_to_many_lists_every_target_row_so_saving_cannot_unlink_one() {
    // A posted multi-select *replaces* the relation set. Capped at `picker_threshold`, the form left
    // out a linked tag past the cap — unselected because absent — and an unchanged save unlinked it.
    let tags: Vec<Value> = (1..=50).map(|i| json!({"id": i, "name": format!("tag {i}")})).collect();
    let mut row = post_rows().remove(0);
    row["tag"] = json!([{ "id": 2, "label": "tag 2" }, { "id": 45, "label": "tag 45" }]);
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("post", post_columns()).rows(vec![row])), Arc::new(Open));
    e.add(Arc::new(Mock::new("author", vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));
    e.add(
        Arc::new(
            Mock::new("tag", vec![field("id", false, true, None), field("name", true, false, None)])
                .rows(tags),
        ),
        Arc::new(Open),
    );

    e.picker_threshold(20);
    let html = render(&Table::new(&e, "post"), &ViewState::from_query("edit=7")).await;
    assert!(html.contains(r#"<option value="2" selected>tag 2</option>"#), "{html}");
    assert!(html.contains(r#"<option value="45" selected>tag 45</option>"#), "linked past the cap: {html}");
    assert!(html.contains(r#"<option value="50">tag 50</option>"#), "and every row can be added: {html}");
}

#[tokio::test]
async fn a_select_offers_a_blank_only_where_the_column_takes_one() {
    let cols = vec![
        field("id", false, true, None),
        Column::Field {
            name: "needed".into(),
            logical_type: LogicalType::Enum,
            read_only: false,
            write_only: false,
            create_only: false,
            nullable: false,
            required: true,
            options: vec!["a".into(), "b".into()],
            option_labels: Vec::new(),
            label: None,
            description: None,
            default: None,
            display: None,
            sortable: true,
            format_cell: None,
            format_view: None,
        },
        Column::Field {
            name: "optional".into(),
            logical_type: LogicalType::Enum,
            read_only: false,
            write_only: false,
            create_only: false,
            nullable: true,
            required: false,
            options: vec!["a".into()],
            option_labels: Vec::new(),
            label: None,
            description: None,
            default: None,
            display: None,
            sortable: true,
            format_cell: None,
            format_view: None,
        },
    ];
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("thing", cols)), Arc::new(Open));
    let html = Form::new(&e, "thing").render_for(&no_headers(), &list()).await.unwrap();
    let needed = html.split(r#"id="f-needed""#).nth(1).unwrap().split("</select>").next().unwrap();
    assert!(!needed.contains(r#"<option value="">"#), "a required column has no blank: {needed}");
    let optional = html.split(r#"id="f-optional""#).nth(1).unwrap().split("</select>").next().unwrap();
    assert!(optional.contains(r#"<option value="">—</option>"#), "{optional}");
}

#[tokio::test]
async fn a_required_field_is_marked_and_help_text_is_shown() {
    let mut cols = post_columns();
    cols[1] = Column::Field {
        name: "title".into(),
        logical_type: LogicalType::Text,
        read_only: false,
        write_only: false,
        create_only: false,
        nullable: false,
        required: true,
        options: Vec::new(),
        option_labels: Vec::new(),
        label: Some("Title".into()),
        description: Some("The headline.".into()),
        default: None,
        display: None,
        sortable: true,
        format_cell: None,
        format_view: None,
    };
    let mut e = Engine::new();
    e.add(Arc::new(Mock::new("post", cols)), Arc::new(Open));
    for t in ["author", "tag"] {
        e.add(Arc::new(Mock::new(t, vec![field("id", false, true, None)]).rows(vec![])), Arc::new(Open));
    }
    let html = Form::new(&e, "post")
        .fields(["title", "slug"]) // `slug` is required too, and a create must be able to satisfy it
        .render_for(&no_headers(), &list())
        .await
        .unwrap();
    assert!(html.contains(r#"Title <span class="text-danger" title="Required">*</span>"#), "{html}");
    assert!(html.contains("The headline."), "the column's description is the field's help");
}

#[tokio::test]
async fn fields_narrows_and_orders_while_omit_subtracts() {
    let (e, _) = engine();
    let html = Form::new(&e, "post")
        .fields(["body", "title", "slug"])
        .render_for(&no_headers(), &list())
        .await
        .unwrap();
    let order: Vec<&str> = ["body", "title", "slug"]
        .into_iter()
        .filter(|f| html.contains(&format!(r#"id="f-{f}""#)))
        .collect();
    assert_eq!(order, vec!["body", "title", "slug"], "the given order is the rendered order");
    assert!(!html.contains(r#"id="f-views""#), "and nothing else is rendered");

    let omitted = Form::new(&e, "post").omit(["body", "secret"]).render_for(&no_headers(), &list()).await.unwrap();
    assert!(!omitted.contains(r#"id="f-body""#) && omitted.contains(r#"id="f-title""#), "{omitted}");
}

#[tokio::test]
async fn two_forms_for_one_entity_can_share_a_page() {
    let (e, _) = engine();
    let a = Form::new(&e, "post").dom_id("left").fields(["title", "slug"]).render_for(&no_headers(), &list()).await.unwrap();
    let b = Form::new(&e, "post").dom_id("right").fields(["title", "slug"]).render_for(&no_headers(), &list()).await.unwrap();
    assert!(a.contains(r#"id="left""#) && b.contains(r#"id="right""#));
}
