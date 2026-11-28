# `relativelylight::crud`

Turn SeaORM entities into a **server-rendered CRUD admin** with **no per-model code**. The `crud`
module introspects your entities at runtime: every column becomes a field, primary/foreign keys are
detected, and FK-backed relations are discovered. The only thing you declare by hand is many-to-many
(SeaORM can't enumerate it).

There is **no JSON API and no JavaScript framework**. The columns the module computes go straight into
rendered HTML — one Rust `match` per cell and per form input — and writes come back as posted forms.
An app that wants to publish a JSON API writes those handlers itself over the same typed [`Engine`]
(see [Reading and writing](#reading-and-writing)); its shape is a product decision this crate
deliberately doesn't make.

**Everything is imported from `relativelylight::crud`**: `Crud`, `MetaModel`, `Table`, `Form`,
`Engine`, `esc` and the rest sit side by side there, whichever part of the module they come from.

New here? **[APP.md](APP.md)** builds a whole app end to end (shell, nav bar, login, admin, your own
pages); this document is the reference for the parts; what the app itself must get right is collected in
[SECURITY.md](SECURITY.md). Upgrading? **[MIGRATION-0.5.md](MIGRATION-0.5.md)** (and from 0.3, [MIGRATION-0.4.md](MIGRATION-0.4.md)).

- [Install & quick start](#install--quick-start)
- [Configuring a model](#configuring-a-model) — `MetaModel` and its [entity-wide settings](#entity-wide-settings), `MetaField` and its [display formatters](#display-formatters--how-a-field-is-shown), `MetaRelation`
- [Reading and writing](#reading-and-writing) — the engine API, the URL as state, errors, CSRF
- [Validation & transforms](#validation--transforms)
- [Columns](#columns) — what the UI renders from
- [CSV import/export](#csv-importexport)
- [Web UI](#web-ui) — `Table`, `Form` and `Admin`
- [Composing with your app](#composing-with-your-app) — you own the roots
- [Write observer (audit)](#write-observer-audit)
- [Extending](#extending) — the `Accessor` seam

---

## Install & quick start

The dependency lines, the feature table and the whole quick start — models, `Crud`, and the two
handlers (`render_for` on `get`, `submit` on `post`) — are in the
[README](../README.md#quick-start). Runnable: `cargo run -p crud-example` (five related entities,
ungated) and `cargo run -p adminpanel-example` (the same, login-gated).

**Requirements.** Entities serialize to JSON (`Serialize`/`Deserialize`; SeaORM's `with-json`), with
a single-column primary key and single-column to-one foreign keys (any URL-safe scalar: int, UUID,
string slug). N:M junction tables are never registered, so their composite keys are fine.

## Configuring a model

`MetaModel::new(entity)` gives you a fully working model. You only touch it to tweak visibility,
add labels/help/defaults, attach validators, or declare N:M.

### `MetaModel<E>`

| Member | Kind | Meaning |
|---|---|---|
| `MetaModel::new(entity)` | ctor | Auto-build from the entity. |
| `.field(name)` / `.fields()` | mut / read | Tweak / iterate a scalar field (panics on unknown name). |
| `.relation(name)` / `.relations()` | mut / read | Tweak / iterate a relation. |
| `.relate(&other)` | mut | Declare a relation to another model — **required for N:M**. Chainable. |
| `slug: String` | field | URL segment; default `slugify(table_name)`. Override before register. |
| `row_label: Box<dyn Fn(&Value) -> String + ...>` | field | Row's display label; default fallback chain ([row labels](#row-labels)). |
| `.label_sql(sql)` | mut | Label rows by an SQL expression the database computes, which can read other tables — and let *other* entities sort and search by a relation pointing here ([row labels](#row-labels)). |
| `.label_columns(cols, sep)` / `.label_column(col)` | mut | The same for a label made of this row's columns, joined by `sep`, with no SQL to write. |
| `validate_row: Option<...>` | field | Cross-field validator (see [validation](#validation--transforms)). |
| `.view_path(t)` / `.picker_create(b)` / `.picker_create_fields([…])` / `.row_class(f)` | mut | The [entity as a whole](#entity-wide-settings): its rows' own page, "+ New", a row's CSS class. |
| `.constraint_message(name, words)` | mut | What a form says when the database refuses a write through constraint `name` ([below](#when-the-database-refuses-a-write)). |

`Crud::register(mm, gate)` consumes the model and takes its authorization gate (`authz::Open` for
ungated — see [docs/AUTH.md](AUTH.md)). FK relations need no `relate`; `relate` exists only because
SeaORM can't enumerate N:M — it names the target type once. After registering, `crud.check().await?`
runs what the database checks only when it runs ([a label's SQL](#row-labels)), so a mistake stops
the startup, naming the model.

```rust
let mut post = MetaModel::new(post::Entity);
post.field("views").read_only = true;
post.field("title").label = Some("Title".into());
post.field("title").description = Some("The post headline.".into());
post.slug = "articles".into();                     // ?entity=articles
post.row_label = Box::new(|row| row["title"].as_str().unwrap_or_default().to_string());
post.relate(&tag);
```

<a id="row-labels"></a>

### Row labels

A row's **label** is how another table shows and picks it: in a relation's cell and the View, a
`<select>`'s options, the picker's list, a chip, a filter's dropdown, an exported relation. The
default is the first present of `name | title | username | bio | label`, else `#<pk>`.

Declare it **in SQL** when it can be sorted and searched by too: another entity then sorts by a
relation pointing here (`?sort=author` orders by the author's label, not `author_id`) and
[searches](#search) by it. Made of this row's columns, no SQL is written:

```rust
person.label_columns(["first_name", "last_name"], " ");                   // "Jan Novak"
aircraft.label_columns(["manufacturer", "type"], ": ");                   // "Boeing: 737"
author.label_column("name");                                              // one column
```

**`label_sql`** is the rest: a label from **other tables**, which is what tells two rows apart when
their own columns don't. A licence is `CZ.66.1234 (Jan Novak)`, a work log item
`ACE-WO-202611-0001: Replace left main wheel`:

```rust
license.label_sql(
    "{self}.number || coalesce(' (' || (SELECT p.first_name || ' ' || p.last_name \
                                        FROM person p WHERE p.id = {self}.person_id) || ')', '')",
);
work_log.label_sql(
    "(SELECT w.number FROM work_order w WHERE w.id = {self}.work_order_id) || ': ' || {self}.work_done",
);
```

- **`{self}`** is this table, quoted. When a relation sorts by the label it is the joined table's
  alias, so a table pointing at itself works. The expression's own subqueries use aliases of their
  own (`person p`). A label two tables away is one more subquery, with nothing to declare on the
  table in between.
- **It is text, read in the same `SELECT` as the rows**: no query of its own, for a page or a
  select of five hundred options. It runs for the rows read and, in a search, for each row searched.
- **It is no column**: not in the table, the form or a CSV import, never written. A NULL label
  shows blank, so `coalesce` the optional parts, as above.
- **The SQL is the app's**, so it must run on the app's database (`||` and `coalesce` do on SQLite
  and PostgreSQL). `crud.check().await?` runs every label once at startup.
- **It shows what the expression reads**, gate or no gate: a caller who may read licences but not
  people still sees the holder's name, as with any relation's label. Write the label as what every
  reader of the entity may see.

`label_columns` is the same thing written for you: one column is that column (it sorts as its type,
numbers as numbers), several are their text joined (`COALESCE(CAST(c AS TEXT), '') || sep || …`),
shown and sorted as that text. Either one replaces `row_label`. Assigning `row_label` afterwards
changes the text shown, not what sorts and searches.

**A label in code** is a `row_label` closure. One that reads one column is recognised, by probing it
once at registration, and sorts and searches as `label_column` would. Anything else labels rows
only: relations pointing at it report `sortable: false` and are not searched by it.

```rust
author.row_label = Box::new(|r| r["name"].as_str().unwrap_or_default().into()); // probed: one column
author.row_label = Box::new(|r| format!("{} <{}>", r["name"], r["email"]));     // code: label only
```

An unknown column in `label_columns` panics, like `field`.

<a id="entity-wide-settings"></a>

### The entity as a whole — its page, "+ New", a row's class

What holds for every row of an entity, wherever it is shown, is declared once on its model, as a
field's [display formatters](#display-formatters--how-a-field-is-shown) are. Every surface that
shows the entity reads it ([why](DESIGN.md#crud)):

| | What | Where it shows |
|---|---|---|
| `view_path("/post/{id}")` | the row's **page of the app's own**; `{id}` is the row's id, percent-encoded | each table's **View** links there, and the built-in dialog is not offered ([your own view page](#your-own-view-page)); a [relation's link](#viewing-the-linked-row) to the row uses it as its `href` without the script |
| `picker_create(bool)` | whether [**"+ New"**](#creating-the-missing-row) may create one of these rows, over `Engine::picker_create` | every relation field pointing here; a relation's own [`create`](#per-relation-one-switch-each) still wins |
| `picker_create_fields([…])` | the fields "+ New"'s create form shows, in order (default: every writable one) | every relation pointing here; an unknown name panics, like `field` |
| `row_class(closure)` | a **CSS class per row**, from the row | the `<tr>` of every table of the entity (its `Table`s, `Admin`), not a picker's list |

```rust
post.view_path("/post/{id}");                       // View and links open the app's own page
user.picker_create(false);                          // accounts are never made from a form's "+"
airline.picker_create_fields(["name", "hq"]);       // what a new airline needs on the spot
invoice.row_class(|cx| match cx.row()["status"].as_str() {
    Some("overdue") => Some("table-danger".into()),
    Some("draft") => Some("text-body-secondary".into()),
    _ => None,
});
```

**`row_class`** gets a `RowCtx`: the `row()` and the request's `headers()` (for "due today" in the
viewer's zone, `Tz::from_headers(cx.headers())`), and returns the class or `None`. The class is not
HTML: it lands in the `class` attribute, escaped like any other value. Bootstrap's `table-*`
contextual classes are the obvious things to reach for.

An app with its own `Accessor` reports these as an `EntityMeta` from `Accessor::meta` (default:
none); `Engine::meta(slug)` reads them back for an app that renders rows itself.

### Column names the compiler checks

Every setting that names a column takes a string. That includes `field`, `label_column`, and the UI's
`columns`, `fields`, `sort`, `filter` and `fixed_filter`. A field's name *is* SeaORM's
column name, so the `Column` enum that `DeriveEntityModel` generates can supply it.
`IdenStatic::as_str` returns exactly the string the crate uses, and a misspelt variant fails to compile:

```rust
use sea_orm::IdenStatic;

post_mm.field(post::Column::Title.as_str()).label = Some("Title".into());
author_mm.label_column(author::Column::Name.as_str());
Form::new(engine, "post").fields([
    post::Column::Title.as_str(),
    post::Column::PublishedAt.as_str(),
    "author", // a relation: no column enum, so its name stays a string
    "tag",
]);
```

This covers **columns only**. A relation is named after its `Relation` variant, lowercased
(`Relation::Author` → `author`), and an N:M relation after the target's slug (`tag`). Neither has a
generated name to borrow, so relation names stay strings. They are still checked, just later. An unknown
name passed to `field`/`label_column` panics at startup. An unknown name passed to a `Table`/`Form`
setting fails the render, naming it. Both are strings of the same type, so one array can mix them, as
above.

There is no `impl Into<ColumnName>` that would let you drop the `.as_str()`. Rust can't accept both
`&str` and every `ColumnTrait` through one trait (the two impls could overlap if SeaORM ever implemented
`ColumnTrait` for `&str`). A wrapper type would add a second spelling for the same thing, and
`.as_str()` already does the job. The examples use it throughout.

### `MetaField`

```rust
pub struct MetaField {
    // introspected (informational):
    pub name: String,
    pub logical_type: LogicalType,   // Int | Float | Decimal | Bool | Text | Date | DateTime | Uuid | Json | Enum | Other
    pub is_pk: bool,
    pub is_fk: bool,
    // visibility (change freely):
    pub read_only: bool,   // in reads, ignored on write        default: true if is_pk or a native date-time
    pub write_only: bool,  // in writes, omitted from reads      default: false (e.g. password)
    pub create_only: bool, // written on create, never by update default: false (e.g. a first password)
    pub hidden: bool,      // in neither reads/writes/metadata   default: true if is_fk
    pub searchable: bool,  // the search box looks here           default: true (never if hidden/write-only)
    // presentation (optional; surfaced in metadata for the UI):
    pub label: Option<String>,
    pub description: Option<String>,
    pub default: Option<Value>,        // create-form default (edit uses the row)
    pub display: Option<FieldDisplay>, // form-input override (see widget overrides below)
    // hooks (optional; all None):
    pub validate:  Option<Box<dyn Fn(&Value) -> Result<(), String> + ...>>,
    pub nullable:  bool,        // from the entity: does the column accept NULL? (read-only info)
    pub required:  bool,        // NOT NULL + no default + not the PK → a create must carry it
    pub options: Vec<String>,   // allowed values; introspected from an enum column, or set (options_from / by hand)
    pub option_labels: Vec<(String, String)>, // how options are shown, (value, label); display only
    pub blank_is_null: bool,    // nullable + empty string submitted → store NULL (default true)
    pub on_write:  Option<Box<dyn Fn(Value) -> Value + ...>>,   // storage codec, inbound  (e.g. hash)
    pub on_read:   Option<Box<dyn Fn(&Value) -> Value + ...>>,  // storage codec, outbound: on_write's inverse
    pub format_cell: Option<Fmt>,  // display: HTML for a table's cells        (set with .format_cell(..))
    pub format_view: Option<Fmt>,  // display: HTML where one row is shown     (set with .format_view(..))
}
```

Defaults tie behavior to structure: **PK → `read_only`**, **FK → `hidden`** (represented by its
relation). The three visibility flags cover both directions — a write-only secret uses
`write_only = true` + `on_write = hash`. `on_read`/`on_write` are a **storage codec**, an inverse pair,
not a display hook: the edit form is filled from `on_read`, so a value masked there is saved back
masked. See [A column's way in and out](#a-columns-way-in-and-out).

A write-only column has no cell in the table or the View dialog (only blank could be shown), nor a
CSV column. **`create_only`** narrows writing to the create: the edit form leaves the field out, a
posted form drops it, and an update through the engine (CSV import, your own call) that carries it
is refused with `422`. It is for a value whose later changes belong to a page of their own:
`auth::user::meta_model` sets an account's first password this way, and the manager's reset at
`/profile/{id}` owns every later one.

**Password helper.** For the common password case, `MetaField::password()` does that
whole write-only-secret setup in one call — write-only, labelled `"Password"`, argon2id-hashed on
write, blank by default:

```rust
let mut device = MetaModel::new(device::Entity);   // an app's own table with a secret
device.field("password_hash").password();  // plaintext in the form → hash in the column, never read back
```

`auth`'s own accounts don't need this: `auth::user::meta_model(&auth)` configures them
([AUTH.md §5j](AUTH.md#the-accounts-panel)).

In the admin form it renders as a **masked input**; a blank value on *edit* keeps the current hash
(so editing other fields doesn't wipe the password). A blank on *create* stores an **empty hash**,
which [`auth::verify_password`] can never match — so that account simply has no password login (e.g. an
SSO / PassKey user).

**Datetime helper.** An instant is an integer column of **Unix seconds, UTC**
([TIME.md §1](TIME.md#1-storage-model) says which column a time value takes and why), with the
model's field typed `ChronoUnixTimestamp` (or a plain `i64`). It is stored and validated as an
`Int`, so by default the UI shows a number. `MetaField::datetime()` flags it as a datetime *for
presentation*: the cell, the CSV cell and a `datetime-local` form input all read in the caller's
zone, and what is typed is read back in that zone into integer seconds
([TIME.md](TIME.md#4-what-follows-the-zone)). Storage and validation are unchanged.

```rust
zone.field("created_at").datetime();   // read-only stamp → formatted cell (no input)
key.field("expires_at").datetime();    // editable timestamp → datetime picker (blank = null)
```

For a read-only column this affects only the cell (read-only fields have no form input).

**Dates and native date-times.** A calendar date (a native `Date` column) gets `<input type="date">`;
a native date-time column is read-only. What each accepts is [TIME.md §1](TIME.md#1-storage-model).

**Numbers.** `Float` is a binary float (`REAL`, `DOUBLE PRECISION`): a number input, an `f64` all
the way. `Decimal` is an exact decimal (`NUMERIC` / `DECIMAL`, a `rust_decimal::Decimal` field), for
money: carried as text and never through an `f64` ([Money](#money)).

### Widget overrides — picking the form input per field

`display` is the general form of the datetime helper: the input a field gets is derived from its type
(a number input for a number, a switch for a bool, a date input for a `Date`, a text input otherwise),
and these override that where the type alone can't know better. **Only the form input changes** —
`datetime` aside, cells keep rendering the plain value, because a table row is no place for a slider.

| Helper | Input | Needs |
|---|---|---|
| `.datetime()` | `datetime-local` picker (+ formatted cell) | an `Int` of Unix seconds |
| `.textarea(rows)` | `<textarea>` of `rows` rows | a text column |
| `.radio()` | radio group over `options` | a text column with non-empty `options` |
| `.range(min, max, step)` | slider, with the value shown beside it | `Int`, `Float` or `Decimal`, `min < max` |
| `.email()` | `<input type="email">` | a text column |
| `.url()` | `<input type="url">` | a text column |

```rust
post.field("body").textarea(8);                    // prose
post.field("views").range(0.0, 500.0, 1.0);        // slider + readout
post.field("status").radio();                      // an enum column, or one given `options`
author.field("email").email();
author.field("email").validate_str(validate::optional(Box::new(validate::email)));
```

**A widget that can't render its column is a render-time error naming the field** — a `.radio()` with no
`options`, a `.range()` on text, a `.textarea()` on a number — rather than a form quietly showing a
different input than the model asked for. Both `Form` and `Table` check it, so the failure arrives on the
first render.

**`email`/`url` are conveniences, not controls.** They give you the browser's own check and the right
mobile keyboard; a write that doesn't come from the browser (CSV, your own `Engine` call) meets none of it, so pair them with
[`validate::email`](DATAINPUT.md) / `validate::url`, which is what actually runs. Likewise a `range`
`step` that doesn't divide an existing value puts the handle at the nearest step while the readout keeps
showing the exact stored number — the readout is the truthful one, since that's what a save would write.

Adding a widget is one variant in `FieldDisplay`, one case in
the resolver, one branch in the markup.

### Display formatters — how a field is shown

`format_cell` and `format_view` shape how a field is shown on a page, as HTML of the app's: a link, a
shortened text, a `<pre>`. They belong to the field, so they are declared once and every surface
that shows the row uses them:

| | Where |
|---|---|
| `format_cell(closure)` | the cells of every table of the entity: its `Table`s, `Admin`, an accounts panel. Not a [picker](#picker--choosing-from-a-large-relation)'s list, where a click chooses the row |
| `format_view(closure)` | wherever **one row** is shown: a table's View dialog, and the dialog a relation's link opens ([`picker_view`](#viewing-the-linked-row)) |

They are independent, neither falls back to the other: a long text can be shortened in the listing
and shown whole in View, and for the same rendering in both you pass the same closure to each. The
closure gets a [`FmtCtx`](#a-formatters-context): `value()`, the `row()` (`row()["id"]` is the key a link
needs while it formats another column) and the request's `headers()`.

> **The output is inserted into the page verbatim. Escape every value** with `crud::esc`
> (a JSON value) or `esc_str` (a `&str`). A formatter that writes `format!("<b>{}</b>", cx.value())`
> lets anyone who can store a value run a script in every viewer's browser: a stored XSS. (One of
> the rules in [SECURITY.md](SECURITY.md).)
> Formatters are the one place app-supplied HTML enters the crate's pages; everything else is escaped
> by the template engine, and tested against `<script>`-bearing data in every cell, label, chip,
> option and input value (`crud/ui_tests.rs`).

```rust
use relativelylight::crud::{esc, truncate};

post.field("body").format_cell(truncate(60));          // a corner in the table, all of it in View
post.field("notes").format_view(|cx| format!("<pre>{}</pre>", esc(cx.value())));   // keep the line breaks
```

`truncate(n)` is the shortening formatter: the first `n` characters and `…`, the whole value in
the tooltip, escaped. The View dialog shows text with ordinary HTML whitespace, so line breaks
collapse; a `format_view` choosing `<pre>` (or turning `\n` into `<br>`) is how a pre-formatted
column keeps them.

<a id="linking-a-row-to-the-apps-own-page"></a>**Linking a row to the app's own page.** A record
that has a page of the app's own (a work order's workflow, an invoice) is reached through its
**identifier**: a formatter on that field, in the cells and in the one-row views, that draws an
ordinary `<a href>`. A new tab, a middle click and a browser without the script all work, and the
row's View, Edit and Delete keep meaning the built-in dialog, form and delete:

```rust
let to_page = |cx: &FmtCtx| format!(
    r#"<a href="/work-orders/{}" target="_top">{}</a> →"#,
    esc(&cx.row()["id"]), esc(cx.value()),
);
workorder.field("number").format_cell(to_page).format_view(to_page);
```

- **`target="_top"`**: the one-row view may be the linked row's dialog, an `<iframe>`; without it the
  page loads inside the dialog. In a table's own View it changes nothing, so a formatter needn't
  know where it renders.
- **Mark it as navigation**, with a sign of the app's choosing (`→` above). A relation's label is a
  link too, but it opens a dialog over the page; the marker tells the two apart. It is a suggestion:
  the crate adds no marker and checks for none.

Because the link is on the field, it shows wherever the record does: its module page, a records
browser, the admin console, and the dialog a work log's `workorder` link opens.
`auth::user::meta_model` links an account's id to its credentials page this way.

<a id="a-formatters-context"></a>**What a formatter is handed.** `FmtCtx::headers()` carries what
depends on the viewer, the timezone first: `Tz::from_headers(cx.headers())`. The closure is
synchronous, so display that needs a query (related rows, a lookup) belongs on a page of the app's
own ([`view_path`](#your-own-view-page)). Formatters are display only: the edit form, CSV, search
and sort see the stored value. An app that renders rows itself finds them on
`Column::Field { format_cell, format_view, .. }` and calls `fmt.call(&FmtCtx::new(value, row, headers))`.

### `MetaRelation`

Auto-discovered from the entity's relations; you rarely construct one. To-one (owns the FK) and N:M
are writable by default; inverse to-many (has_many) is read-only by default.

```rust
pub struct MetaRelation {
    pub name: String,
    pub target: String,              // target table name (mapped to the target's slug for the API)
    pub cardinality: Cardinality,    // ToOne | ToMany
    pub owns_fk: bool,               // true = the FK is on this row (belongs_to)
    pub fk_column: Option<String>,   // Some when owns_fk
    pub read_only: bool,
    pub hidden: bool,
    pub label: Option<String>,
    pub description: Option<String>,
    pub links: Option<bool>,         // label links to the row; None = as Engine::picker_view says
    pub create: Option<bool>,        // "+ New" on the field; None = as Engine::picker_create says
    pub picker_threshold: Option<u64>, // rows a <select> lists; None = as Engine::picker_threshold says
    pub searchable: bool,            // the search box matches its labels (default true)
}
```

`links`, `create` and `picker_threshold` are this relation's own answer to the app-wide settings,
set with `model.relation("author").links(true)` / `.create(false)` / `.picker_threshold(200)`: see
[Per relation](#per-relation-one-switch-each).

## Reading and writing

Everything is **typed and in-process**: there is no wire format between the engine and the renderer,
and none between your handlers and the engine either.

| `Engine` method | Returns | Notes |
|---|---|---|
| `columns(slug)` | `Vec<Column>` | the ordered field/relation description — what the UI renders from |
| `pk(slug)` | `String` | the primary-key field name |
| `list(slug, &ListQuery, terse)` | `Page` | one page of `RowItem { id, label, row }`; `terse` omits `row` |
| `get(slug, pk)` | `Value` | one finished row |
| `create(slug, &Value)` / `update(slug, pk, &Value)` | `Value` | the written row |
| `delete(slug, pk)` | `Value` | the deleted row |
| `delete_where(slug, &ListQuery)` | `Vec<Value>` | one set-based `DELETE … WHERE`, not a loop; returns **the rows it removed** (count = `.len()`) |
| `write_batch(slug, rows)` | `BatchApplied` | many writes as one transaction (what CSV import uses) |
| `decide(slug, op, &headers)` | `Decision` | the model's gate — `Allow` / `NeedsLogin` / `Denied` |

**The app-wide settings are the engine's**, set once after `Crud::into_engine()` (or on a bare
`Engine` over your own `Accessor`): `csrf(auth.csrf())`, `on_write(sink)`, and for relations
`picker_path`, `picker_threshold`, `picker_create`, `picker_view`. `Crud` only registers models.

These are also how you publish your own JSON API if you want one: a handler per route, your choice of
shape, your versioning policy.

### Row format

A row is a **flat object keyed by column name**. Hidden fields, write-only fields, and raw FK columns
are omitted. Relations embed `{id, label}` — the identity and a display label, resolved by the
backend, so a rendered cell needs no second query:

```jsonc
{
  "id": 1, "title": "Rust intro", "body": "…", "views": 100,
  "price": "12.50",                                 // a Decimal is its text (see Money)
  "author": { "id": 1, "label": "Ada Lovelace" },   // to-one → {id,label} | null
  "tag": [ { "id": 1, "label": "rust" } ]           // to-many/N:M → array
}
```

A listing resolves each relation for the whole page at once — one `IN (…)` query per relation, so
a page costs the same number of queries at 10 rows as at 2,000. An **inverse to-many** (an author's
posts) shows at most 100 links and ends with `{ "more": n }` for the rest, rendered as a "+n more"
badge; the CSV export, which lists everything, is not cut. N:M is never cut: the edit form saves the
same value back.

### Write format

Flat object keyed by **writable column names**; relations by name. Absent keys → unchanged (update) /
defaulted (create). Read-only/hidden fields, the PK on create, and unknown keys are ignored. The form
decoder behind `submit` produces exactly this from a posted body.

```jsonc
{ "title": "Async Rust", "views": 0, "author": 1, "tag": [1, 3] }
```

| Relation | Value | Effect |
|---|---|---|
| to-one (owns FK) | `id` / `null` | set / clear this row's FK |
| N:M | `[id, …]` | replace this row's junction rows |
| inverse to-many | `[id, …]` | reassign target rows' FK (**read-only by default**) |

Create/update is transactional. Deleting a row clears its N:M junction rows first.

### The URL is the view

A rendered table reads its state from the query string — and nowhere else. `ViewState::from_uri(&uri)`
parses it; `ViewState::default()` is page 1, unsorted, unfiltered. Every link the UI emits is
**query-only and relative** (`?page=2`), so a component works on whatever path you serve it from.

| Param | Meaning |
|---|---|
| `q=<term>` | [search](#search): rows where what the table shows contains `term` |
| `filter[<name>]=<val>` | **exact** match. `<name>` is a column the table shows (not a write-only one) *or* a relation: a to-one by its key (`filter[author]=7` → `author_id = 7`), a to-many by the rows it links (`filter[tag]=3`, the posts tagged 3, through the N:M link table; `filter[post]=9` on authors, the author of post 9); an empty value matches rows that have none (`IS NULL`), and `*` means **no filter** — the value the toolbar's "all" submits, since a `<select>` must submit something and the empty one is taken |
| `filter[<col>][from]=<v>` / `filter[<col>][to]=<v>` | a **range**, `>=` / `<=`, either end optional; an empty value is an open end. Applied only by a table that declared [`range_filter`](#range-filters) for the column, which reads a `.datetime()` column's bounds as dates in the viewer's zone |
| `sort=views:desc,title` | sort by sortable columns the table shows; any other key is dropped. A **relation** sorts by the label its cells show |
| `page` / `per_page` | pagination (`per_page` defaults to the component's, else 25) |
| `entity=<slug>` | which panel an [`Admin`](#admin--a-whole-admin-in-one-component) is showing |
| `new=1` / `edit=<pk>` / `import=1` | render the create / edit / CSV-import dialog over the list |
| `show=<pk>` | render the read-only detail dialog over the list |
| `done=…` | what the write that redirected here did (`deleted:17`, `imported:120,3`) — rendered once as an alert, then dropped |
| `format=csv` | your read handler exports instead of rendering (see [CSV](#csv-importexport)) |
| `ids=…` (posted) | the rows a bulk delete ticked; `all=true` is the whole-table guard |

Unknown parameters are **ignored**, so your own may share the URL.

**A link carries what the operator chose, and nothing else.** A dialog's links (Edit, View, New)
and a write's redirect keep the list's state, so closing or saving lands on the same page, sort and
filters. They leave out what the table supplies by itself: its default `sort` and `per_page`, its
[pinned filters](#a-pinned-filter), and under [`Admin::base`](#addressing-a-model) the entity, which
the path names. A key the table dropped (an unsortable column, a filter it has no column for) is
not repeated either. A new search starts on page 1, and the export link has no page, since it is the
whole matching set. The one-shot `done=` and `saved=1` are never carried on.

**Why brackets.** The reserved words above (`page`, `sort`, `entity`, …) would shadow a column of the
same name if bare `?<col>=` were accepted. Brackets can't occur in a column or relation name (those
come from Rust identifiers), so `filter[…]` is collision-proof by construction whatever an app calls
its columns. Repeated keys all apply.

**Sorting is total.** The primary key is appended as a final sort key, always. Without it an `ORDER BY`
on a non-unique column leaves the order *within* a tie up to the database, which needn't pick the same
one for the query that fetches page 1 and the query that fetches page 2 — so rows duplicate across
pages while others are never shown. `NULL`s sort last on every backend (SQLite would otherwise put them
first on `ASC`, PostgreSQL last); text ordering follows the database's collation.

**Sorting by a relation** turns `?sort=author` into an `ORDER BY` on the author's label through a left
join, so the list is ordered by the label the cell *shows* rather than the foreign key behind it, the
rows with none last. It needs the target's label in SQL — see [row labels](#row-labels) — and applies to
a **to-one that owns its FK** only: a row has many tags, so there is no single label to order it by,
and to-many/N:M report `sortable: false` and refuse an attempt. Each column carries `sortable`, so the
UI knows which headers to make links without guessing.

<a id="search"></a>**Search.** `?q=term` finds the rows where what the table *shows* contains `term`:
a case-insensitive substring, taken literally (`%` and `_` are no wildcards), in one query (an `OR`
of a branch per field and relation):

| What | Matched as |
|---|---|
| text, numbers, a `Date`, a UUID | the text it prints as (`123` finds `1234`) |
| a choice | its value, or its label (`in rev` finds `review` shown as "In review") |
| a `.datetime()` instant | only when `term` names a period: `2026`, `2026-03`, `2026-03-05`, `2026-03-05 14`, `2026-03-05 14:30`, read in the viewer's zone |
| the row's own label, a relation | the label as shown ([a label in SQL](#row-labels)), through a subquery: to-one, to-many and N:M |

Never a hidden or write-only field. Opt out with `model.field("notes").searchable = false` or
`model.relation("author").searchable = false`. Booleans, JSON, a native date-time, a label built
in code, and what a display formatter or a codec renders are not searched: the search sees stored
values.
On a table with nothing to search, a term matches no row.

**Bulk delete** runs one set-based `DELETE … WHERE` in the backend (plus a subquery to clear N:M
junctions) — not a per-row loop, so it scales. It refuses to wipe the whole unfiltered table unless
`ListQuery::all` is set, which is what the table's "Delete all N matching" does and its "Delete
selected" does not. A `filter[…]`, a range or a set pin counts as narrowing it.

**The engine's query.** A UI view becomes a `ListQuery`: `search`, `eq` (the exact filters), `range`
(`(column, from, to)`, bounds as storage text, so Unix seconds for a `.datetime()` column), `one_of`
(`column IN (…)`; an **empty set matches no rows**), `pk_in`, `sort` and paging. It is
`#[non_exhaustive]`: start from `ListQuery::default()` and set what you need. An app listing through
`Engine::list` itself uses the same fields. `ViewState::to_list_query` fills the URL's part of it but
leaves ranges out, since reading a date needs the column and the zone; `Table` adds them. In the UI, "Delete selected" sits under the
rows it acts on, and "Delete all N matching" is in the **⋮ Table operations** menu with the CSV export
and import — the things that act on the table as a whole, not on the rows you ticked.

### Errors

[`crud::Error`](https://docs.rs/relativelylight/latest/relativelylight/crud/enum.Error.html) maps to
**400** (bad body / unknown column), **401** (the model's gate needs a login), **403** (denied, *or* a
failed CSRF check), **404** (unknown entity / missing row), **405** (read-only), **409** (a unique,
foreign-key or check constraint rejected the write: `Error::Conflict`, whose `Conflict` says which
constraint and field), **422** (validation), **500** (other DB error) — via
`IntoResponse`, as plain text, because a page-level error belongs in your shell. A `Validation` error
from a posted form is not an error at all to the UI: `submit` returns `Outcome::Invalid` so the dialog
can re-render with the messages in place. Neither is a `Conflict` from a form's write
([below](#when-the-database-refuses-a-write)); called directly, `Engine` still returns it.

### CSRF on writes

Cookie-authenticated writes are a CSRF target, so the engine can require a double-submit token:

```rust
let mut engine = crud.into_engine();
engine.csrf(auth.csrf());   // share the auth module's token cookie
```

Every form the UI renders then carries a hidden `_csrf` input, and `submit` refuses a body without a
matching one — checked *before* the gate, so a forged write reaches neither the session lookup nor the
database. Reads need no token, and requests carrying an `Authorization` header are exempt (a Bearer
credential isn't ambient). The **cookie must already exist** when the page renders: `auth`'s login
issues it; an app that signs its users in some other way calls `Csrf::ensure` in its page handler.
Off by default only because an app whose writes carry no cookie (a gate over another credential)
needs no token; full design in [AUTH.md §7](AUTH.md).

## Validation & transforms

Create/update pipeline (hooks optional):

1. Parse JSON object (else 400).
2. Select writable columns (ignore read-only / hidden / PK-on-create / unknown).
3. **Coerce** each field to its logical type (mismatch → field error).
4. Field `validate(&coerced)` → field errors.
5. `MetaModel::validate_row(&map)` → cross-field errors.
6. Any errors → `Error::Validation` (**422**), no write; as a response it is plain text, `field: message; …`.
7. Apply `on_write` (e.g. hash).
8. In one transaction: write scalars, then relation ops.
9. Reload, apply `on_read`, serialize.

Order is **coerce → validate → transform**.

### A column's way in and out

A value passes through up to three layers, and only the outer two take your code:

| Layer | Stored → page | Typed → stored | Configured on |
|---|---|---|---|
| **Storage codec** — every surface: UI, CSV, your own `Engine` calls | `on_read` | coercion, `blank_is_null`, `validate`, then `on_write` | the model (`MetaField`) |
| **Typed text** — the form and CSV, one shared reading | built in by type: a datetime in the caller's zone, a relation as its id(s), else the value as text | built in by type: numbers and JSON parsed, a datetime read in the caller's zone, the blank rules below | the model (`display`: `.datetime()`, `.textarea()`, …) |
| **Display** — the table's cells and the one-row views only | built in by type (a bool badge, a relation's label), or the field's `format_cell` / `format_view` | — | the model (`MetaField`) |

- **The codec is an inverse pair.** `on_read`'s output is what *every* read returns, the edit form
  included, so saving an untouched form writes `on_write(on_read(stored))`. A phone stored as digits
  and shown as `+420 123 456 789` is a codec (`on_write` strips the formatting); a masked phone is
  display and belongs in a formatter, which no form sees. Both run *after* coercion, so they work in
  the column's logical type — a codec can't turn an integer column into text.
- **The form and CSV read typed text the same way**, so a blank input and a blank cell mean the same
  thing: on a text column `""` (stored as `NULL` on a nullable one unless `blank_is_null` is off), on
  anything else (a number, a bool, a date, a `.datetime()`) `NULL` when nullable and otherwise "not sent" (the default on create, unchanged on
  update); a write-only column left blank keeps its value. The input itself is chosen by `display`
  and the type, and it round-trips with the reading — which is why there is no per-form transform
  hook: a pair of app closures that weren't exact inverses would corrupt the row on every save.
- **Display is one-way.** `format_cell` and `format_view` are HTML for a page and never reach a form
  or a file; `display` is the setting that changes every surface at once (an integer column shown,
  typed and exported as a datetime).

```rust
post.field("title").validate = Some(Box::new(|v| {
    if v.as_str().unwrap_or("").trim().is_empty() { Err("Title cannot be empty".into()) }
    else { Ok(()) }
}));
post.validate_row = Some(Box::new(|fields| {
    let mut errs = relativelylight::crud::ValidationErrors::new();
    if fields.get("title") == fields.get("body") { errs.general("Title and body must differ."); }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}));
```

Field errors render under the field; `errors[]` are cross-field/banner errors.

### Nullable columns: `""` vs `NULL`

Nullability is read from the entity (`ColumnDef::is_null()`) into `MetaField::nullable`, reported in the
column description (`Column::Field { nullable: true, .. }`), which is how the form knows a blank
number means `null` here and "leave it alone" elsewhere.
It also decides what an **empty** submitted string means:

| Column | Submitted `""` | Stored |
|---|---|---|
| nullable text/uuid/date/datetime | "nothing here" | `NULL` |
| `NOT NULL` | the empty string | `""` |

The canonicalization happens in the engine (right after coercion, before validators and `on_write`), so
**every** writer gets it — the admin UI, your own `Engine` calls, a CSV import. Without it a column ends up `NULL`
for some rows and `""` for others, and every later `is_some()` check becomes a trap: that is exactly how
an account created in the admin panel could end up with `sso_provider = ""` and never log in again
(AUTH.md §5b). Two consequences worth knowing:

- Validators see the canonical value, so a `validate_str` predicate gets `null` (which passes —
  nullability is the column's concern) instead of `""`.
- A `NOT NULL` column is untouched, which is what keeps `MetaField::password()`'s blank-means-no-password
  behaviour working.

Set `field("x").blank_is_null = false` where an empty string is a value you mean to keep distinct from
absent.

### Required columns

`MetaField::required` is introspected as **NOT NULL, no default declared on the entity, and not the
primary key** — the three facts that make an omission a database error rather than a legitimate blank. It
is reported as `Column::Field { required: true, .. }`, marked with a red `*` in the form (a field with
a `default` is pre-filled instead — so `MetaField::password()`, whose blank means "no password", gets no
marker), and **enforced by the engine**:

| Write | Field | Result |
|---|---|---|
| create | absent | a validation error on `title`, shown beside that field |
| create or update | explicit `null` | refused — nulling a `NOT NULL` column can never succeed |
| update | absent | fine: absent means "leave it alone", so partial updates still work |
| either | `""` | fine — `required` means **present**, not non-empty |

Two ways out where introspection guesses wrong:

- `field("x").required = false` — needed when the **database** has a default the entity doesn't declare
  (`DEFAULT now()` in DDL rather than `#[sea_orm(default_value = ..)]`); SeaORM can't see it.
- `field("x").read_only = true` (or `hidden`) exempts it automatically, since a caller then has no way to
  supply it. That is what spares a `created_at`/`updated_at` filled by an
  `ActiveModelBehavior::before_save` hook — **provided you mark it read-only**, as both examples do. An
  app that registers such an entity without doing so will start seeing `422`s on create.

`required` describes presence only. For "must not be blank", add `validate_str(validate::non_empty)`.

**Who fills a `created_at`, then?** Not the database and not the engine — a SeaORM
`ActiveModelBehavior::before_save` hook, in Rust, during the insert (that is how `auth_user.created_at` /
`updated_at` work). The chain for a column the client leaves out entirely: the field is `read_only`, so the
engine skips it *and* exempts it from `required`; the backend builds the `ActiveModel` without it; the hook
stamps it; the row comes back with the value. There's a test that runs exactly that against a real database,
and a second half asserting the hazard — **forget the `read_only` and the create is refused**, because from
the engine's side a hook-filled column is indistinguishable from one nothing fills. (`updated_at` is
restamped on every save by the same hook, which is why `auth`'s login flow bumps `last_login_at` with a
set-based `update_many` instead: that path doesn't run `ActiveModelBehavior`, so a login doesn't count as a
content change.)

One gap this deliberately doesn't cover: a `NOT NULL` column with no default that is **hidden or read-only**
*and has no hook* can't be created at all, and still fails at the database. `required` can't help, because a column filled by
an `ActiveModelBehavior::before_save` hook looks identical to one nothing fills — so refusing the write
would break the hook case. If creates on a model fail with a database `NOT NULL` error, look for a hidden or
read-only column with nothing filling it. (This is why the timezone demo has its own `event` table in
`examples/model` rather than reusing `post`: hiding `post`'s `NOT NULL` `body` and `author` to get a
one-timestamp form made the form unable to create anything at all.)

### Enumerations: a closed set of values

`MetaField::options` is the list of values a column accepts — empty for everything else. It is
**introspected** from `ColumnType::Enum`, so an enum column needs no per-model code:

| Where | Effect |
|---|---|
| admin form | a `<select>` instead of a free-text input (with a blank choice where the column is nullable or not required) |
| metadata | `Column::Field { options, .. }`, non-empty only for columns that have a set |
| CSV | an unknown value is rejected on import like any other invalid cell |
| write path | membership checked before your own validator → a field error `must be one of: …` (422) |

Values match **exactly** — they are the `string_value`s, not the Rust variant names; database enums are
case-sensitive.

**Which shape.** The variants come from the *entity's* column type, not from the database. A
`DeriveActiveEnum` with `db_type = "Enum"` reports `ColumnType::Enum`, so its variants are introspected; one
with `db_type = "String(..)"` reports a string column and needs [`options_from`](#a-string-backed-enum). What
`db_type = "Enum"` costs depends on the backend:

| Backend | `db_type = "Enum"` | Pick it when |
|---|---|---|
| SQLite | a text column, as before — there is no enum type, and sea-query adds no cast | always: it is free |
| Postgres | a **real enum type**: every value is cast to it (`CAST($1 AS post_status)`), so the type must exist (`CREATE TYPE … AS ENUM`) — over a `TEXT` column the write fails with *type does not exist* | you want the database to enforce the set, and accept a migration (`ALTER TYPE … ADD VALUE`) for each new variant |
| MySQL | no cast, so it works over a `VARCHAR` column too; a table SeaORM creates gets `ENUM(…)`, altered for each new variant | always over a text column; for an `ENUM(…)` column, as Postgres |

So on SQLite, moving a text column to `db_type = "Enum"` changes the entity, not the data (the column stays
`TEXT`; `enum_text`, still text, when SeaORM creates it). On Postgres, a set that grows often — or a column
that is `TEXT` in the database — is the string-backed case below: a new variant is then a code change only,
and the database no longer refuses other values; the app's check does. An app that develops on SQLite and
runs on Postgres takes the Postgres row.

`examples/model` uses `db_type = "Enum"` for `post.status`, so neither `examples/crud` nor
`examples/adminpanel` declares anything:

```rust
#[derive(Clone, Copy, Debug, PartialEq, Eq, EnumIter, DeriveActiveEnum, Serialize, Deserialize)]
#[sea_orm(rs_type = "String", db_type = "Enum", enum_name = "post_status")]
#[serde(rename_all = "lowercase")] // ← must agree with the string_values
pub enum Status {
    #[sea_orm(string_value = "draft")]     Draft,
    #[sea_orm(string_value = "review")]    Review,
    #[sea_orm(string_value = "published")] Published,
}
// in the Model:
pub status: Option<Status>,
```

**The serde names must agree with the `string_value`s.** The engine reads a row through the model's
`Serialize`, while options, filters and writes use the stored values; a variant serialized as `"Draft"` would
show as a value outside the set — an edit form with nothing chosen. Use a `rename_all` that produces the
`string_value`s, or `#[serde(rename = "…")]` per variant.

<a id="a-string-backed-enum"></a>**A string-backed enum the schema sees as text** — `db_type = "String(..)"`,
or a model field kept as `String` (what `sea-orm-cli` generates from a text column) — has no variants to
find: the crate sees the column type, not the field's Rust type. Take the list from the enum rather than
repeating it:

```rust
post.field("status").options_from::<Status>(); // its string_values, in declaration order
```

`options_from` accepts only `rs_type = "String"`; an integer-backed enum would offer `0`, `1`, … with no
labels. Or set the list by hand — that works on *any* column, since the widget and the check key off the
list, not the logical type, so it is also how you close a set that isn't an enum in Rust at all:

```rust
post.field("status").options = vec!["draft".into(), "review".into(), "published".into()];
```

<a id="option-labels"></a>**Showing an option by a label.** The UI shows an option as stored —
`in_progress` — unless the field says how to show it. A label is display only: it appears in the
form's select or radios, table cells, the View dialog, filter menus and their chips, and a pinned
set's choices. The database, the URL (`filter[state]=in_progress`), the posted form, the CSV (both
ways) and the write check's message keep the stored value, so a label can be reworded without a
migration.

From the enum itself, with SeaORM's `DeriveDisplay` (each variant's name, or its `display_value`):

```rust
#[derive(…, DeriveActiveEnum, DeriveDisplay)]
#[sea_orm(rs_type = "String", db_type = "Enum", enum_name = "order_state")]
pub enum State {
    #[sea_orm(string_value = "new")] New,                                           // "New"
    #[sea_orm(string_value = "in_progress", display_value = "In-Progress")] InProgress,
    #[sea_orm(string_value = "done")] Done,                                         // "Done"
}

order.field("state").options_from_display::<State>();   // the options and their labels
```

Or by hand, on any closed set; an option left out shows as stored:

```rust
order.field("state").option_labels([("in_progress", "In-Progress")]);
```

`examples/crud` shows a post's `review` status as "In review" this way. A field's `format_cell`
still gets the stored value, and wins over the label in its column.

<a id="money"></a>
### Money: exact decimals

A `NUMERIC` / `DECIMAL` column (`ColumnType::Decimal` or `Money`) is `LogicalType::Decimal`: its
field is a `rust_decimal::Decimal`, and the value goes from the form to the database and back
**without passing through an `f64`**. `0.1 + 0.2` is `0.3`, a price typed `1234.56` is stored as
`1234.56`, and a quantity of `0.3` hours is never `0.29999999999999999`. There is nothing to
configure. SeaORM's `with-rust_decimal` (one of its defaults) is always on in the crate.

```rust
#[sea_orm(column_type = "Decimal(Some((10, 2)))")]
pub price: Decimal,          // NUMERIC(10, 2)
pub weight_kg: Option<Decimal>, // NUMERIC, any scale
```

- **A decimal is its text**, everywhere a value is JSON: a row (`"price": "12.50"`), the body of a
  write, `FmtCtx::value()` and `on_read` / `on_write`, the CSV cell and the edit form's input. This
  is `rust_decimal`'s own serde form. A JSON number would be an `f64` to most readers, including
  `serde_json`, so the crate never produces one. A write may still carry one (`"qty": 7`), which is
  read as the text it prints as. A validator reads the value with `crud::parse_decimal`, not
  `as_f64()`.
- **What is accepted**: an optional sign, digits and at most one decimal **point**: `12`, `-0.30`,
  `.5`. There is no decimal comma, no thousands separator and no exponent. `1,5` is one and a half
  in Prague and fifteen in London, and a CSV cell can't say which. Anything else is the field's
  error, `expected a decimal number, like 12.50`, on the form and in an import's row report, and
  nothing is written. The value is never rounded. A value with more digits than a `Decimal` holds
  (about 28 significant digits) is refused.
- **The column's precision and scale are enforced by the crate**, with a readable error. PostgreSQL
  would round `1.234` into `NUMERIC(10, 2)` as `1.23`, and answer a value too large with a bare
  "numeric field overflow". So `1.234` there is `at most 2 decimal places`, and `123456789.5` is
  `too large: at most 8 digits before the decimal point`. Trailing zeros don't count: `1.500` fits.
  An unconstrained `NUMERIC` takes any scale.
- **The form input** is a text input with `inputmode="decimal"` (the numeric keyboard on a phone)
  and a `pattern` of the rule above. It is not `type="number"`, whose spinner steps by 1 and whose
  value a browser may read as a float. A range filter's bounds are number inputs with `step="any"`,
  read server-side by the same rule.
- **Filters, ranges, sort and search compare numbers.** `filter[price]=0.30` is bound as a decimal
  and finds a stored `0.3`. A value that isn't a decimal matches nothing. `9.5` sorts before
  `10.25`. Search matches the number as the database prints it.
- **On SQLite a decimal is a `REAL`.** SQLite has no exact type: under SeaORM's schema
  (`real(10, 2)`) a value is kept as a float, and SeaORM reads it back through one. It is exact to
  15 significant digits, and the scale isn't kept: `12.50` reads back as `12.5`, the same number.
  Format the cents in `format_cell`, as `examples/crud` does (`{d:.2}` on the parsed value). A
  hand-written `NUMERIC` column (NUMERIC affinity) stores a whole number as an INTEGER, which
  SeaORM can't read into a `Decimal` at all: use `REAL` affinity there. PostgreSQL keeps every
  digit and the scale.
- **`rust_decimal` only.** A `BigDecimal` field (`with-bigdecimal`) is not supported. Its write is
  refused with `invalid value`, never stored through a float. An `f64` field mapped to a `Decimal`
  column is refused the same way: make the field a `Decimal`.

`examples/crud` has a price list at `/product`, with a money column and a weight.

### When the database refuses a write

Some rules only the database can keep: a unique index, a foreign key, a `CHECK`, a trigger that
looks at another table (a work order's address must be one of its airline's, which a link table
says). When one refuses a write from a `Form`, a `Table`'s dialog or the picker's create form, the
form comes back as it does for a validator's refusal: `Outcome::Invalid`, `422`, the dialog
reopened, the operator's input still in it, nothing committed and nothing audited.

The message goes **under the field** the database names, when the form shows that field, and in
the **banner** otherwise. PostgreSQL names the column for a unique violation on one column (from
its key) and for a trigger that sets one; it names none for a key of several columns or a `CHECK`
on the table, and SQLite never names one, so those go in the banner. A column is matched to the
field of that name, or to the to-one relation whose foreign key it is.

The words are the app's, per constraint:

```rust
work_order.constraint_message("work_order_customer_address", "The address must be one of the airline's own.");
```

```sql
-- the trigger names both: the constraint finds the words, the column the field
RAISE EXCEPTION 'address % is not operator %''s', NEW.customer_address_id, NEW.operator_id
  USING ERRCODE = 'foreign_key_violation', COLUMN = 'customer_address_id',
        CONSTRAINT = 'work_order_customer_address';
```

Without them the form says **"already used"** for a unique violation and **"refused by the
database"** for anything else (in the banner: "Another row already has this value." / "The
database refused this change."). The form never shows the database's own message: it names
tables and constraints, and a trigger's text is written for whoever reads the log. It is on the
`Conflict` (`db_message`) for the app to log. A unique index names its constraint too
(`CREATE UNIQUE INDEX tag_name …` is `tag_name`), so it can have words of its own; SQLite names
none, so there only the defaults apply.

Only a write from a form is shown this way. `Engine::create` / `update` still return
`Err(Error::Conflict(c))`, with `c.kind` (`Unique`, `ForeignKey`, `Check`), `c.constraint`,
`c.column`, `c.field` and `c.message`, so an app's own handler can tell the cases apart. A CSV import is
unchanged: the file applies nothing, and the row's line in its report carries the database's
message, as it always has.

## Columns

`Engine::columns(slug) -> Vec<Column>` is the structural description the UI renders from — and the
thing to read if you are writing your own screens or your own API.

```rust
pub enum Column {
    Field {
        name: String, logical_type: LogicalType, read_only: bool, write_only: bool,
        create_only: bool, nullable: bool, required: bool, options: Vec<String>,
        option_labels: Vec<(String, String)>, label: Option<String>,
        description: Option<String>, default: Option<Value>, display: Option<FieldDisplay>,
        sortable: bool, format_cell: Option<Fmt>, format_view: Option<Fmt>,
    },
    Relation {
        name: String, target: String, cardinality: Cardinality,
        fk_column: Option<String>, read_only: bool,
        label: Option<String>, description: Option<String>, sortable: bool,
        links: Option<bool>, create: Option<bool>, picker_threshold: Option<u64>,
    },
}
```

Columns are **ordered**: a to-one relation appears in place of its FK column; inverse/N:M relations
are appended; hidden columns are omitted. `sortable` says whether `?sort=<name>` is accepted (false
for `Json`/`Other` fields, and for a relation whose target's label isn't known in SQL).

Each variant is one arm of the renderer's `match`, which is the point of doing this in Rust: adding a
`LogicalType` or a `FieldDisplay` is a compile error in every place that must handle it, where the
previous design dispatched on strings in JavaScript that no compiler read.

## CSV import/export

A thin layer over the `Engine` — every imported row goes through the same coerce/validate pipeline
as a form. The table's Import and Export use it; an app with its own UI calls `crud::export_csv` /
`crud::import_csv` with the same columns.

- **Export:** `Table::csv(&headers, &state)`, which the toolbar's Export link asks for by putting
  `?format=csv` on the page's own URL — so your read handler answers it (three lines; see the
  examples). It applies the view's search, filters and sort, unpaginated: **you export exactly what is
  on screen.**
- **Import:** the same menu's "Import CSV…" opens a dialog (`?import=1`) with two independent
  actions — **upload a file**, or **paste the rows** — each with its own button. Both post
  `_op=import`, and `submit` applies them identically from there.

**The file goes straight to the server** as `multipart/form-data`; no JavaScript reads it first.
That matters for exactly the cases where an import is hard: an unusual encoding, a file too big to
percent-encode into a text field, bytes the browser would mangle. The server has the bytes and can
say precisely what is wrong with them. Three things follow:

- **Encoding.** A UTF-8 BOM (what a spreadsheet writes) is stripped. Anything that isn't UTF-8 is
  **refused by name** — "isn't valid UTF-8 (byte 41) — re-save it as UTF-8" — rather than guessed at,
  because nobody sees the file before it applies and mojibake in the database is worse than a retry.
- **Size.** The body reaches your handler through axum's `DefaultBodyLimit` (2 MB). Raise it on that
  route with `DefaultBodyLimit::max(…)` if imports are larger.
- **CSRF.** The token rides in a part of the multipart body. `submit` reads it from there, and so
  does the [`csrf::enforce`](AUTH.md) layer, so a route that accepts uploads can sit behind the
  layer like any other. The layer holds the body to find the token, bounded by
  `Csrf::max_upload` (16 MiB by default) — set that a little above the largest upload you accept.

**A refused import reopens the dialog**, with the per-row report in its banner (`line 4: title:
required`) and the rows back in the paste box however they arrived — so a bad cell is fixed in
place rather than by re-picking a file. Since an import is all-or-nothing, redirecting to an
unchanged list would look exactly like an import that had worked.

Format (round-trippable): header = column names (write-only omitted); field → scalar; a `datetime`
field → `YYYY-MM-DD HH:MM` **in the caller's timezone**, so the file agrees with the screen (see
[TIME.md](TIME.md)); to-one → the target id (blank if none); N:M → ids joined with `|` (e.g. `1|3`).
On import a row **with** a PK value updates that row, **without** creates one; read-only columns are
ignored, and datetimes are read back through the same zone.

**Import is all-or-nothing.** One backend transaction covers the whole file, so a file that fails on line
40 leaves the first 39 rows unapplied — you fix the spreadsheet and re-upload it, rather than hunting for
which half landed. Two details follow from that:

- **Every invalid row is reported in one pass.** Validation runs across the whole file *before* the
  transaction opens, so four bad cells come back as four errors, not one per re-upload. Each carries its
  1-based CSV line and the offending column (`"title: required"`, not "invalid row").
- **A database-level failure can only be found by trying**, so a unique-constraint violation or a missing
  update target aborts at that row and rolls the rest back. The report then names that one row.

Under the hood this is [`Accessor::write_batch`], added because a transaction lives *below* the backend
seam: the engine cannot open one, so looping over `create` could never be atomic however carefully it was
written. A backend without transactions inherits a default implementation that applies rows one at a time
and stops at the first failure — not atomic, and documented as such; the SeaORM backend overrides it.

[`Accessor::write_batch`]: https://docs.rs/relativelylight/latest/relativelylight/crud/trait.Accessor.html#method.write_batch

## Web UI

One implementation behind every component:

- [`Table`](#table) — one entity: search, sortable headers, filters, a pager, CSV, bulk delete, and a
  create/edit dialog.
- [`Form`](#form--a-standalone-createedit-form) — the same form standalone, for your own pages.
- [`Admin`](#admin--a-whole-admin-in-one-component) — a side panel over many `Table`s.
- [`Picker`](#picker--choosing-from-a-large-relation) — the page inside the dialog that edits a
  relation too large for a `<select>`, and that [creates the missing row](#creating-the-missing-row)
  behind a relation field's "+ New", and that [shows the linked row](#viewing-the-linked-row) behind a
  relation's label.
- [`RelationField`](#relationfield--the-relation-input-in-a-form-of-your-own) — one relation's input
  (a `<select>`, or the picker past the threshold) for a `<form>` you write yourself.

All of them return **HTML fragments**: your app owns `<html>`, the Bootstrap 5 stylesheet and the
layout. There is no JavaScript framework and no JSON in between. The one piece of client-side state
is the [picker](#picker--choosing-from-a-large-relation)'s working selection while its dialog is open.

```rust
let html = Table::new(&engine, "post")
    .title("Posts")
    .per_page(20)
    .filter("author")
    .sort("title")
    .render_for(&headers, &state).await?;
```

**What to put in your shell:** Bootstrap 5's CSS, and `crud::CSS` — a few dozen lines Bootstrap
doesn't cover (mostly the `<dialog>`, whose own `.modal` assumes Bootstrap's JavaScript). It also
turns on **cross-document view transitions**: since every control is a link and every write a
`POST` → `303` → `GET`, each is a new page, and a browser that supports them cross-fades from one to
the next instead of flashing white (a rejected save too: what didn't change fades into itself, the
messages fade in). It applies to every same-origin page carrying the stylesheet, is off under
`prefers-reduced-motion`, and an app opts out with `@view-transition { navigation: none; }` after
it. And, on
every page with a table or a form, `crud::JS`: it makes the dialogs real modals (see
[Dialogs and Esc](#dialogs-and-esc)) and drives the [picker](#picker--choosing-from-a-large-relation).
Everything works without it, only plainer:

```html
<link href="…/bootstrap.min.css" rel="stylesheet">
<style>{{ css|safe }}</style>      <!-- pass relativelylight::crud::CSS -->
…
<script>{{ js|safe }}</script>     <!-- relativelylight::crud::JS, at the end of <body> -->
```

### How it works

Three rules, and the rest follows.

**The URL is the state** ([above](#the-url-is-the-view)). Page, sort keys, filters, the search term,
which entity is active and which row is being edited all live in the query string, so every view is a
link you can bookmark, mail, or put in a runbook.

**Dialogs are `<dialog open>`, rendered server-side.** `?edit=7` renders the list *and* the open
dialog in one response. A rejected write re-renders the same dialog with the messages beside the
fields and the operator's input still in them. `<dialog open>` is displayed, not modal: without a
script there is no Esc and the page behind stays clickable (the backdrop is `crud::CSS`'s).
`crud::JS` makes it a real modal ([below](#dialogs-and-esc)).

**Writes are POST → 303 → GET.** `submit` returns a relative target (`?page=2#row-7`), so the browser
lands back on the row that changed.

**What a write did is reported once, in the URL.** A delete or an import redirects with
`?done=deleted:17` / `?done=imported:120,3`, which the next render turns into one Bootstrap alert
above the table and then forgets — a refresh doesn't repeat it, and a second tab can't see it,
because there is no server-side flash to get out of step. A create or an update reports nothing: the
redirect already lands on the row it changed, and an alert on every save is noise.

### Dialogs and Esc

With `crud::JS` on the page, every dialog the crate draws is a real modal: the table's own
(`?new`, `?edit=7`, `?show=7`, `?import=1`) and the ones over a relation (the picker, "+ New", a
linked row and its Edit). That means:

- **On top, and the page behind is out of reach** until it closes.
- **Focus starts where the work is:** the first field of a form, else Close.
- **Esc closes the top dialog**, as its ✕ does. For the table's own, that follows the ✕ link back to
  the list, since the dialog is in the URL. Esc inside a dialog's page (the iframe of a relation
  dialog) works the same.
- **A changed form is guarded.** If anything in the dialog's form differs from when it loaded, or
  it came back with errors (so it holds what was typed before), the first Esc keeps it open and the
  footer says *Unsaved changes — press Esc again to discard*. A second Esc within 3 seconds
  discards. Cancel and ✕ always close at once. A select's open list, a date picker or autofill take
  their own Esc first and close only themselves.

Without the script, the dialogs work as before: displayed, closed by ✕ or Cancel.

**If it conflicts with your page**, for example your own Esc handler or a Bootstrap JS modal that
should stay on top, mark an ancestor of the table `data-rl-modal="off"`. Its dialogs then stay as
rendered; the relation dialogs are unaffected.

### The two handlers

Reads stay your route, so you keep your own shell, your own login redirect and your own error pages.
Writes post back to that same path:

| | |
|---|---|
| `render_for(&headers, &state) -> Result<String>` | the fragment. Consults the model's gate: `401`/`403` rather than rows a caller may not read, and write controls only for a caller who may write |
| `submit(&headers, ip, &body, &state) -> Result<Outcome>` | CSRF → gate → apply → audit. `Outcome::Done(url)` to redirect to, or `Outcome::Invalid(state)` to re-render. `body` is **raw bytes** (`axum::body::Bytes`), because a CSV upload is a file |
| `csv(&headers, &state) -> Result<String>` | the view as CSV, when `state.csv` is set |

Both are `async`, and both take the request's headers — which is how the timezone cookie, the session
cookie and the CSRF token reach the render. The full worked shape is in the [README's quick start](../README.md#quick-start)
and in the examples.

### `Table`

| Builder | Effect |
|---|---|
| `title` / `description` | heading and a muted subtitle |
| `search(bool)` | the search box (default on) |
| `pagination(bool)` / `per_page(n)` | the pager (default on, 30); off shows the first `per_page` rows only |
| `per_page_choices([…])` | the sizes the toolbar offers (default `[10, 30, 100, 250]`; empty hides the control) |
| `per_page_max(n)` | the largest page this table will fetch, however large a `?per_page=` asks for (default **2,000**) |
| `detail(bool)` | the per-row **View** action and its read-only dialog (default on) |
| `create` / `edit` / `delete` / `bulk_delete` / `import(bool)` | each write action, separately (default on) — see *Which controls a table offers* below |
| `export(bool)` | the **Export CSV** link, and `Table::csv` (default on) |
| `read_only(bool)` | every write off, for anyone; export stays |
| `confirm(bool)` | an `onclick` confirm on destructive buttons (default on) |
| `columns([…])` | which columns the **table** shows, and in what order (default: all of them) |
| `fields([…])` / `omit([…])` | which columns the **dialog's form** shows, and in what order |
| `sort(col)` / `sort_desc(col)` | the default sort, used until the URL says otherwise |
| `filter(name)` | a filter `<select>` in the toolbar, for a column or a relation (a to-many one too: the rows linked to the chosen target row) |
| `fixed_filter(name, value)` | a filter **pinned** to one value, with no control — a table *about* that value, whose writes stay inside it ([below](#a-pinned-filter)) |
| `range_filter(col)` | **from/to** inputs in the toolbar, `>=`/`<=`; dates in the viewer's zone for a `.datetime()` column ([below](#range-filters)) |
| `fixed_in(name, values)` | a pin to a **set**, `name IN (…)`, with no control; writes must stay in it, and an empty set means no rows ([below](#a-pinned-set)) |
| `initial(field, value)` | pre-fill the **create** dialog for this request ([`Form::initial`](#initial-values)) |
| `dom_id(id)` | namespaces the fragment's id, so two tables of one entity can share a page |

**Every filter in force is chipped**, whether the table declared a control for it or not — one
arriving from an `Admin`'s shared control, or typed into the URL, is still narrowing what is on
screen and still says so.

**Filters narrow everything at once.** Because the choice is in the URL, it applies to the listing, the
CSV export and "delete all matching" alike — no button can act on a wider set than the one on screen —
and it shows as a chip above the table, because a narrowed table that looked like a whole one is how
an operator concludes their rows were deleted. A pinned or shared filter's chip has no ✕: it isn't
that table's to clear.

**`columns` is the table's own**: a column left out of it is still edited in the dialog and still
exported to CSV, and a name it doesn't recognise is a render-time error naming it.

```rust
Table::new(&engine, "invoice").columns(["number", "customer", "due", "total"]) // not the other sixteen
```

**How a field or a row is shown** (a link to the record's page, a shortened text, a row's colour)
is the model's, not a table's: [display formatters](#display-formatters--how-a-field-is-shown) on
the field and [`row_class`](#entity-wide-settings) on the entity,
declared once and used by every table of it.

**Relations in the form.** A relation whose target has at most its threshold of rows renders as a
`<select>` (to-one) or a multi-select (to-many) of every target row. Above that, and if
the app serves a [picker](#picker--choosing-from-a-large-relation), the field shows its selection as
badges and edits it in a dialog. Without a picker it stays a `<select>` of every row, however long:
the threshold depends on data, so failing past it would break a working page the day a table grew.
A to-many always lists **every** row it lists at all, because a posted multi-select replaces the
relation set and a linked row the list left out would be unlinked by an unchanged save.

The threshold is `Engine::picker_threshold(n)` (default 50) for every relation, and a relation's own
`MetaRelation::picker_threshold(n)` overrides it. It belongs to the relation, so every form that
edits it (a `Table`'s dialog, a `Form`, a `RelationField`) decides the same way.

The options are the target's rows, so they answer to the **target's** gate: a caller who may not
list the target gets the field's current selection, read-only, and nothing to choose from. Any posted
id that names no row of the target, to-one or to-many, is refused as a field error before the write
reaches the backend.

**A filter control is always a `<select>` of every value**, whatever the size of its target — the
threshold doesn't apply. A filter exists only because the app declared it (`Table::filter`,
`Admin::filter`), so a menu too long to use is the app's to fix: drop the control, or pin the value
with `fixed_filter`. Its "all" option posts `*`, because an empty `filter[x]=` already means "rows with
none". A value in force that the list lacks — a stale id in a link — is still added and selected:
with nothing selected the browser would show "all", and the control would name a filter the table
isn't using. A chip always shows the target's **label** (`Author: Ada Lovelace`), resolved by an
exact id lookup, rather than the id the URL carries.

<a id="a-pinned-filter"></a>**A pinned filter.** `fixed_filter("zone", id)` makes a table that is
*about* one value — a parent's child rows on the parent's own page. `name` is a field or a to-one
relation: a pin is written into each save, which a to-many can't take (it would replace the row's
links), so pinning one is a render-time error. The value shows as a chip with no control, and it
holds for everything the table does:

- **Listing, export, bulk delete** act on the pinned rows only.
- **The create/edit form doesn't render the column.** A create is written with the pinned value, an
  update keeps it, and a value posted for the column anyway is overwritten — so a row can't be
  created elsewhere or moved out. A required pinned column doesn't make the create form
  unsatisfiable: the table supplies it.
- **A row outside the pin is not found here** (`404`): `?edit=` or `?show=` with its id, a one-row
  delete, an update, and a CSV import row naming its key — which rejects the file, as any bad row
  does. Import rows without a key are created with the pinned value.

It is still not an authorization boundary: another surface over the same entity (an `Admin`, an
unpinned table) isn't pinned, and an app's own handler isn't either. Who may write at all is the
gate's decision. An `Admin` shared [`filter`](#addressing-a-model) narrows the view only.

<a id="a-pinned-set"></a>**A pinned set.** `fixed_in("zone", ids)` pins a table to rows whose column is
**one of** a set: the zones this operator manages, the statuses one queue works on. `name` is a field
or a to-one relation (values are then the target's ids), and the set is usually computed per request:

```rust
let mine: Vec<String> = managed_zones(&db, &who).await?;      // ["1", "3"]
Table::new(&engine, "record").fixed_in("zone", mine)
```

It holds for reads and writes the way `fixed_filter` does: listing, export and bulk deletes act on
the set's rows; a row outside it is not found (`?edit=`, `?show=`, a one-row delete, an update, an
import row naming its key). The difference is the form: the column **is** rendered, as a `<select>`
of the set and nothing else (no blank option; a relation's choices show the target's labels). A
create, an update or an imported row must carry a value in the set, or it is refused beside the
field, with the typed input kept — an update can't move a row out of the view. An `Option` column
pinned to a set never takes `NULL` through this table, since blank isn't in the set.

**An empty set means no rows**, never "no restriction": a permission lookup that comes back empty
shows an empty table. With nothing a new row could hold, `+ New` and Import are not offered, and a
posted create is refused (`403`). The chip lists the set (`Zone: one.example., three.example.`) with
no ✕. A `filter[zone]=` in the URL can narrow inside the set, never widen past it. It is not an
authorization boundary on its own, any more than `fixed_filter` is.

<a id="range-filters"></a>**Range filters.** `range_filter("published_at")` adds a pair of inputs to
the toolbar, "from" and "to", narrowing the table to `>=` the one and `<=` the other. Either may be
left blank for an open end. They ride in the URL like any filter
(`?filter[published_at][from]=2026-11-01&filter[published_at][to]=2026-11-30`), so the range applies
to the listing, the export and "delete all matching" alike, and it shows as a chip whose ✕ clears
both ends.

| Column | Inputs | Compared as |
|---|---|---|
| integer with `.datetime()` | dates, **in the viewer's zone** | Unix seconds: "from" is the first second of that day there, "to" the **last** — the day is inclusive |
| `Int` / `Float` | numbers | numbers |
| `Decimal` | numbers (`step="any"`) | exact decimals: `9.50` to `10.25` holds both ends ([Money](#money)) |
| `Date` | dates | dates, bound as dates (a bound that is no date matches nothing) |
| `Text` | text | the database's collation |

So from 2026-11-01 to 2026-11-30, read by someone whose `rl_tz` is Europe/Prague, is every second
of November in Prague: a row stamped 23:30 on the 30th is in, one at 00:30 on 1 December is not.
The same URL in UTC is a different hour of the same days. A DST day is as long as it really is.
Any other column (a relation, a boolean, JSON, a native date-time) is a render-time error naming
it; an instant to range by is a `.datetime()` column ([TIME.md §1](TIME.md#1-storage-model)). A
bound the column can't read (`from=lots` on a number) applies nothing, and gets no chip, rather than
being compared as something else. A range only applies on a table that declared it: the same
parameters in another table's URL are ignored, and an `Admin` doesn't carry them between entities.

**The read-only row.** Every table offers a **View** action per row, opening `?show=<pk>` — a dialog
listing *every* published column, not just the writable ones. It is the only way to see a generated
id, a hook-stamped `created_at`, or a column `columns([…])` leaves out of the listing, and the only
row view a caller who may not write gets at all. Values come from the same renderer as the cells, so
relations show labels and datetimes are in the caller's zone; a field's `format_view` replaces that.
Write-only columns are left out — the backend never returns one, so the row would be blank beside
"Password". `detail(false)` removes it: the button, and the dialog — a `?show=7` typed into the URL
renders the plain listing without reading the row.

<a id="your-own-view-page"></a>**Your own view page.** The dialog's layout is fixed (a label/value
list). The model's [`view_path`](#entity-wide-settings) replaces **the
row's own view** with a route of the app's: a row whose blob or JSON decodes into a chart or an
image, its related rows, anything async. It is not the way to a record's workflow page: that is a
link on its identifier ([linking a row to the app's own page](#linking-a-row-to-the-apps-own-page)),
which leaves View meaning View. With `post.view_path("/post/{id}")` every table of posts draws only
the link, and `?show=` opens nothing there (`detail(false)` still wins and removes the button); a
relation's link to a post goes there too without the script. Point it at a page of your own, not at
a table's `?show=`, which it turns off. The page is yours, and so is its gate: `Engine` is ungated,
so ask `engine.decide("post", Operation::Read, &headers)` before `engine.get("post", &id)` — the
check the table makes before its own dialog. (Example: `crud`'s `/post/{id}`.)

**Which controls a table offers.** A write control is drawn when **its switch is on and the model's gate allows its operation** to this
caller: `+ New` and Import ask `Create`, Edit asks `Update`, the deletes ask `Delete`. A switch that
is off is also a refusal — `submit` answers a posted write it doesn't offer with `403` before the gate
is asked, so a hidden button can't be reached by posting its name. The gate stays the authorization
boundary; a switch only narrows what this surface does.

| Switch | Removes |
|---|---|
| `create(false)` | `+ New` and the `?new=1` dialog |
| `edit(false)` | each row's Edit, the `?edit=` dialog, and the View dialog's Edit button |
| `delete(false)` | every delete: the row's Delete and the bulk ones |
| `bulk_delete(false)` | the row checkboxes, "Delete selected" and "Delete all N matching"; the row's Delete stays |
| `import(false)` | "Import CSV…" and the `?import=1` dialog |
| `export(false)` | "Export CSV"; `Table::csv` returns `403` |
| `read_only(true)` | all the write switches at once |

```rust
// Rows are added and fixed one at a time; nothing leaves in bulk, nothing arrives by file.
Table::new(&engine, "invoice").bulk_delete(false).import(false).export(false)
```

A `Form` accepts only a create or an update; a posted delete or import is refused the same way.

**Searching.** Typing submits the view two seconds after you stop; Enter submits at once. A submit
is a page load, so it waits for a pause rather than chasing keystrokes — and the input takes focus
back with the caret at the end, since the reload it just caused would otherwise drop it.

**Choosing a page size.** The sizes sit beside the pager as **links** (no form, no script), and the
URL carries the answer; `per_page_choices` sets them.
`?per_page=` is user input, so it is **clamped** to `per_page_max` (default 2,000) — unclamped, it
is a cheap way to make a server read a whole table into memory and render it. The clamp normalises
the view state itself, so every link the page renders carries the clamped number rather than
propagating the greedy one. CSV export is unaffected: it is explicitly unpaginated.

**Where a validation message lands.** A message keyed to a column appears **under that column's
input**, with the input marked invalid; a cross-field message from `validate_row` appears as a
**banner at the top of the dialog**. A field message naming a column the form *doesn't render* is
promoted into that banner as `column: message` — otherwise it would be a refused form with nothing
marked and no stated reason.

**Refusals, not surprises.** Rendering fails — naming the column — for an unknown or read-only field in
`fields`/`omit`, an unsortable `sort`, a `filter` or `fixed_in` on a column that doesn't exist, a
`range_filter` on a column with no range control, an `initial` for a field the form doesn't show, a
widget that can't render its column, or a create form that omits a column the engine requires. A control that silently
did nothing is the bug that gets found in production.

### `Form` — a standalone create/edit form

The same form, without the table: for a signup page, a "new ticket" screen, a settings page — anywhere
`Admin` is the wrong shape. It reads the entity's columns, so the widgets, required markers, enum
dropdowns, relation pickers, datetime handling and validation messages all come free and stay in step
with the model.

```rust
// GET /ticket/new
let html = Form::new(&engine, "ticket")
    .title("New ticket")
    .fields(["subject", "body", "priority"])   // subset *and* order; default is every writable column
    .submit_label("Open ticket")
    .cancel("/tickets")
    .redirect("/tickets/{id}")                 // where submit points after a save; {id} = the new row
    .render_for(&headers, &state).await?;
```

`edit(id)` turns it into an update form. **A form writes only what it is**: `submit` on a
`Form::new` only creates, and on `.edit(id)` only updates row `id`. A posted body asking for the other
operation is refused with `403`, and one naming another row's `_id` with `400`, so the row a page chose
is the row its caller can change. Build the same `Form` for the `POST` as for the `GET`, as
`examples/crud` does with one function per form. Without `redirect`, `submit` returns `?saved=1` and the form
renders `saved_message` when it sees that. `heading(bool)` forces the card header on or off (the
default is on if there is a title or description), and `dom_id` namespaces it.

Note a column `default` pre-fills the *input* — it is never applied server-side — so a required field
still has to be rendered for its value to be sent. Omitting one is a render-time error saying exactly
that.

<a id="initial-values"></a>**Initial values.** `initial(field, value)` pre-fills the **create** form
for this request. `MetaField::default` is fixed for every form; this is chosen per page, because the
form is built per request: the ticket's reporter is the caller, a reply's subject is the original's,
the parent is the one the page is about. `Table::initial` does the same for the table's create
dialog.

```rust
Form::new(&engine, "ticket")
    .fields(["subject", "reporter", "priority", "due_at"])
    .initial("reporter", who.id.parse::<i64>()?)       // a to-one: the target's id
    .initial("subject", format!("Re: {}", original.subject))
    .initial("due_at", now + 7 * 86_400)               // a .datetime(): Unix seconds, shown in the viewer's zone
```

The value is a stored value, as `default` takes: Unix seconds for a `.datetime()` column, the
target's id for a to-one, an array of ids for a to-many. Precedence is what the operator typed (a
rejected save) → the row (editing, where `initial` is ignored) → `initial` → `default`. Like
`default` it is only a pre-fill: nothing is written from it, the operator can change it, and the
write is checked like any other. It must name a field the form renders; anything else is a
render-time error naming it, since it would do nothing. For a value the operator must not change,
pin it instead (`Table::fixed_filter`), or write it in a hook.

<a id="choices"></a>**Choices.** `choices(relation, filters)` offers only the target rows matching
`filters` in a relation's input, for this request: the addresses of the airline a work order is
for, its contacts, its aircraft. Each filter is `(name, value)` on the **target**, exactly as
[`filter[name]=value`](#the-url-is-the-view) in a table's URL: a field, a to-one relation by the
target's id, or a to-many one by the rows it links, an N:M link table included. Several are ANDed.
Only a `Form` narrows: a `Table`'s dialogs, `Admin` and the picker's forms are the generic admin,
and offer every row ([why](DESIGN.md#crud)).

```rust
// address.relate(&operator), contact.relate(&operator): the operator_address /
// operator_contact link tables. aircraft has its own operator_id.
Form::new(&engine, "work_order")
    .initial("operator", op)
    .choices("customeraddress", [("operator", op)])
    .choices("customercontact", [("operator", op)])
    .choices("aircraft", [("operator", op)])
```

- **Every input the relation may become** offers only the matching rows: the `<select>` (a
  multi-select for a to-many) by the same query, and past the relation's `picker_threshold` the
  [picker](#picker--choosing-from-a-large-relation), which opens with the same filters in its URL
  (`&filter[operator]=7`), so its list, search and pages hold only those. The threshold is the
  usual one, counted over the matching rows. Without JavaScript a `<select>` simply has fewer
  options.
- **A row already chosen outside them** stays chosen, marked "(not one of the choices)": the row
  being edited keeps its stored address even when it is no longer the airline's, rather than
  turning into "—" and being cleared by the next save.
- **The save is checked against them**: a posted id outside them is refused under the field ("not
  one of the choices"), other than the one the row already holds. The check is the `POST`'s `Form`,
  built with the same filters — so build the same `Form` for both handlers.
- **"+ New" is not offered** on a narrowed field: the new row would match no filter until the app
  links it. Make it on the page that decides what belongs to the airline.

<a id="a-choice-that-depends-on-another-field"></a>**A choice that depends on another field** — a
post's publishing house must be one its author works with — is narrowed when the form renders, so
the field it depends on has to be known by then. Two shapes do it with what is here:

- **Ask for it first**, in the URL: `/work-orders/new?operator=7` renders the form with
  `.initial("operator", 7)` and that operator's choices.
- **Create in two steps**: the create form leaves the dependent field out and redirects to the
  edit page (`.redirect("/post/{id}/edit")`), where the field it depends on is stored and the
  form narrows by it. Leave that field off the edit form (`.omit(["author"])`), or a change to it
  would be checked against the old narrowing. `examples/crud` does this for a post's house.

Re-narrowing live while the operator changes the other field is not built
([TODO.md](TODO.md#crud)).

It is a convenience for the operator, not the rule: an import, another form over the entity and an
`Engine` call pass no form. Where the rule matters, keep it where every surface meets it — a
validator, or the database ([When the database refuses a write](#when-the-database-refuses-a-write)).
`relation` must be a writable relation the form shows, with at least one filter its target can
apply; a field (its closed set is [`options`](#enumerations-a-closed-set-of-values)), a relation it
doesn't show, one a `fixed_in` set already narrows, or an unknown filter is a render-time error
naming it. Unlike `fixed_in`, the listing is not narrowed: a `Table` still lists every row.

### `Admin` — a whole admin in one component

```rust
let html = Admin::new(&engine)
    .title("Admin")
    .base("/admin")                            // a path per model — see below; omit for `?entity=`
    .filter("zone")                            // one control, applied to every table that has the column
    .group("Content")
    .entity_with("post", |t| t.per_page(10))
    .entity("tag")
    .separator()
    .group("People")
    .entity_with("user", |t| t.read_only(true))
    .link("Log out", "/logout")
    .render_for(&headers, &state).await?;
```

### Addressing a model

Two shapes, and the only difference is what the side panel's links look like.

**One page, `?entity=post`** (the default). One route, one pair of handlers:

```rust
.route("/admin", get(show).post(save))
```

**A path per model, `/admin/post`** — `Admin::base("/admin")`. Still one route and one pair of
handlers; the path parameter says which model, and your handler passes it on:

```rust
.route("/admin/{entity}", get(show).post(save))

let mut state = ViewState::from_uri(&uri);
state.entity = Some(entity);                   // the path decides, not the query
```

Everything *inside* a table is relative — `?page=2`, `?edit=7`, `?format=csv` — so it resolves
against whichever path the panel is served from, and a write still redirects to the list it came
from. Filters that travel ride along as the query, so a nav link reads `/admin/tag?filter[zone]=3`.

The path form is worth the one parameter for deep links: `/admin/post?edit=7` says what it is where
`?entity=post&edit=7` has to be read twice. `examples/adminpanel` uses it; `examples/crud` shows the
same idea without an `Admin` at all, one entity per page at `/post`, `/tag`, `/event`.

`?entity=post` (or `/admin/post`) renders **that entity's table and no other** — the nav is links,
not nine hidden panels. (The previous design rendered every panel into every response and showed one with
`x-show`; a nine-entity page cost 9,441 lines of HTML, where this costs about 500.)

`entities()` appends every registered entity, in alphabetical order of slug. `submit` writes to the entity a
posted body names, **provided this panel lists it** — an entity it doesn't list is refused before any
gate is consulted, so a panel's contents are part of what it permits and not merely of what it shows.

**`filter(name)` is the shape that matters when an admin lists many tables of the same kind** —
fifteen per-type DNS record tables, say. An operator works inside one zone at a time, so they pick it
once and it follows them from table to table, because each nav link carries it — **to the tables
that have the column**. A link to one that doesn't stays clean, and a filter that reaches a table
whose entity can't honour it is ignored rather than passed to a backend that would refuse the whole
listing. So a shared filter narrows every table it means something in, and nothing else. Unlike
`fixed_filter`, it narrows only the **view** — the forms and writes don't carry it; scoping who may see
what is [`authz`](AUTH.md)'s job.

### `Picker` — choosing from a large relation

A relation whose target has more rows than `picker_threshold` can't be a `<select>`: nobody scrolls
ten thousand options, and the page would ship them all. Instead the field shows the selection as
badges, with one hidden input per id so the form posts it exactly as a `<select>` would, and a 🔍
button ("Edit selection") that opens a dialog. The dialog holds an `<iframe>` of the target's own
table: search, sort and paging, with a radio (to-one) or a checkbox (to-many) per row.

- The dialog edits a **copy** of the selection, shown as removable chips in its header. That is how
  a row is dropped without finding it again on page 40, and how a to-one is cleared.
- **OK** writes the copy back into the field's badges and hidden inputs. **Cancel** (or Esc) drops
  it, so the field is never touched until OK.
- The copy lives in the page that opened the dialog, so it survives paging and searching inside it.
- The picker's page is the same origin, so `crud::JS` reads its inputs directly on each load.
  The picker's page needs no script of its own.
- **Without JavaScript**, the field still shows its selection and saves it unchanged. The button
  stays hidden.

The crate adds no route, so you serve the picker's page yourself: one `GET` handler, on a path you
declare once.

```rust
engine.picker_path("/_rl/pick");               // where Table, Form and Admin point the dialog
// …
.route("/_rl/pick", get(pick))

async fn pick(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri) -> Response {
    let state = ViewState::from_uri(&uri);
    match Picker::new(&app.engine).render_for(&headers, &state).await {
        Ok(html) => Html(bare_shell(&html)).into_response(),   // your own <html>, no navigation
        Err(e) => e.into_response(),
    }
}
```

The bare shell is your page shell without the navigation: Bootstrap and `crud::CSS`, no script.
The URL names the **relation** (`/_rl/pick?pick=post.tag`), never the target, so only a real relation can
be browsed. The rows are a `Table` render of the target, refused (`401`/`403`) when the caller may not
list it. It reads `filter[…]` from its URL as any table does, which is how a field narrowed by
[`choices`](#choices) opens it (`?pick=work_order.customeraddress&filter[operator]=7`): the list,
its search and its pages hold only the matching rows. A picker leaves out the target's to-many columns: a stack of badges per row says nothing
about which row to choose. `Picker::per_page(n)` sets the dialog's page size (default 10). Both
`examples/crud` and `examples/adminpanel` serve one; their seed has 56 authors and 56 tags.

### Creating the missing row

Halfway through a work order, the airline it is for doesn't exist yet. With **`picker_create`**,
every relation field the operator may create the target of gets a small blue **"+ New"** button. It
opens a dialog with the target's create form. Saving it chooses the new row, and the work order's
form underneath was never reloaded, so what was typed in it is still there.

Where the button is depends on the field:

- A `<select>` or multi-select (a small target): below the field. The new row becomes the
  selected option; a to-many **adds** it to what was selected.
- A field past `picker_threshold`: inside the [picker](#picker--choosing-from-a-large-relation)'s
  dialog, at the bottom left, not in the form. The new row joins the dialog's working selection
  as a chip, and OK writes it into the field like any other choice (Cancel drops it from the
  field; the row itself stays).

```rust
engine.picker_path("/_rl/pick");
engine.picker_create(true);                // "+ New" for relation fields; off by default
// …
.route("/_rl/pick", get(pick).post(pick_write))

async fn pick_write(State(app): State<Arc<App>>, headers: HeaderMap, uri: Uri,
                    RealIp(ip): RealIp, body: Bytes) -> Response {
    let state = ViewState::from_uri(&uri);
    let picker = Picker::new(&app.engine);
    match picker.submit(&headers, ip, &body, &state).await {
        Ok(Outcome::Done(to)) => Redirect::to(&to).into_response(),
        Ok(Outcome::Invalid(state)) => match picker.render_for(&headers, &state).await {
            Ok(html) => (StatusCode::UNPROCESSABLE_ENTITY, Html(bare_shell(&html))).into_response(),
            Err(e) => e.into_response(),
        },
        Err(e) => e.into_response(),
    }
}
```

How it works, on the same `/_rl/pick` route as the picker:

1. "+ New" opens `/_rl/pick?pick=workorder.airline&new=1` in a dialog: the target's create form, which
   posts back to that URL.
2. `Picker::submit` creates the row. A refused save comes back as `Invalid`: render it, and the
   form reappears in the dialog with its messages and the typed input.
3. A saved row redirects to `/_rl/pick?pick=workorder.airline&created=<id>`, with the id the database
   gave it. That page carries the row's id and label, which `crud::JS` reads to choose the row
   as above, and then it closes the dialog.

**Dialogs nest.** The form in the dialog is an ordinary form of the target, so its own relations
have their "+ New" (and 🔍): a new airline gets a new HQ address, then the address dialog closes
onto the airline form, then the airline dialog onto the work order. The heading shows the trail
(`New Airline › New HQ`). The script stops at **four** create forms deep: the fourth one's "+ New"
is hidden, in its form and in any picker opened from it. Esc, ✕ or Cancel closes only the top
dialog.

**It follows the direction of the foreign key.** "+ New" appears on the record that holds the link:
`workorder.airline_id`, `airline.hq_address_id`. An airline's list of work orders (the other side
of a 1:N) is shown read-only, not edited, so it has no "+". An N:M relation (`relate`) has its "+"
on each side that declares it: the new row is saved first, and the junction row is written when the
outer form saves.

**What it refuses.**

- "+" is drawn only when the caller may **create** and **list** the target, by the target's own
  gate. The page that reports the new row shows its label, which is a read.
- The create form and its `POST` are refused (`401`/`403`) by the same gates, whatever "+" showed.
- It only ever **creates**: a posted update or delete is refused, so the page can't edit the
  target's existing rows. CSRF is checked as on every write.
- `?new=1` and `?created=` answer `400` while `picker_create` is off.
- A [pinned set](#a-pinned-set) has no "+ New": a new row could never be in the set.
- **The gate decides, not a table's switches.** A `Table` with `create(false)` or `read_only(true)`
  is a choice about that view; "+ New" on another table's relation field is a different surface,
  and the target's gate is what it asks. To keep a target out of "+ New" while its gate allows
  creating (say, a table your panel shows read-only), its model says so:
  `user.picker_create(false)`. Its button isn't drawn and its create URLs answer `400`.

**Which fields.** By default the create form shows every writable column of the target. Narrow it
on the target's model with `airline.picker_create_fields(["name", "hq"])`, as `Form::fields` does;
it holds for every relation pointing at airlines. A name the model doesn't have panics at startup,
like `field`.

**Things to know.**

- Each dialog saves its row when its form is saved. Abandon the work order after creating the
  airline, and the airline stays: it is a real row, just not linked to anything yet.
- It needs the script. Without it "+ New" stays hidden and the field works as before.
- The picker's bare shell needs nothing new. The window that opened the first dialog drives every
  page loaded into the dialogs, so those pages need no script of their own.

`examples/crud` turns it on: a profile's user (a `<select>`), and a post's author and tags and a
tag's posts (in the picker). `examples/adminpanel` does too, gated: the admin gets "+ New", the
read-only editor doesn't, and `user`, read-only in that panel, says no on its model.

### Viewing the linked row

With **`picker_view`**, a relation's label is a link to the row it names: in a table's cells, in
its View dialog, and in the rows those open. Click a post's author and the author opens in a dialog
over the table, with an **Edit** button if you may update authors. Save, and every link to that
author on the page shows the new name. Close, and you are where you were: same page, same sort,
nothing reloaded.

```rust
engine.picker_path("/_rl/pick");
engine.picker_view(true);                              // relation labels link to their rows
author.view_path("/author/{id}");                   // optional: a page of your own, the href without the script
// …
.route("/_rl/pick", get(pick).post(pick_write))          // the same two handlers as "+ New"
```

How it works, on the picker route again:

1. The link opens `/_rl/pick?pick=post.author&show=3` in a dialog: author 3, read-only, the same
   fields the target's View dialog shows. Its own relations are links too, so you can go on from
   the author to one of their posts. Like "+ New", dialogs stop at **four** deep; past that a link
   is plain text.
2. **Edit** is `&edit=3`, the target's form for that row, posting back to the same URL; a refused
   save comes back with its messages. A saved one lands on `&show=3&saved=1`, whose page carries
   the row's new label for the script to update the links underneath.
3. Without the script, or with a click that opens a new tab, the link is an ordinary link to its
   `href`: the target model's [`view_path`](#entity-wide-settings)
   when it has one (your page for that row), else the dialog's page itself.

**What it refuses.**

- A link is drawn only when the caller may **read** the target, by its own gate; otherwise the
  label is text, as before. The page answers `401`/`403` the same way.
- **Edit** is offered only to who may **update** the target, and the form and its `POST` are
  refused otherwise.
- The edit form only ever updates **the row its URL names**: a posted create, delete, or `_id` of
  another row is refused. CSRF is checked as on every write.
- `?show=` and `?edit=` on the picker answer `400` while `picker_view` is off.
- No delete in the dialog: deleting a row from a link to it is too easy to do by accident.

The dialog looks like the table's own View and edit dialogs: the page inside it draws no card of
its own, and the script moves its buttons (Edit; Cancel and Save; Create) into the dialog's footer.
Without the script they stay under the fields.

Links are not drawn in forms, where a click means choosing, nor in the picker's list. In the
dialog, the target's fields are shown with their own `format_view`, so a link to the target's page
([linking a row to the app's own page](#linking-a-row-to-the-apps-own-page)) is there too, and
`target="_top"` takes the whole window when it is followed. Nothing else changes: the dialog is
still gated by the target's Read, and its Edit by Update.

Both examples turn it on: in `examples/adminpanel` the editor (read-only) can open a post's author
but gets no Edit, and the admin can edit it in place.

### Per relation: one switch each

`picker_view`, `picker_create` and `picker_threshold` are the app's defaults. Each relation can
answer for itself on its model, and its answer wins either way:

```rust
// Only this relation links and offers "+ New"; the app-wide switches stay off.
workorder.relation("airline").links(true).create(true);

// Everything links and offers "+ New", except this one field: the invoicing contact must be
// an existing one.
engine.picker_view(true);
engine.picker_create(true);
workorder.relation("invoice_contact").create(false);

// Registrations are quick to scan: a menu of up to 200 rather than the picker past 50.
workorder.relation("aircraft").picker_threshold(200);
```

A relation's own `create(true)` also wins over the target model's `picker_create(false)`, which is
a default for every relation pointing at that entity: relation, then target, then app. What no switch overrides is the target's gate: a link still
needs Read, Edit still needs Update, "+ New" still needs Create and List, per caller. Either
feature needs `picker_path`, and "+ New" or Edit a `POST` on its route. With a feature off for a
relation, its picker URLs answer `400`, as when the app has it off.

### `RelationField` — the relation input in a form of your own

`Form` edits one row of one entity. A form that isn't that — a bulk action, a filter, a wizard step —
is hand-written, and `RelationField` puts one relation input into it: **the same input** `Form`,
`Table` and `Admin` render for that relation, from the same function and the same template. So it is
a `<select>` (a multi-select for a to-many) up to the relation's
[threshold](#per-relation-one-switch-each) of target rows (default 50), and the picker past it; the picker needs exactly what it needs for a `Form` — `picker_path`, the `/_rl/pick`
route, `crud::JS` in the shell.

It is named by a **relation** of a registered entity, because that is what the picker browses — the
form around it needn't be about that entity. It writes nothing; define it once and use it in both
handlers:

```rust
fn tags(engine: &Engine) -> RelationField<'_> {
    RelationField::new(engine, "post", "tag")   // offers `tag` rows, browses /_rl/pick?pick=post.tag
        .name("tags")                            // the input's name; default: the relation's
        .label("Tags")                           // default: the relation's label (and help)
}

// GET — a fragment for the inside of your <form>
let html = tags(&engine).selected(&ids).error(message).render_for(&headers).await?;

// POST — the posted ids, each checked to be a row of the target
match tags(&engine).read(&headers, &body).await {
    Ok(ids) => { /* your write */ }
    Err(Error::Validation(v)) => { /* re-render: .selected(tags(&engine).posted(&headers, &body)?)
                                      .error(v.fields["tags"].clone()) */ }
    Err(e) => return e.into_response(),
}
```

- **`read`** drops blanks (a `<select>`'s "—"), keeps at most one id for a to-one, and refuses an id
  that names no row — `Err(Error::Validation)`, the message ("no tag matches '99'") under the input's
  name. The picker posts hidden inputs, as editable as a typed id, and nothing below the UI checks a
  relation id exists (SQLite enforces no foreign key by default), so this is the check a `Form` save
  makes, not an extra one.
- **`posted`** is the same ids *unchecked*, for re-showing a rejected form with the operator's choice
  still in it. Never write those.
- **The gate.** The target's `List` decides whether its rows are offered; a caller who may not list
  it sees the selection as ids, with nothing to browse, as in a `Form`. Rendering and reading change
  nothing, so they ask no other gate — **your write does**: `Engine` is ungated, so a handler writing
  through it asks `engine.decide(slug, Operation::Update, &headers)` first.
- Other builders: `.help(..)`, `.required(true)` (the label's `*` only).
  `render_for` is `400` naming the problem when the entity has no relation by that name (`404` for
  an unknown entity).

`examples/relationfield` is a whole page of it: "give these tags to every post by this author", two
fields in a plain form, one `Engine::write_batch`, and a pinned read-only `Table` of the result.

### The JavaScript that is left

Inline attributes across the templates, about fifteen lines in total, plus `crud::JS` for the
picker — **all of them enhancement**: every one has a working path without it.

| | Without it |
|---|---|
| search: `oninput` debounce (2s), `onkeydown` Enter, `onfocus` caret-to-end | the `<noscript>` **Apply** button submits the form |
| `onchange="this.form.submit()"` on a filter `<select>` | as above |
| `crud::JS`: the picker dialog | the field shows its selection and saves it unchanged; it can't be changed |
| `onclick="return confirm(…)"` on destructive buttons | the POST still goes, and the server still asks the gate (`confirm(false)` removes it) |
| `onclick` on the select-all checkbox | tick the rows individually |
| `oninput` on a range slider's read-out | the slider still posts its value |

`crud::JS` is one script file (the dialogs and the picker), no framework, and nothing generated per
entity. The **Apply** button exists only inside `<noscript>`, because with scripting the search
submits itself and an always-visible Apply is a button nobody presses; without it, a filter
`<select>` (which submits itself from `onchange`) would have no way to submit.

## Composing with your app

relativelylight is meant to be **part of** a larger app, not the whole thing. Your app owns the roots;
this module contributes into them.

- **The router is yours.** This module adds no routes at all. You write `get(show).post(save)` on a
  path of your choosing and call `render_for` / `submit` from them ([quick start](../README.md#quick-start)), so
  the login redirect, the error page and the shell stay yours. Every link the components render is
  relative to that path, so they never need to know it.
- **`middleware::resolve_real_ip` is mandatory**, as the outermost layer
  ([AUTH.md §4](AUTH.md#4-middleware-the-module-provides)): `submit` takes the address from the
  `RealIp` extension it inserts, so the audit events, the lockout and your request log agree.
- **The page shell is yours.** `render_for` returns an **HTML fragment**, never a full page. Your app
  owns the `<html>`, the navbar, the Bootstrap stylesheet and `crud::CSS`. Your askama templates
  and the library's live in separate crates, so they can't collide.
- **The API, if you want one, is yours.** Publish whatever endpoints your clients need over
  [`Engine`](#reading-and-writing). Nothing in this module assumes they exist.

`examples/crud` does all of it ungated (including a `/dashboard` page built from the engine);
`examples/adminpanel` does it behind `auth` with 2FA, lockout panels and a timezone cookie.
[APP.md](APP.md) walks through the whole composition — shell, nav bar, login page, dashboards,
hand-written forms and multi-step workflows.

## Write observer (audit)

Register a [`WriteObserver`](../relativelylight/src/observe.rs) with `Engine::on_write` to be notified after every
**committed** write (create / update / delete / bulk-delete) through the engine — the hook for audit
logging. Each write handler fires a `WriteEvent` carrying the change *and* the request context:

```rust
pub struct WriteEvent<'a> {
    pub source: &'static str,   // "autocrud" here (an `auth` handler names itself too)
    pub op: Operation,          // Create | Update | Delete
    pub entity: &'a str,        // slug, e.g. "post"
    pub key: Option<String>,    // pk (None for a bulk delete)
    pub before: Option<Value>,  // prior row (single update/delete); None on create and bulk delete
    pub before_rows: &'a [Value], // every row a DELETE removed: 1 for a single, N for a bulk, else empty
    pub after: Option<Value>,   // new row (create/update); None on delete
    pub actor: Option<&'a str>, // the username, from `auth`'s own events; None from crud
    pub headers: &'a HeaderMap, // resolve the actor (auth.identify) when `actor` is None
    pub client_ip: IpAddr,        // the caller, already resolved by middleware::resolve_real_ip
}

let mut crud = Crud::new(db);
crud.register(post_mm, gate);
let mut engine = crud.into_engine();
engine.on_write(my_audit_sink.clone());   // Arc<dyn WriteObserver>
```

Notes: the observer runs **after commit** (a failed write fires nothing); `before` on update is a
best-effort pre-fetch.

**Deletes: read `before_rows`, not `before`.** A bulk delete is one set-based `DELETE … WHERE` — it
names no single row, so `before` and `key` are `None` and `after` carries only the count
(`{"deleted": N}`). `before_rows` carries the rows themselves, finished as a listing would render
them, with **one shape for all three delete paths**: one element for a per-row delete, `N` for a bulk
one, empty for anything that is not a delete. It is what lets an app with derived state — a search
index, a cache, a *parent* row to re-render — act on a bulk delete, since by the time the observer
runs the rows are gone. The engine reads them just before deleting, at the cost of a listing.

If you only want the count, use `after["deleted"]` or `before_rows.len()`; nothing forces a big
"delete all" through an audit table row by row.

The library provides only the hook. The app owns the audit table, takes the actor from `actor` or
resolves it from `headers` (`auth.identify`), and handles retention. `auth`'s events always carry
`actor`: a self-service password change rotates the session before its event fires, so its headers
no longer identify anyone. `crud`'s are `None`, since the gate resolved the caller. The address
arrives already resolved. Hand the same `Arc` to `Auth::on_write` ([AUTH.md](AUTH.md)) and one sink
sees both surfaces: `source` tells them apart (`autocrud` here, `auth-profile` and `auth-admin`
there). Times are UTC `i64` seconds ([TIME.md](TIME.md)).

**Your own writes, into the same sink.** A write your own handler makes (an API endpoint taking an
API key, a hand-written form) is reported with `WriteEvent::new` and its builders, so one audit trail
covers every surface. Name the surface in `source` and set the actor yourself when your handler
authenticated the caller some other way than the session:

```rust
let ev = WriteEvent::new("api", Operation::Update, "post", &headers, ip)
    .key(id.to_string())
    .before(old_row)
    .after(new_row)
    .actor(&caller.identity.username);     // the API key's owner (AUTH.md §5k)
audit.on_write(&ev).await;
```

For a delete, pass the removed rows to `.before_rows(&rows)` too, so the sink reads every delete the
same way.

**Runnable:** [`examples/audit`](../examples/audit/src/main.rs) — one sink on both `on_write`s and on
the app's own API write (`PUT /api/posts/{id}/title`, authenticated by an API key),
printing `source op entity#key actor@address` and a per-field diff. The sink runs **inside the
request** (after the commit, before the response), so real work belongs on a channel.

## Extending

The **`Engine`** holds the registered entities and their gates and forwards to one **`Accessor`** per
entity: `slug` / `pk` / `columns` / `meta` (the [entity-wide settings](#entity-wide-settings), default none) plus `list` / `get` / `create` / `update` / `delete` / `delete_many` /
`write_batch`, each returning finished rows. The trait names no ORM types; the SeaORM backend
(`Crud` and `MetaModel`) is one implementation, and another backend would reuse the engine and the UI
unchanged. `Accessor` and `Column` may gain members in any release
([DESIGN.md](DESIGN.md#crud)).
