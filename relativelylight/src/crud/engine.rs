//! Backend-agnostic core: the `Accessor` seam, the contract types, and the `Engine` that composes
//! accessors into one registry.
//!
//! The engine is deliberately thin: it holds the registry of entities, consults each model's
//! authorization gate, and forwards data to and from accessors. Every backend (SeaORM today; memory /
//! no-SQL / filesystem later) hands it **finished rows** — already projected (visible fields,
//! transforms applied) with relations embedded as `{id, label}`. All the heavy lifting lives in the
//! backend, and all rendering lives in `crud`'s components.
//!
//! Everything here is **typed and in-process**: `Vec<Column>` + [`Page`] go straight from the accessor
//! to the renderer. An app that wants a JSON API writes the handlers over these same methods.

use crate::authz::{Authz, Caller, Decision, Operation};
use async_trait::async_trait;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Arc;

// ===================== Errors =====================

/// Structured validation errors: field-keyed + cross-field/general messages. **`#[non_exhaustive]`** —
/// build one with [`ValidationErrors::new`], which was always the intended path.
#[derive(Debug, Default, Clone, Serialize)]
#[non_exhaustive]
pub struct ValidationErrors {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

impl ValidationErrors {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn field(&mut self, name: impl Into<String>, msg: impl Into<String>) {
        self.fields.insert(name.into(), msg.into());
    }
    pub fn general(&mut self, msg: impl Into<String>) {
        self.errors.push(msg.into());
    }
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.errors.is_empty()
    }
}

/// An engine failure, as the HTTP layer renders it. `#[non_exhaustive]`: a `match` wants a `_` arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    Backend(String),
    NotFound,
    ReadOnly,
    BadRequest(String),
    Validation(ValidationErrors),
    /// The database refused the write — a unique, foreign-key or check constraint, or a trigger
    /// raising one of those → 409. What it said, and which field it is about when it said so, is the
    /// [`Conflict`] (boxed: it is the large one, and every `Result` here carries this enum); a
    /// `Form` or a `Table` shows it in the form instead.
    Conflict(Box<Conflict>),
    /// The operation needs a logged-in user but the request is anonymous → 401.
    Unauthorized,
    /// Authenticated but not permitted → 403.
    Forbidden,
    /// A cookie-authenticated write without a valid CSRF token → 403 (see [`crate::csrf`]).
    Csrf,
    /// A batch write ([`Accessor::write_batch`]) was rejected and **nothing was applied** — the offending
    /// rows by index, so a CSV import can point at lines. Carries the errors themselves rather than
    /// rendered strings, so the caller chooses how to show them ([`Error::one_line`]). → 422.
    BatchRejected(Vec<(usize, Error)>),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Backend(e) => write!(f, "backend error: {e}"),
            Error::NotFound => write!(f, "not found"),
            Error::ReadOnly => write!(f, "read-only"),
            Error::BadRequest(m) => write!(f, "bad request: {m}"),
            Error::Validation(_) => write!(f, "validation failed"),
            Error::Conflict(c) => write!(f, "conflict: {}", c.db_message),
            Error::Unauthorized => write!(f, "unauthorized"),
            Error::Forbidden => write!(f, "forbidden"),
            Error::Csrf => write!(f, "csrf token missing or invalid"),
            Error::BatchRejected(rows) => write!(f, "{} row(s) rejected; nothing applied", rows.len()),
        }
    }
}

impl Error {
    /// This error as **one line**, flattening a [`Validation`](Error::Validation)'s field messages into
    /// `field: message; field: message`. `Display` says only "validation failed", which is useless in a
    /// per-row report where the whole point is which cell is wrong.
    pub fn one_line(&self) -> String {
        match self {
            Error::Validation(v) => {
                let mut parts: Vec<String> =
                    v.fields.iter().map(|(k, m)| format!("{k}: {m}")).collect();
                parts.extend(v.errors.iter().cloned());
                if parts.is_empty() {
                    "validation failed".into()
                } else {
                    parts.join("; ")
                }
            }
            other => other.to_string(),
        }
    }
}

impl std::error::Error for Error {}

/// Which kind of constraint refused a write ([`Conflict::kind`]). **`#[non_exhaustive]`**: an
/// exclusion constraint, say, may get its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConflictKind {
    /// A unique index or constraint (a primary key included): the value is taken.
    Unique,
    /// A foreign key: the row referred to doesn't exist — or, raised by a trigger, isn't one this
    /// row may refer to.
    ForeignKey,
    /// A `CHECK` constraint.
    Check,
}

/// A write the database refused: [`Error::Conflict`]'s payload.
///
/// The backend fills in what the database said. PostgreSQL names the constraint, and the column
/// when there is one — a `RAISE … USING COLUMN = …` sets it, and a unique violation's key names
/// it; SQLite says neither. `field` is that column as this entity publishes it (a field, or the
/// to-one relation whose foreign key it is), and `message` the app's words for the constraint
/// ([`MetaModel::constraint_message`](crate::crud::MetaModel::constraint_message)).
///
/// **`#[non_exhaustive]`**: an out-of-crate [`Accessor`] builds one with [`Conflict::new`],
/// assigns the rest, and returns it as an [`Error`] with `.into()`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Conflict {
    pub kind: ConflictKind,
    /// The constraint's (or unique index's) name, when the database says.
    pub constraint: Option<String>,
    /// The table the database names, when it names one.
    pub table: Option<String>,
    /// The database column it is about, when the database says.
    pub column: Option<String>,
    /// That column as this entity publishes it: a field's or a relation's name.
    pub field: Option<String>,
    /// The app's words for this refusal, for the person who made it.
    pub message: Option<String>,
    /// The database's own message. For a log, not a page: it names tables and constraints.
    pub db_message: String,
}

impl From<Conflict> for Error {
    fn from(c: Conflict) -> Self {
        Error::Conflict(Box::new(c))
    }
}

impl Conflict {
    /// A refusal of `kind`, with the database's own message and nothing else known.
    pub fn new(kind: ConflictKind, db_message: impl Into<String>) -> Self {
        Self {
            kind,
            constraint: None,
            table: None,
            column: None,
            field: None,
            message: None,
            db_message: db_message.into(),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

// ===================== Contract types =====================

/// What a column holds, as the engine and the UI see it — one per kind of value, whatever the
/// backend calls it (`docs/CRUD.md` → Types).
///
/// **`#[non_exhaustive]`**: a new kind of value is a new variant, and an out-of-crate `match`
/// shouldn't break when one arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LogicalType {
    Int,
    /// A binary floating-point number (`REAL`, `DOUBLE PRECISION`): approximate by nature.
    Float,
    /// An exact decimal number (`NUMERIC` / `DECIMAL`, a `rust_decimal::Decimal` field): money,
    /// quantities, rates. Carried as a JSON **string** (`"12.50"`) and never through `f64` — see
    /// [`parse_decimal`].
    Decimal,
    Bool,
    Text,
    Date,
    DateTime,
    Uuid,
    Json,
    Enum,
    Other,
}

/// Optional presentation hint overriding how the UI renders a field (the default is derived from the
/// [`LogicalType`]). The stored value and validation are unaffected — only the admin
/// table cell and the **form input** change.
///
/// Set by the [`MetaField`](crate::crud::MetaField) helpers: `.datetime()`, `.textarea(rows)`,
/// `.radio()`, `.range(min, max, step)`, `.email()`, `.url()`; published on [`Column::Field`].
///
/// Every variant but [`DateTime`](FieldDisplay::DateTime) affects **only the form input** — a cell keeps
/// rendering the plain value, because a table row is not a place for a slider.
///
/// A widget that can't render its column is a **render-time error naming the field** (a `Radio` with no
/// `options`, a `Range` on text, a `Textarea` on a number) rather than a silently different input.
///
/// **`#[non_exhaustive]`**, for the same reason as [`LogicalType`]: more of these are likely (currency,
/// percentage, colour, …), and an out-of-crate `match` shouldn't break when one arrives.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub enum FieldDisplay {
    /// An integer column holding **Unix seconds (UTC)**: the cell shows it as a datetime and the form
    /// offers a datetime picker, both in the viewer's zone, storing back the integer seconds.
    DateTime,
    /// A multi-line `<textarea>` of `rows` rows, for prose — the one override almost every app wants.
    Textarea { rows: u16 },
    /// A radio group over the column's `options`, instead of a `<select>`: better for a handful of
    /// choices where seeing them all at once matters. Requires a non-empty `options`.
    Radio,
    /// A slider over a numeric column. `step` may be fractional for a `Float`.
    Range { min: f64, max: f64, step: f64 },
    /// `<input type="email">` — the browser's own validation and the right mobile keyboard. Pair it with
    /// [`validate::email`](crate::validate::email), which is the check that actually runs server-side.
    Email,
    /// `<input type="url">`, as [`Email`](FieldDisplay::Email) but for links.
    Url,
}

impl FieldDisplay {
    /// The widget's name, as a render error names it.
    pub(crate) fn tag(self) -> &'static str {
        match self {
            FieldDisplay::DateTime => "datetime",
            FieldDisplay::Textarea { .. } => "textarea",
            FieldDisplay::Radio => "radio",
            FieldDisplay::Range { .. } => "range",
            FieldDisplay::Email => "email",
            FieldDisplay::Url => "url",
        }
    }

    /// Whether this is the integer-Unix-seconds datetime override — asked often enough by the
    /// renderer and the form decoder to be worth a name.
    pub(crate) fn is_datetime(self) -> bool {
        matches!(self, FieldDisplay::DateTime)
    }

    /// Whether this widget can render a column of `lt` (given whether it has a closed option set).
    /// `Err` carries the reason, for a render-time error that names the field instead of quietly
    /// falling back to a different input.
    pub(crate) fn fits(self, lt: LogicalType, has_options: bool) -> std::result::Result<(), String> {
        let textish = matches!(lt, LogicalType::Text | LogicalType::Json | LogicalType::Other);
        match self {
            // The picker reads the value as integer seconds, so a string column would arrive as NaN.
            FieldDisplay::DateTime if !matches!(lt, LogicalType::Int) => {
                Err("`datetime` needs an integer column holding Unix seconds".into())
            }
            FieldDisplay::Textarea { .. } | FieldDisplay::Email | FieldDisplay::Url if !textish => {
                Err(format!("`{}` needs a text column, not {lt:?}", self.tag()))
            }
            FieldDisplay::Radio if !has_options => {
                Err("`radio` needs `options` — there is nothing to list".into())
            }
            FieldDisplay::Range { .. }
                if !matches!(lt, LogicalType::Int | LogicalType::Float | LogicalType::Decimal) =>
            {
                Err(format!("`range` needs a numeric column, not {lt:?}"))
            }
            FieldDisplay::Range { min, max, .. } if min >= max => {
                Err(format!("`range` needs min < max (got {min} and {max})"))
            }
            _ => Ok(()),
        }
    }
}

impl LogicalType {
    pub(crate) fn is_text(self) -> bool {
        matches!(self, LogicalType::Text)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cardinality {
    ToOne,
    ToMany,
}

/// One entry in an entity's published shape — a scalar field or a relation — **backend-agnostic**.
/// The [`Accessor`] produces these and `crud`'s components renders tables and forms straight
/// from them: one `match` per cell and per form input, checked by the compiler.
///
/// (A to-many relation is not a database column, but it *is* one of these entries.) This is the shape
/// the engine **reports**; what you *configure* is [`MetaField`](crate::crud::MetaField).
///
/// `#[non_exhaustive]` covers new variants only: the variants themselves stay open so an out-of-crate
/// [`Accessor`] can construct them, which makes a new field a source break (see [`Accessor`]).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Column {
    Field {
        name: String,
        logical_type: LogicalType,
        read_only: bool,
        write_only: bool,
        /// Written when the row is created and never after: the edit form leaves it out and an update
        /// carrying it is refused. See [`MetaField::create_only`](crate::crud::MetaField::create_only).
        create_only: bool,
        /// Whether the column accepts SQL NULL. Drives the UI's "empty means nothing here" handling
        /// (an empty input on a nullable column is sent as `null`, not `""`).
        nullable: bool,
        /// Whether a create must carry this field — NOT NULL, no default, writable. The engine enforces
        /// it (a `422` naming the field, rather than the database's `500`), and the form marks it. See
        /// [`MetaField::required`](crate::crud::MetaField::required).
        required: bool,
        /// The allowed values when this column is an enumeration, else empty. Drives a `<select>` in the
        /// form and a membership check on write. See
        /// [`MetaField::options`](crate::crud::MetaField::options).
        options: Vec<String>,
        /// How options are shown, `(value, label)`; one not listed shows as stored. Display only —
        /// see [`MetaField::option_labels`](crate::crud::MetaField::option_labels).
        option_labels: Vec<(String, String)>,
        label: Option<String>,
        description: Option<String>,
        default: Option<Value>,
        /// Presentation override (e.g. render an int-seconds column as a datetime).
        display: Option<FieldDisplay>,
        /// Whether `?sort=<name>` is accepted. False for `Json`/`Other`, whose ordering the database
        /// would happily invent but nobody could predict.
        sortable: bool,
        /// The field's display formatter in a table's cells
        /// ([`MetaField::format_cell`](crate::crud::MetaField::format_cell)); its output is HTML.
        format_cell: Option<crate::crud::Fmt>,
        /// The field's display formatter wherever one row is shown: the View dialog, a linked row's
        /// dialog ([`MetaField::format_view`](crate::crud::MetaField::format_view)).
        format_view: Option<crate::crud::Fmt>,
    },
    Relation {
        name: String,
        /// The target entity's **slug** (the backend resolves the table→slug mapping).
        target: String,
        cardinality: Cardinality,
        /// For an owned to-one, the FK column on this entity (informational; for the UI).
        fk_column: Option<String>,
        read_only: bool,
        /// Whether it must be given on create — a to-one that owns its foreign key, over a required
        /// (NOT NULL, no default) column, and is writable: the rule the save refuses a missing one
        /// by. The form marks it `*` and offers no blank choice.
        required: bool,
        label: Option<String>,
        description: Option<String>,
        /// Whether `?sort=<name>` is accepted — i.e. whether the label shown in the cell can be
        /// expressed as an `ORDER BY` on the target. True only for a to-one that owns its FK *and*
        /// whose target has a known label column (see
        /// [`MetaModel::label_column`](crate::crud::MetaModel::label_column)). A to-many has
        /// many labels per row, so there is no ordering to give.
        sortable: bool,
        /// This relation's own choice about linking its labels to their rows
        /// ([`MetaRelation::picker_view`](crate::crud::MetaRelation::picker_view)); `None` follows
        /// `Engine::picker_view`.
        picker_view: Option<bool>,
        /// This relation's own choice about "+ New"
        /// ([`MetaRelation::picker_create`](crate::crud::MetaRelation::picker_create)); `None` follows
        /// the target's [`EntityMeta::picker_create`], then `Engine::picker_create`.
        picker_create: Option<bool>,
        /// How many target rows this relation's form input lists before it opens the picker
        /// ([`MetaRelation::picker_threshold`](crate::crud::MetaRelation::picker_threshold));
        /// `None` follows `Engine::picker_threshold`.
        picker_threshold: Option<u64>,
    },
}

impl Column {
    /// The field's or relation's name.
    pub(crate) fn name(&self) -> &str {
        match self {
            Column::Field { name, .. } | Column::Relation { name, .. } => name,
        }
    }

    /// Whether this is an integer field marked `.datetime()` (Unix seconds).
    pub(crate) fn is_datetime(&self) -> bool {
        matches!(self, Column::Field { display: Some(d), .. } if d.is_datetime())
    }
}

/// The column named `name`, if `cols` has one.
pub(crate) fn find<'a>(cols: &'a [Column], name: &str) -> Option<&'a Column> {
    cols.iter().find(|c| c.name() == name)
}

/// A list / bulk-delete query. **`#[non_exhaustive]`** — start from
/// [`Default`](ListQuery::default) and assign what you need, so a field added later (a cursor, say)
/// doesn't break you.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct ListQuery {
    /// Search: `Some(col)` matches one text column, `None` everything the table shows (CRUD.md →
    /// Search).
    pub search: Vec<(Option<String>, String)>,
    /// The period a `None` search names in the viewer's zone (`Tz::period`), matched against
    /// `.datetime()` columns; `None` leaves them out.
    pub search_period: Option<(i64, i64)>,
    /// Exact-match filters `column == value`. A relation's name matches by the target's key: a
    /// to-one's foreign key, or for a to-many (N:M, or the other side of a to-one) the rows linked
    /// to that target row. An empty value is the rows with none.
    pub eq: Vec<(String, String)>,
    /// Range filters `(column, from, to)`: `column >= from` and `column <= to`, either bound left
    /// out when `None`. Bounds are storage text, read the way an `eq` value is — so a `.datetime()`
    /// column's bounds are Unix seconds (`Table::range_filter` turns the dates an operator picked
    /// into those).
    pub range: Vec<(String, Option<String>, Option<String>)>,
    /// Set filters `column IN (values…)`, a relation's name as in [`eq`](ListQuery::eq). An
    /// **empty** set matches no rows — it is a set that allows nothing, not a filter that was left
    /// out.
    pub one_of: Vec<(String, Vec<String>)>,
    /// Restrict to these primary-key values (`pk IN (...)`) — e.g. "delete selected".
    pub pk_in: Vec<String>,
    /// Sort keys `(column, descending)`.
    pub sort: Vec<(String, bool)>,
    pub page: u64,
    pub per_page: u64,
    /// Operate on the whole matching set: on `list` return every row unpaginated; on a bulk delete
    /// permit wiping the (unfiltered) table.
    pub all: bool,
}

/// One row in a listing: its id, display label, and (unless terse) the finished row object.
///
/// **`#[non_exhaustive]` plus a constructor**, because an [`Accessor`] outside this crate has to be able
/// to produce one — marking it non-exhaustive without [`RowItem::new`] would make the seam
/// unimplementable, which is the opposite of the point.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RowItem {
    pub id: Value,
    pub label: String,
    pub row: Option<Value>,
}

impl RowItem {
    /// A listing row: primary key, display label, and the finished row — `None` when the caller asked
    /// for a terse listing (a relation picker, which needs only id + label).
    pub fn new(id: Value, label: String, row: Option<Value>) -> Self {
        Self { id, label, row }
    }
}

/// One page of a listing. **`#[non_exhaustive]`** with a constructor, for the same reason as
/// [`RowItem`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Page {
    pub total: u64,
    pub page: u64,
    pub per_page: u64,
    pub data: Vec<RowItem>,
}

impl Page {
    /// `total` counts every *matching* row, not the rows in `data`, so a client can size a pager.
    pub fn new(total: u64, page: u64, per_page: u64, data: Vec<RowItem>) -> Self {
        Self { total, page, per_page, data }
    }
}

// ===================== Shared helpers =====================

/// A calendar date as written in storage and on the wire: exactly `YYYY-MM-DD`, a real day.
///
/// Strict on purpose. SQLite keeps a date as text and accepts anything, and its sorting and ranges
/// compare that text, so one row stored as `5.11.2026` or `2026-1-5` sorts and filters wrong with no
/// error anywhere (`docs/TIME.md` §1). Only the one canonical form gets past this, the form
/// PostgreSQL's `date` and `<input type="date">` use too.
pub fn parse_date(s: &str) -> Option<sea_orm::prelude::ChronoDate> {
    let d = sea_orm::prelude::ChronoDate::parse_from_str(s, "%Y-%m-%d").ok()?;
    (d.format("%Y-%m-%d").to_string() == s).then_some(d)
}

/// An exact decimal number as typed: an optional sign, digits, and at most one decimal **point**
/// (`12`, `-0.30`, `.5`, `1234.565`). Nothing else — no exponent, no thousands separator, no
/// decimal comma (`1,5` reads as one and a half in one country and fifteen in another, and a CSV
/// cell can't tell). Never rounded: a value with more digits than a `rust_decimal::Decimal` holds
/// (28–29 significant) is `None`, not its nearest neighbour. The scale typed is kept (`0.30`
/// stays `0.30`; it equals `0.3`).
pub fn parse_decimal(s: &str) -> Option<sea_orm::prelude::Decimal> {
    let s = s.trim();
    let unsigned = s.strip_prefix(['+', '-']).unwrap_or(s);
    let (int, frac) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    let digits = |p: &str| p.bytes().all(|b| b.is_ascii_digit());
    if int.len() + frac.len() == 0 || !digits(int) || !digits(frac) {
        return None;
    }
    // `rust_decimal` wants a digit on each side of the point; the sign we checked is passed on.
    let sign = if s.starts_with('-') { "-" } else { "" };
    let int = if int.is_empty() { "0" } else { int };
    let text = if frac.is_empty() { format!("{sign}{int}") } else { format!("{sign}{int}.{frac}") };
    sea_orm::prelude::Decimal::from_str_exact(&text).ok()
}

/// The message for a value [`parse_decimal`] refuses.
pub(crate) const DECIMAL_EXPECTED: &str = "expected a decimal number, like 12.50 (a decimal point, no thousands separator)";

/// A decimal column's value as the engine carries it: the decimal's text, or the error.
/// A JSON number is accepted as its own text — exact only if it was (a serde number is an `f64`
/// to most writers), so the crate itself never produces one.
fn coerce_decimal(v: &Value) -> std::result::Result<Value, String> {
    let text = match v {
        Value::String(s) if s.trim().is_empty() => return Ok(Value::Null),
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return Err(DECIMAL_EXPECTED.into()),
    };
    // A number prints as `1e21` past a point; only a number gets that reading.
    let scientific = || match v {
        Value::Number(_) => sea_orm::prelude::Decimal::from_scientific(&text).ok(),
        _ => None,
    };
    let d = parse_decimal(&text).or_else(scientific).ok_or_else(|| DECIMAL_EXPECTED.to_string())?;
    Ok(Value::String(d.to_string()))
}

/// Type-check a JSON value against a logical type; returns normalized JSON or an error string.
pub(crate) fn coerce(lt: LogicalType, v: &Value) -> std::result::Result<Value, String> {
    if v.is_null() {
        return Ok(Value::Null);
    }
    match (lt, v.as_str()) {
        // An empty date is no date; `required` then decides whether that is allowed.
        (LogicalType::Date | LogicalType::DateTime, Some("")) => return Ok(Value::Null),
        (LogicalType::Date, Some(s)) => {
            return match parse_date(s) {
                Some(_) => Ok(v.clone()),
                None => Err("expected a date, YYYY-MM-DD".into()),
            }
        }
        (LogicalType::Decimal, _) => return coerce_decimal(v),
        (LogicalType::DateTime, _) => {
            return Err("a native date-time column can't be written: store an instant as integer \
                        Unix seconds with .datetime()"
                .into())
        }
        _ => {}
    }
    let ok = match lt {
        LogicalType::Int => v.is_i64() || v.is_u64(),
        LogicalType::Float => v.is_number(),
        LogicalType::Bool => v.is_boolean(),
        LogicalType::Text | LogicalType::Uuid | LogicalType::Date | LogicalType::DateTime => {
            v.is_string()
        }
        LogicalType::Decimal | LogicalType::Json | LogicalType::Enum | LogicalType::Other => true,
    };
    if ok {
        Ok(v.clone())
    } else {
        Err(format!("expected {lt:?}"))
    }
}

/// Normalize a name into a URL-safe snake_case slug: `BlogPost` → `blog_post`.
pub(crate) fn slugify(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_alnum_lower = false;
    for ch in s.chars() {
        if ch.is_ascii_uppercase() {
            if prev_alnum_lower {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
            prev_alnum_lower = false;
        } else if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_alnum_lower = true;
        } else {
            if prev_alnum_lower {
                out.push('_');
            }
            prev_alnum_lower = false;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        s.to_string()
    } else {
        trimmed.to_string()
    }
}

/// The conventional columns a row is labelled by, in the order [`default_label`] tries them.
pub(crate) const LABEL_KEYS: [&str; 5] = ["name", "title", "username", "bio", "label"];

/// Default row label: first present conventional field, else PK.
pub(crate) fn default_label(v: &Value) -> String {
    if let Some(s) = LABEL_KEYS.iter().find_map(|key| v.get(key).and_then(Value::as_str)) {
        return s.to_string();
    }
    match v.get("id") {
        Some(id) => format!("#{id}"),
        None => v.to_string(),
    }
}

/// What a model says about the entity as a whole, beyond its [`Column`]s: where its rows have a
/// page of the app's own, how "+ New" treats it, a CSS class per row, and the order its rows come
/// in. Reported by
/// [`Accessor::meta`]; configure it on [`MetaModel`](crate::crud::MetaModel).
///
/// **`#[non_exhaustive]`** with [`Default`]: an out-of-crate [`Accessor`] starts from
/// `EntityMeta::default()` and assigns what it has.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct EntityMeta {
    /// The page where a row is viewed, `{id}` standing for its id
    /// ([`MetaModel::view_path`](crate::crud::MetaModel::view_path)).
    pub view_path: Option<String>,
    /// Whether "+ New" on a relation field pointing here may create one of these rows
    /// ([`MetaModel::picker_create`](crate::crud::MetaModel::picker_create)); `None`
    /// follows `Engine::picker_create`.
    pub picker_create: Option<bool>,
    /// The fields that "+ New"'s create form shows, in order; empty for every writable one
    /// ([`MetaModel::picker_create_fields`](crate::crud::MetaModel::picker_create_fields)).
    pub picker_create_fields: Vec<String>,
    /// A CSS class for each row of a table
    /// ([`MetaModel::row_class`](crate::crud::MetaModel::row_class)).
    pub row_class: Option<crate::crud::RowClass>,
    /// The order rows come in when a listing asks for none, `(column, descending)` keys — a field,
    /// or a to-one relation (by its label) — before the primary key that ends every ordering
    /// ([`MetaModel::default_sort`](crate::crud::MetaModel::default_sort)). Empty: primary-key
    /// order. [`Engine::list`] applies it, so every listing of the entity follows it.
    pub default_sort: Vec<(String, bool)>,
}

// ===================== The Accessor seam =====================

/// The meeting point between a backend (SeaORM / memory / no-SQL / …) and the generic engine.
/// One instance per entity; owns its own handle, so this interface names no ORM types. Every data
/// method returns **finished rows**: already projected (visible fields, `on_read` applied) with
/// relations resolved to `{id, label}` — the engine forwards them as-is.
///
/// **Not a stability promise.** Its real job is *type erasure*: `Arc<dyn Accessor>` lets one registry
/// hold entities of different Rust types (`SeaAccessor<E>` is generic over the entity), which is why the
/// trait exists even with a single backend. Implement it out-of-crate if you like, but expect it — and
/// [`Column`] — to gain methods and fields in any release.
#[async_trait]
pub trait Accessor: Send + Sync {
    fn slug(&self) -> &str;
    /// The (single) primary-key field name.
    fn pk(&self) -> String;
    /// Backend-agnostic column metadata (fields + relations).
    fn columns(&self) -> Vec<Column>;
    /// What the model says about the entity as a whole. Default: nothing.
    fn meta(&self) -> EntityMeta {
        EntityMeta::default()
    }

    /// A page of rows. `terse` returns only `{id, label}` per item (e.g. relation pickers);
    /// otherwise each item also carries the finished `row`. `ListQuery::all` returns every match.
    async fn list(&self, q: &ListQuery, terse: bool) -> Result<Page>;
    async fn get(&self, pk: &str) -> Result<Option<Value>>;
    async fn create(&self, body: &Value) -> Result<Value>;
    async fn update(&self, pk: &str, body: &Value) -> Result<Option<Value>>;
    /// Delete one row; returns the finished deleted record (or `None` if it didn't exist).
    async fn delete(&self, pk: &str) -> Result<Option<Value>>;
    /// Delete every row matching the query in one set-based operation.
    ///
    /// Returns **the rows it removed**, finished exactly as [`list`](Accessor::list) would render
    /// them, because after a set-based delete there is no other way to learn what went — and an app
    /// with derived state (a search index, a cache, a parent record to re-render) has to know. The
    /// count is `.len()`.
    async fn delete_many(&self, q: &ListQuery) -> Result<Vec<Value>>;

    /// Apply many writes as **one unit**: `Some(pk)` updates that row, `None` creates. Returns what was
    /// applied, or [`Error::BatchRejected`] naming every row that stopped it — in which case **nothing**
    /// was applied.
    ///
    /// This is what makes a CSV import all-or-nothing (`csv_io::import`), and it exists as its own method
    /// because a transaction lives *below* this seam: the engine can't open one, and calling `create` in a
    /// loop can't be atomic however carefully it's done. The finished row is deliberately **not** returned
    /// for each write — resolving relations reads through the connection pool, which would need a second
    /// connection while the batch's transaction holds the first, deadlocking a single-connection pool (an
    /// in-memory SQLite, say). Nothing that imports needs those values anyway.
    ///
    /// **The default implementation is not atomic** — it applies rows one at a time via
    /// [`create`](Accessor::create) / [`update`](Accessor::update) and stops at the first failure, so
    /// earlier rows stay applied. A backend with transactions should override it; the SeaORM one does.
    async fn write_batch(&self, rows: Vec<(Option<String>, Value)>) -> Result<BatchApplied> {
        let mut applied = BatchApplied::default();
        for (i, (pk, body)) in rows.iter().enumerate() {
            let reject = |e| Error::BatchRejected(vec![(i, e)]);
            match pk {
                Some(pk) => {
                    self.update(pk, body).await.map_err(reject)?;
                    applied.updated += 1;
                }
                None => {
                    self.create(body).await.map_err(reject)?;
                    applied.created += 1;
                }
            }
        }
        Ok(applied)
    }
}

/// What a [`write_batch`](Accessor::write_batch) applied. **`#[non_exhaustive]`** — use
/// [`BatchApplied::default`] and add to the counts, as the default `write_batch` does.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BatchApplied {
    pub created: u64,
    pub updated: u64,
}

// ===================== The Engine =====================

#[derive(Default)]
pub struct Engine {
    accessors: BTreeMap<String, Arc<dyn Accessor>>,
    /// The authorization gate for each model, keyed by slug (set at registration; `Open` = ungated).
    authz: BTreeMap<String, Arc<dyn Authz>>,
    /// Optional audit sink; fired after each committed write (see [`crate::observe`]).
    observer: Option<Arc<dyn crate::observe::WriteObserver>>,
    /// Optional CSRF checker; when set, every write must carry a valid token (see [`crate::csrf`]).
    csrf: Option<crate::csrf::Csrf>,
    /// The app-wide defaults of the admin UI's relation fields (set through `Engine::picker_*`).
    ui: UiDefaults,
}

/// The app-wide defaults of the admin UI's relation fields, one field on [`Engine`] so a new one is
/// added in one place. A relation or target model that makes its own choice overrides them.
struct UiDefaults {
    /// Where the app serves [`crud::Picker`](crate::crud::Picker) — the one absolute URL the
    /// UI renders. `None`: no picker, so a relation too large for its threshold stays a `<select>`.
    picker_path: Option<String>,
    /// How many target rows a relation's input lists before it uses the picker, where the relation
    /// sets none (`MetaRelation::picker_threshold`).
    picker_threshold: u64,
    /// Whether a relation field offers "+" — a new target row, made in a dialog over the form.
    picker_create: bool,
    /// Whether a relation's label links to the linked row, viewed (and edited) in a dialog.
    picker_view: bool,
}

impl Default for UiDefaults {
    fn default() -> Self {
        Self { picker_path: None, picker_threshold: 50, picker_create: false, picker_view: false }
    }
}

impl Engine {
    /// An empty registry. There is no mount path: a [`Table`](crate::crud::Table)-style component renders
    /// links relative to whatever URL the app serves it on, so nothing here needs to know that URL.
    pub fn new() -> Self {
        Self::default()
    }

    // ---- Settings: the app configures them once, after `Crud::into_engine` (or on a bare engine) ----

    /// Register an audit sink fired after each committed write (create/update/delete/bulk-delete)
    /// through this engine — see [`crate::observe`]. Share one `Arc` with `Auth::on_write` to capture
    /// both the auto-CRUD and auth surfaces in one place.
    pub fn on_write(&mut self, observer: Arc<dyn crate::observe::WriteObserver>) -> &mut Self {
        self.observer = Some(observer);
        self
    }

    /// Require a valid **CSRF token** on every write through this engine — the double-submit token
    /// from [`crate::csrf`]. Pass the app's checker so the UI's forms and the `auth` login/profile
    /// forms share one token cookie:
    ///
    /// ```ignore
    /// engine.csrf(auth.csrf());   // the UI's forms now carry a hidden `_csrf`, and writes check it
    /// ```
    ///
    /// Writes then answer `403` unless the posted form echoes the cookie (or the request carries an
    /// `Authorization` header, which is exempt). Any app whose writes are cookie-authenticated wants
    /// this; it is off by default only because an app whose writes carry no cookie needs no token.
    /// See `docs/AUTH.md` §7.
    pub fn csrf(&mut self, csrf: crate::csrf::Csrf) -> &mut Self {
        self.csrf = Some(csrf);
        self
    }

    /// Where the app serves [`crud::Picker`](crate::crud::Picker): the dialog that edits a
    /// relation too large for a `<select>`. The crate adds no route — mount one `GET` handler on this
    /// path (see `docs/CRUD.md`). Without it, every relation stays a `<select>` however large it is.
    pub fn picker_path(&mut self, path: impl Into<String>) -> &mut Self {
        self.ui.picker_path = Some(path.into());
        self
    }

    /// How many target rows a relation's form input may list as a `<select>` before it uses the
    /// picker (default 50). A relation's own
    /// [`MetaRelation::picker_threshold`](crate::crud::MetaRelation::picker_threshold) overrides it.
    pub fn picker_threshold(&mut self, n: u64) -> &mut Self {
        self.ui.picker_threshold = n;
        self
    }

    /// Offer **"+ New"** on relation fields: create the missing target row in a dialog over the
    /// form, and come back with it chosen. Off by default; a target's own
    /// [`MetaModel::picker_create`](crate::crud::MetaModel::picker_create) and a relation's
    /// [`MetaRelation::picker_create`](crate::crud::MetaRelation::picker_create) override it. Needs
    /// [`picker_path`](Engine::picker_path), and the picker route must answer `POST` too
    /// ([`Picker::submit`](crate::crud::Picker::submit)) — see `docs/CRUD.md` → "Creating the missing
    /// row".
    pub fn picker_create(&mut self, on: bool) -> &mut Self {
        self.ui.picker_create = on;
        self
    }

    /// Make each relation's label a **link to the linked row**: in a table's cells and its View
    /// dialog, a post's author opens that author's details in a dialog over the page, with Edit when
    /// the caller may update it, and closing it returns to where they were. Off by default. Needs
    /// [`picker_path`](Engine::picker_path), whose route serves those pages and (for Edit) answers
    /// `POST`. A link is drawn only when the caller may read the target — see `docs/CRUD.md` →
    /// "Viewing the linked row".
    pub fn picker_view(&mut self, on: bool) -> &mut Self {
        self.ui.picker_view = on;
        self
    }

    pub(crate) fn picker_route(&self) -> Option<&str> {
        self.ui.picker_path.as_deref()
    }

    /// A relation's threshold: its own (`explicit`), else the app-wide one.
    pub(crate) fn threshold_for(&self, explicit: Option<u64>) -> u64 {
        explicit.unwrap_or(self.ui.picker_threshold)
    }

    /// The picker path, when a relation's labels link to their rows: its own choice (`explicit`),
    /// else the app-wide `picker_view`.
    pub(crate) fn picker_view_path(&self, explicit: Option<bool>) -> Option<&str> {
        self.picker_route().filter(|_| explicit.unwrap_or(self.ui.picker_view))
    }

    /// The path "+ New" opens for a new row of `target`, through a relation whose own choice is
    /// `explicit`: that choice when it made one, else the target's ([`EntityMeta::picker_create`]),
    /// else the app-wide `picker_create`. `None` when off, or without a picker path.
    pub(crate) fn picker_create_path(&self, target: &str, explicit: Option<bool>) -> Option<&str> {
        let on = explicit
            .or_else(|| self.accessors.get(target).and_then(|a| a.meta().picker_create))
            .unwrap_or(self.ui.picker_create);
        self.picker_route().filter(|_| on)
    }

    /// Whether this request satisfies the CSRF check (always `true` when CSRF isn't configured).
    /// `form_token` is the `_csrf` field of a posted form — the carrier the UI's own forms use.
    pub(crate) fn csrf_ok(&self, headers: &::http::HeaderMap, form_token: Option<&str>) -> bool {
        match &self.csrf {
            Some(csrf) => csrf.verify(headers, form_token),
            None => true,
        }
    }

    /// The CSRF checker this engine enforces, if any — the UI renders its hidden `_csrf` input from it.
    pub(crate) fn csrf_checker(&self) -> Option<&crate::csrf::Csrf> {
        self.csrf.as_ref()
    }

    /// Hand a committed write to the audit sink, if the app registered one. Called by
    /// `crud`'s components after each write it applies.
    pub(crate) async fn observe(&self, event: crate::observe::WriteEvent<'_>) {
        if let Some(observer) = self.observer.as_ref() {
            observer.on_write(&event).await;
        }
    }

    /// The model's gate [`Decision`](crate::authz::Decision) for `op` on this request — an unregistered
    /// slug is `Denied`. Use this over [`permits`](Engine::permits) when the difference between
    /// "log in" and "not for you" matters: `crud::Form` maps it to `401` vs `403` rather than
    /// rendering a form the caller could never submit.
    pub async fn decide(&self, slug: &str, op: Operation, headers: &::http::HeaderMap) -> Decision {
        self.decide_for(slug, op, &Caller::new(headers)).await
    }

    /// Whether the model's gate would allow `op` for this request. Used by the UI to hide write
    /// controls the caller isn't permitted; the API is the actual enforcement point.
    pub async fn permits(&self, slug: &str, op: Operation, headers: &::http::HeaderMap) -> bool {
        matches!(self.decide(slug, op, headers).await, Decision::Allow)
    }

    /// [`decide`](Engine::decide), each gate asked once per `(slug, op)` for this caller.
    pub(crate) async fn decide_for(&self, slug: &str, op: Operation, caller: &Caller<'_>) -> Decision {
        let known = |d: &Vec<(String, Operation, Decision)>| {
            d.iter().find(|(s, o, _)| s == slug && *o == op).map(|(_, _, d)| *d)
        };
        if let Some(d) = known(&caller.decisions.lock().unwrap()) {
            return d;
        }
        let d = match self.authz.get(slug) {
            Some(gate) => gate.authorize(op, caller).await,
            None => Decision::Denied,
        };
        caller.decisions.lock().unwrap().push((slug.to_string(), op, d));
        d
    }

    pub(crate) async fn permits_for(&self, slug: &str, op: Operation, caller: &Caller<'_>) -> bool {
        matches!(self.decide_for(slug, op, caller).await, Decision::Allow)
    }

    /// Register an accessor and its authorization gate. Panics on a duplicate slug.
    pub fn add(&mut self, acc: Arc<dyn Accessor>, gate: Arc<dyn Authz>) {
        let slug = acc.slug().to_string();
        if self.accessors.contains_key(&slug) {
            panic!("relativelylight: duplicate slug '{slug}' — set a distinct MetaModel.slug");
        }
        self.authz.insert(slug.clone(), gate);
        self.accessors.insert(slug, acc);
    }

    /// Every registered slug, in alphabetical order.
    pub fn tables(&self) -> Vec<String> {
        self.accessors.keys().cloned().collect()
    }
    fn accessor(&self, slug: &str) -> Result<&Arc<dyn Accessor>> {
        self.accessors.get(slug).ok_or(Error::NotFound)
    }

    /// Typed column metadata for one entity (fields + relations) — what the UI renders from.
    pub fn columns(&self, slug: &str) -> Result<Vec<Column>> {
        Ok(self.accessor(slug)?.columns())
    }

    /// What `slug`'s model says about the entity as a whole: its rows' own page, "+ New", a row's
    /// class.
    pub fn meta(&self, slug: &str) -> Result<EntityMeta> {
        Ok(self.accessor(slug)?.meta())
    }

    /// The entity's (single) primary-key field name.
    pub fn pk(&self, slug: &str) -> Result<String> {
        Ok(self.accessor(slug)?.pk())
    }

    // ---- Data (pure forwarding; the backend produces finished rows) ----

    /// One page of rows. `terse` items carry only `id` + `label` (relation pickers and filter
    /// controls); otherwise each item also carries the finished row.
    /// A page of `slug`'s rows. A query with no [`sort`](ListQuery::sort) comes in the entity's
    /// default order ([`EntityMeta::default_sort`]), so a relation's options, a picker, a table and
    /// an export of an unsorted view all agree.
    pub async fn list(&self, slug: &str, q: &ListQuery, terse: bool) -> Result<Page> {
        let acc = self.accessor(slug)?;
        if q.sort.is_empty() {
            let sort = acc.meta().default_sort;
            if !sort.is_empty() {
                return acc.list(&ListQuery { sort, ..q.clone() }, terse).await;
            }
        }
        acc.list(q, terse).await
    }

    pub async fn get(&self, slug: &str, pk: &str) -> Result<Value> {
        self.accessor(slug)?.get(pk).await?.ok_or(Error::NotFound)
    }

    pub async fn create(&self, slug: &str, body: &Value) -> Result<Value> {
        self.accessor(slug)?.create(body).await
    }

    pub async fn update(&self, slug: &str, pk: &str, body: &Value) -> Result<Value> {
        self.accessor(slug)?.update(pk, body).await?.ok_or(Error::NotFound)
    }

    pub async fn delete(&self, slug: &str, pk: &str) -> Result<Value> {
        self.accessor(slug)?.delete(pk).await?.ok_or(Error::NotFound)
    }

    /// Apply many writes to one entity as a single unit — see [`Accessor::write_batch`]. Used by CSV
    /// import to make a file all-or-nothing.
    pub async fn write_batch(
        &self,
        slug: &str,
        rows: Vec<(Option<String>, Value)>,
    ) -> Result<BatchApplied> {
        self.accessor(slug)?.write_batch(rows).await
    }

    /// Bulk delete, returning **the rows it removed** (the count is `.len()`). Refuses to wipe the
    /// whole (unfiltered) table unless `q.all` — the flag the UI's "Delete all (N)" button sets and
    /// its "Delete selected" button does not.
    ///
    /// The rows are read and finished before the delete, so this costs what listing the same rows
    /// costs — on the order of `N × R` queries for `R` relation columns, the same shape as any
    /// listing (which is why `Table::per_page_max` exists). That price buys the only chance anything
    /// has to see what was deleted: a set-based `DELETE … WHERE` fires no per-row hook, and by the
    /// time an observer is called the rows are gone.
    pub async fn delete_where(&self, slug: &str, q: &ListQuery) -> Result<Vec<Value>> {
        let has_filter = !q.search.is_empty()
            || !q.eq.is_empty()
            || !q.range.is_empty()
            || !q.one_of.is_empty()
            || !q.pk_in.is_empty();
        if !has_filter && !q.all {
            return Err(Error::BadRequest(
                "refusing to delete every row; say all=true to confirm".into(),
            ));
        }
        self.accessor(slug)?.delete_many(q).await
    }

    /// Those of `ids` that are not rows of `slug` matching every pin, in order — what keeps a write
    /// through a pinned view ([`Table::fixed_filter`](crate::crud::Table::fixed_filter),
    /// [`Table::fixed_in`](crate::crud::Table::fixed_in)) on the rows that view shows. No pins,
    /// no query: every id is inside.
    pub(crate) async fn outside(
        &self,
        slug: &str,
        pins: &crate::crud::text::Pins,
        ids: &[String],
    ) -> Result<Vec<String>> {
        if pins.is_empty() || ids.is_empty() {
            return Ok(Vec::new());
        }
        let q = ListQuery {
            eq: pins.eq.clone(),
            one_of: pins.sets.clone(),
            pk_in: ids.to_vec(),
            all: true,
            ..Default::default()
        };
        let found: Vec<String> = match self.list(slug, &q, true).await {
            Ok(page) => page.data.iter().map(|it| crate::crud::text::text(Some(&it.id))).collect(),
            // `BadRequest`: an id that can't even be a key here (text for an integer key).
            Err(Error::BadRequest(_)) => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(ids.iter().filter(|id| !found.contains(id)).cloned().collect())
    }
}

// ===================== HTTP error mapping =====================

/// How an engine failure becomes a response, for an app that wants to hand one straight back.
/// Plain text, deliberately: this crate serves HTML pages now, and a page-level error belongs in the
/// app's own shell (see `crud`'s components, whose `submit` returns the `Error` for exactly
/// that reason).
impl axum::response::IntoResponse for Error {
    fn into_response(self) -> axum::response::Response {
        use axum::http::StatusCode as S;
        let code = match &self {
            Error::NotFound => S::NOT_FOUND,
            Error::ReadOnly => S::METHOD_NOT_ALLOWED,
            Error::BadRequest(_) => S::BAD_REQUEST,
            Error::Conflict(_) => S::CONFLICT,
            Error::Validation(_) | Error::BatchRejected(_) => S::UNPROCESSABLE_ENTITY,
            Error::Unauthorized => S::UNAUTHORIZED,
            Error::Forbidden | Error::Csrf => S::FORBIDDEN,
            Error::Backend(_) => S::INTERNAL_SERVER_ERROR,
        };
        (code, self.one_line()).into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::slugify;
    #[test]
    fn slugify_normalizes() {
        assert_eq!(slugify("post"), "post");
        assert_eq!(slugify("post_tag"), "post_tag");
        assert_eq!(slugify("BlogPost"), "blog_post");
        assert_eq!(slugify("authorId"), "author_id");
        assert_eq!(slugify("My Table!"), "my_table");
    }
}
