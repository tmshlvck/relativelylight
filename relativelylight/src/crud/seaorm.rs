//! SeaORM backend flavor: introspection + the `MetaModel` builder + an `Accessor` implementation.
//! This is the only module that depends on SeaORM.

use crate::crud::{RowClass, RowCtx};
use crate::crud::engine::{
    BatchApplied,
    coerce, default_label, slugify, LABEL_KEYS, Accessor, Cardinality, Column, Conflict, ConflictKind, EntityMeta,
    find, Error, ListQuery, LogicalType, Page, Result, RowItem, ValidationErrors,
};
use async_trait::async_trait;
use sea_orm::sea_query::{
    Alias, ConditionType, DynIden, Expr, IntoIden, JoinType, NullOrdering, Query, TableRef,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ColumnType, Condition, ConnectionTrait, DatabaseConnection,
    DbErr, EntityName, EntityTrait, IdenStatic, Identity, IntoActiveModel, Iterable, ModelTrait,
    Order, PaginatorTrait, PrimaryKeyToColumn, QueryFilter, QueryOrder, QuerySelect, QueryTrait,
    Related, RelationDef, RelationTrait, RelationType, Select, SelectModel, Selector, SqlErr,
    TransactionTrait, Value as DbValue,
};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock, Weak};

impl From<DbErr> for Error {
    /// A constraint refusal is a [`Conflict`] (`409`), anything else a `500`. The accessor then
    /// says which of its fields the refusal is about (`SeaAccessor::refine`).
    fn from(e: DbErr) -> Self {
        match refusal(&e) {
            Some(c) => c.into(),
            None => Error::Backend(e.to_string()),
        }
    }
}

/// The constraint refusal `e` is, if it is one. Through sqlx, on any database: its kind and, where
/// the database names it, the constraint. On PostgreSQL also the table and the column: the one a
/// `RAISE … USING COLUMN` set, else a unique violation's key when it is one column. A driver
/// outside sqlx: SeaORM's own reading, which knows unique and foreign keys only.
fn refusal(e: &DbErr) -> Option<Conflict> {
    use sea_orm::sqlx::error::ErrorKind;
    use sea_orm::RuntimeErr;
    if let DbErr::Conn(RuntimeErr::SqlxError(x))
    | DbErr::Exec(RuntimeErr::SqlxError(x))
    | DbErr::Query(RuntimeErr::SqlxError(x)) = e
    {
        let sea_orm::sqlx::Error::Database(db) = &**x else { return None };
        let kind = match db.kind() {
            ErrorKind::UniqueViolation => ConflictKind::Unique,
            ErrorKind::ForeignKeyViolation => ConflictKind::ForeignKey,
            ErrorKind::CheckViolation => ConflictKind::Check,
            _ => return None,
        };
        let mut c = Conflict::new(kind, db.message());
        c.constraint = db.constraint().map(str::to_string);
        if let Some(pg) = db.try_downcast_ref::<sea_orm::sqlx::postgres::PgDatabaseError>() {
            c.table = pg.table().map(str::to_string);
            c.column = match (pg.column(), kind) {
                (Some(col), _) => Some(col.to_string()),
                // PostgreSQL sets no column on a unique violation; its detail names the key.
                (None, ConflictKind::Unique) => pg.detail().and_then(key_column),
                (None, _) => None,
            };
        }
        return Some(c);
    }
    match e.sql_err() {
        Some(SqlErr::UniqueConstraintViolation(m)) => Some(Conflict::new(ConflictKind::Unique, m)),
        Some(SqlErr::ForeignKeyConstraintViolation(m)) => {
            Some(Conflict::new(ConflictKind::ForeignKey, m))
        }
        _ => None,
    }
}

/// The column of a one-column key in a PostgreSQL unique violation's detail,
/// `Key (email)=(ada@example.com) already exists.` Only the shape is read — the words around it are
/// translated with `lc_messages` — and a key of several columns, or of an expression, is `None`:
/// no one field is to blame.
fn key_column(detail: &str) -> Option<String> {
    let (_, rest) = detail.split_once('(')?;
    let (cols, _) = rest.split_once(")=(")?;
    let col = cols.trim().trim_matches('"');
    let plain = !col.is_empty() && col.chars().all(|c| c.is_alphanumeric() || c == '_');
    plain.then(|| col.to_string())
}

use super::meta::*;
use crate::crud::fmt::text;

// ---- Introspection helpers ----

/// The variants of an enum column, in declaration order — empty for any other type. `ColumnType` is
/// `#[non_exhaustive]` upstream, hence the wildcard.
fn enum_variants(ct: &ColumnType) -> Vec<String> {
    match ct {
        ColumnType::Enum { variants, .. } => variants.iter().map(|v| v.to_string()).collect(),
        _ => Vec::new(),
    }
}

fn logical_type(ct: &ColumnType) -> LogicalType {
    match ct {
        ColumnType::Char(_) | ColumnType::String(_) | ColumnType::Text => LogicalType::Text,
        ColumnType::TinyInteger
        | ColumnType::SmallInteger
        | ColumnType::Integer
        | ColumnType::BigInteger
        | ColumnType::TinyUnsigned
        | ColumnType::SmallUnsigned
        | ColumnType::Unsigned
        | ColumnType::BigUnsigned => LogicalType::Int,
        ColumnType::Float | ColumnType::Double => LogicalType::Float,
        // Exact: bound as a `rust_decimal::Decimal`, never as an `f64` (docs/CRUD.md → Money).
        ColumnType::Decimal(_) | ColumnType::Money(_) => LogicalType::Decimal,
        ColumnType::Boolean => LogicalType::Bool,
        ColumnType::Date => LogicalType::Date,
        ColumnType::DateTime
        | ColumnType::Timestamp
        | ColumnType::TimestampWithTimeZone
        | ColumnType::Time => LogicalType::DateTime,
        ColumnType::Uuid => LogicalType::Uuid,
        ColumnType::Json | ColumnType::JsonBinary => LogicalType::Json,
        ColumnType::Enum { .. } => LogicalType::Enum,
        _ => LogicalType::Other,
    }
}

fn first_identity_col(id: &Identity) -> String {
    id.iter().next().map(DynIden::to_string).unwrap_or_default()
}

fn table_ref_name(t: &TableRef) -> String {
    match t {
        TableRef::Table(name, _) => name.1.to_string(),
        _ => String::new(),
    }
}

/// The primary-key column. The crate needs a single-column key, so the first is the key.
fn pk_column<E: EntityTrait>() -> Option<E::Column> {
    <E::PrimaryKey as Iterable>::iter().next().map(|k| k.into_column())
}

/// [`pk_column`], or the error an entity without one is.
fn require_pk<E: EntityTrait>() -> Result<E::Column> {
    pk_column::<E>().ok_or_else(|| Error::Backend("no primary-key column".into()))
}

fn column<E: EntityTrait>(name: &str) -> Option<E::Column> {
    <E::Column as Iterable>::iter().find(|c| c.as_str().eq_ignore_ascii_case(name))
}

/// [`column`], or the `400` a request naming no such column is.
fn known_column<E: EntityTrait>(name: &str) -> Result<E::Column> {
    column::<E>(name).ok_or_else(|| Error::BadRequest(format!("unknown column: {name}")))
}

fn pk_condition<E: EntityTrait>(pk: &str) -> Result<Condition> {
    let c = require_pk::<E>()?;
    Ok(Condition::all().add(c.eq(str_to_db(c.def().get_column_type(), pk))))
}

/// A condition no row meets, said outright rather than left to how a backend renders `IN ()` or
/// `= NULL`.
fn nothing() -> Expr {
    Expr::cust("1 = 0")
}

/// An integer → the ORM value variant matching the column's *actual* width/signedness, so a value
/// written to a `BigInteger`/`Unsigned`/… column has the right `Value` variant (SeaORM type-checks
/// the variant against the column on `set`). Falls back to `Int` (i32) for non-integer column types.
fn int_to_db(ct: &ColumnType, n: i64) -> DbValue {
    match ct {
        ColumnType::TinyInteger => DbValue::from(n as i8),
        ColumnType::SmallInteger => DbValue::from(n as i16),
        ColumnType::Integer => DbValue::from(n as i32),
        ColumnType::BigInteger => DbValue::from(n),
        ColumnType::TinyUnsigned => DbValue::from(n as u8),
        ColumnType::SmallUnsigned => DbValue::from(n as u16),
        ColumnType::Unsigned => DbValue::from(n as u32),
        ColumnType::BigUnsigned => DbValue::from(n as u64),
        _ => DbValue::from(n as i32),
    }
}

/// A typed NULL for an integer column (the `Value` variant must still match the column type).
fn int_null(ct: &ColumnType) -> DbValue {
    match ct {
        ColumnType::TinyInteger => DbValue::TinyInt(None),
        ColumnType::SmallInteger => DbValue::SmallInt(None),
        ColumnType::BigInteger => DbValue::BigInt(None),
        ColumnType::TinyUnsigned => DbValue::TinyUnsigned(None),
        ColumnType::SmallUnsigned => DbValue::SmallUnsigned(None),
        ColumnType::Unsigned => DbValue::Unsigned(None),
        ColumnType::BigUnsigned => DbValue::BigUnsigned(None),
        _ => DbValue::Int(None),
    }
}

/// JSON value → ORM value (for writes), by column type.
fn json_to_db(ct: &ColumnType, v: &Value) -> DbValue {
    if v.is_null() {
        return match logical_type(ct) {
            LogicalType::Int => int_null(ct),
            LogicalType::Float => DbValue::Double(None),
            LogicalType::Decimal => DbValue::Decimal(None),
            LogicalType::Bool => DbValue::Bool(None),
            LogicalType::Date => DbValue::ChronoDate(None),
            _ => DbValue::String(None),
        };
    }
    match logical_type(ct) {
        // A date is bound as a date, never as text: PostgreSQL refuses text for a `date` column, and
        // SQLite would store whatever text it was given. `coerce` has already refused a malformed one.
        LogicalType::Date => DbValue::ChronoDate(v.as_str().and_then(super::engine::parse_date)),
        LogicalType::Int => v.as_i64().map(|n| int_to_db(ct, n)).unwrap_or_else(|| int_null(ct)),
        LogicalType::Float => v.as_f64().map(DbValue::from).unwrap_or(DbValue::Double(None)),
        // `coerce` has made it the decimal's text; a value that isn't one is a typed NULL, which
        // `prepare_write` never lets through (it refused it with the field's error).
        LogicalType::Decimal => DbValue::Decimal(v.as_str().and_then(super::engine::parse_decimal)),
        LogicalType::Bool => DbValue::from(v.as_bool().unwrap_or(false)),
        _ => DbValue::from(v.as_str().unwrap_or_default().to_string()),
    }
}

/// A decimal against its column's declared precision and scale (`NUMERIC(p, s)`): `Ok` unchanged,
/// or the readable error. Checked here because PostgreSQL would **round** a value with too many
/// decimal places (`1.234` into `NUMERIC(12, 2)` is stored as `1.23`) and answer a too-large one
/// with a bare "numeric field overflow". Trailing zeros don't count: `1.500` fits two places.
/// Any other column, an unconstrained `NUMERIC` and a `NULL` pass.
fn decimal_fits(ct: &ColumnType, v: Value) -> std::result::Result<Value, String> {
    let (ColumnType::Decimal(Some((p, s))) | ColumnType::Money(Some((p, s)))) = ct else {
        return Ok(v);
    };
    let Some(d) = v.as_str().and_then(super::engine::parse_decimal) else {
        return Ok(v);
    };
    let d = d.normalize();
    if d.scale() > *s {
        return Err(match s {
            0 => "must be a whole number here".to_string(),
            1 => "at most 1 decimal place".to_string(),
            s => format!("at most {s} decimal places"),
        });
    }
    let whole = d.trunc().abs();
    let int_digits = if whole.is_zero() { 0 } else { whole.to_string().len() as u32 };
    let room = p.saturating_sub(*s);
    if int_digits > room {
        return Err(format!("too large: at most {room} digits before the decimal point"));
    }
    Ok(v)
}

/// A row's label as one SQL expression over its table, written with `{self}` for that table: what the
/// database computes beside the row to show it ([`LABEL_AS`]), and what a relation pointing here
/// sorts and searches by. Made by [`label_sql`](MetaModel::label_sql), by
/// [`label_column`](MetaModel::label_column), or the default column ([`default_label_column`]).
#[derive(Clone)]
struct Label {
    sql: String,
    /// One bare column (`{self}."title"`): it sorts as its type, and its table already searches it
    /// as a field.
    bare: bool,
}

/// The placeholder for the label's own table in [`Label::sql`].
const SELF: &str = "{self}";

/// The column alias the label is selected under, and the key it is kept under in a raw row. No
/// entity has a column called that: a control character can't be in a Rust identifier.
const LABEL_AS: &str = "\u{1}rl_label";

impl Label {
    fn column(col: &str) -> Self {
        Self { sql: format!("{SELF}.{}", quote_ident(col)), bare: true }
    }

    /// The expression on `table` (a table's name or a join's alias), as written.
    fn on(&self, table: &str) -> Expr {
        Expr::cust(format!("({})", self.sql.replace(SELF, &quote_ident(table))))
    }

    /// The expression on `table` as the text it is shown as.
    fn text(&self, table: &str) -> Expr {
        as_text(self.on(table))
    }
}

/// `name` as a quoted SQL identifier, as SQLite and PostgreSQL read one.
fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The label the database computed beside a row ([`LABEL_AS`]).
fn computed_label(row: &Value) -> String {
    row.get(LABEL_AS).and_then(Value::as_str).unwrap_or_default().to_string()
}

/// The column [`default_label`] reads first, among those this entity has: the label relations
/// pointing here sort and search by until the app declares one.
fn default_label_column(fields: &[MetaField]) -> Option<String> {
    let text = |f: &&MetaField| {
        matches!(
            f.logical_type,
            LogicalType::Text | LogicalType::Uuid | LogicalType::Enum | LogicalType::Date | LogicalType::DateTime
        )
    };
    LABEL_KEYS
        .into_iter()
        .find_map(|key| fields.iter().filter(text).find(|f| f.name == key).map(|f| f.name.clone()))
}

/// A model read with its label beside it: the `Model` from its own columns, and the label from the
/// extra one [`SeaAccessor::select`] adds — so the row keeps exactly the shape serde gives the
/// `Model`, and the label costs no query of its own.
struct Labelled<M> {
    model: M,
    label: Option<String>,
}

impl<M: sea_orm::FromQueryResult> sea_orm::FromQueryResult for Labelled<M> {
    fn from_query_result(res: &sea_orm::QueryResult, pre: &str) -> std::result::Result<Self, DbErr> {
        Ok(Self {
            model: M::from_query_result(res, pre)?,
            // Absent when the model has no label, so nothing was selected under the alias.
            label: res.try_get::<Option<String>>(pre, LABEL_AS).ok().flatten(),
        })
    }
}

impl<M: Serialize> Labelled<M> {
    /// The raw row: the model's JSON, with the label under [`LABEL_AS`] when there is one.
    fn raw(&self) -> Value {
        let mut v = serde_json::to_value(&self.model).unwrap();
        if let (Some(label), Value::Object(m)) = (&self.label, &mut v) {
            m.insert(LABEL_AS.to_string(), Value::String(label.clone()));
        }
        v
    }
}

/// A field's column, table-qualified (a search subquery names other tables).
fn field_col<E: EntityTrait>(name: &str) -> Result<Expr> {
    Ok(Expr::col(known_column::<E>(name)?.as_column_ref()))
}

/// `LOWER(expr) LIKE '%term%'` with the term taken literally: search's one matching rule, the same
/// case-insensitive substring on SQLite and PostgreSQL.
fn contains(expr: Expr, term: &str) -> Expr {
    use sea_orm::sea_query::{ExprTrait, Func, LikeExpr};
    let mut pattern = String::from("%");
    for ch in term.to_lowercase().chars() {
        if matches!(ch, '%' | '_' | '\\') {
            pattern.push('\\');
        }
        pattern.push(ch);
    }
    pattern.push('%');
    Expr::expr(Func::lower(expr)).like(LikeExpr::new(pattern).escape('\\'))
}

/// `CAST(expr AS TEXT)`: a number, date, UUID or enum as the text it is shown as.
fn as_text(expr: Expr) -> Expr {
    use sea_orm::sea_query::ExprTrait;
    expr.cast_as(Alias::new("TEXT"))
}

/// String (URL value) → ORM value, by column type.
fn str_to_db(ct: &ColumnType, s: &str) -> DbValue {
    let as_text = || DbValue::from(s.to_string());
    match logical_type(ct) {
        LogicalType::Int => s.parse::<i64>().ok().map(|n| int_to_db(ct, n)).unwrap_or_else(as_text),
        LogicalType::Float => s.parse::<f64>().ok().map(DbValue::from).unwrap_or_else(as_text),
        // A decimal as a decimal, so `filter[price]=0.30` is the number 0.3 (PostgreSQL won't compare
        // `numeric` with text). One that doesn't parse is a typed NULL — matches nothing, as a date.
        LogicalType::Decimal => DbValue::Decimal(super::engine::parse_decimal(s)),
        LogicalType::Bool => DbValue::from(matches!(s, "true" | "1")),
        // A UUID has to be bound as one. Left as a string it compares against a `Uuid` column as a
        // different type and quietly matches **nothing** — so `filter[handle]=<uuid>` returned an
        // empty listing, and a `pk_in` delete on a UUID-keyed table selected no rows. Both fail in
        // the safe direction, which is why they are easy to miss.
        LogicalType::Uuid => s.parse::<sea_orm::prelude::Uuid>().ok().map(DbValue::from).unwrap_or_else(as_text),
        // A date as a date (PostgreSQL won't compare `date` with text). One that doesn't parse is a
        // typed NULL, which `=` and `>=` match nothing against — the safe direction, as for a UUID.
        LogicalType::Date => DbValue::ChronoDate(super::engine::parse_date(s)),
        _ => as_text(),
    }
}

/// URL values → ORM values of column `c`, as [`str_to_db`] binds each.
fn str_values(c: impl ColumnTrait, vals: &[String]) -> Vec<DbValue> {
    let def = c.def();
    vals.iter().map(|v| str_to_db(def.get_column_type(), v)).collect()
}

/// JSON values → ORM values of column `c`, as [`json_to_db`] binds each.
fn json_values(c: impl ColumnTrait, vals: &[Value]) -> Vec<DbValue> {
    let def = c.def();
    vals.iter().map(|v| json_to_db(def.get_column_type(), v)).collect()
}

/// A junction primary-key value (int or string) → ORM value.
fn key_to_db(v: &Value) -> DbValue {
    if let Some(n) = v.as_i64() {
        DbValue::from(n)
    } else if v.is_null() {
        DbValue::Int(None)
    } else {
        DbValue::from(text(Some(v)))
    }
}

// ---- Reading relations ----

/// Rows per `IN (…)` list: well under SQLite's bound-parameter limit, and what keeps an unpaginated
/// export from building one statement the size of the table.
const IN_CHUNK: usize = 500;

/// The most links an inverse to-many shows; the rest are counted in a trailing `{"more": n}`. N:M
/// is never cut — it is edited through the same value, and a cut set would save as fewer links.
const INVERSE_SHOWN: usize = 100;

struct Nm {
    junction: String,
    source_col: String,
    target_col: String,
}

impl Nm {
    /// Delete the junction rows whose source column `sources` matches: this relation's links from
    /// one row (`|c| c.eq(key)`) or from every row of a subquery.
    fn unlink(&self, sources: impl FnOnce(Expr) -> Expr) -> sea_orm::sea_query::DeleteStatement {
        Query::delete()
            .from_table(Alias::new(&self.junction))
            .and_where(sources(Expr::col(Alias::new(&self.source_col))))
            .to_owned()
    }
}

// ---- Cross-entity registry (keeps relations resolvable inside the backend) ----

/// The minimal capability one entity needs from a *sibling* entity to resolve a relation into a
/// `{id, label}` link: fetch raw rows by key, a page's worth at a time, and label them. Implemented by `SeaAccessor` for
/// itself. Note these return **raw** model rows (no relation resolution) — resolving a link must not
/// recurse into the target's own relations.
#[async_trait]
trait SeaRow: Send + Sync {
    fn slug(&self) -> &str;
    fn pk_col(&self) -> String;
    fn label_of(&self, raw: &Value) -> String;
    /// The columns `label_of` joins, when it is made of columns: what lets an entity pointing *here*
    /// sort and search by the label. `None`: neither.
    fn label(&self) -> Option<Label>;
    /// A key of this entity, typed from text as its primary-key column binds it.
    fn pk_value(&self, key: &str) -> DbValue;
    /// The rows whose `col` is one of `vals`, in primary-key order.
    async fn list_in(&self, col: &str, vals: &[Value]) -> Result<Vec<Value>>;
    /// Run the label's SQL once over no rows: what [`Crud::check`](super::Crud::check) asks, since
    /// a database checks an expression only when it runs.
    async fn check_label(&self) -> Result<()>;
    /// Whether every relation [`default_sort`](MetaModel::default_sort) names can be ordered: its
    /// target registered and knowing its label as SQL. What [`Crud::check`](super::Crud::check)
    /// adds to the checks registering made.
    fn check_sort(&self) -> Result<()>;
}

/// Table-name → sibling row source. Holds `Weak` refs (the strong `Arc`s live in the `Engine` as
/// `dyn Accessor`), so there's no reference cycle and nothing to free explicitly.
#[derive(Default)]
pub(super) struct SeaRegistry {
    rows: RwLock<BTreeMap<String, Weak<dyn SeaRow>>>,
}

impl SeaRegistry {
    /// Make `model` an accessor over `db`, known to its siblings by table name: what
    /// [`Crud::register`](super::Crud::register) hands the engine.
    pub(super) fn accessor<E>(self: &Arc<Self>, db: DatabaseConnection, model: MetaModel<E>) -> Arc<dyn Accessor>
    where
        E: EntityTrait + Send + Sync,
        E::Model: Serialize + Sync + IntoActiveModel<E::ActiveModel>,
        E::ActiveModel: ActiveModelTrait<Entity = E> + Default + Send + Sync,
    {
        model.check_default_sort();
        let table = model.table.clone();
        let acc = Arc::new(SeaAccessor { db, model, registry: self.clone() });
        // Same instance serves two roles: a sibling row source (weak, for relation resolution) and
        // the engine's accessor (strong, keeps it alive).
        let as_row: Arc<dyn SeaRow> = acc.clone();
        self.insert(&table, Arc::downgrade(&as_row));
        acc
    }

    fn insert(&self, table: &str, w: Weak<dyn SeaRow>) {
        self.rows.write().unwrap().insert(table.to_string(), w);
    }
    fn by_table(&self, table: &str) -> Option<Arc<dyn SeaRow>> {
        self.rows.read().unwrap().get(table).and_then(Weak::upgrade)
    }

    /// Every registered model's label run once: the first that fails, named.
    pub(super) async fn check(&self) -> Result<()> {
        let rows: Vec<Arc<dyn SeaRow>> = self.rows.read().unwrap().values().filter_map(Weak::upgrade).collect();
        for row in rows {
            row.check_label().await?;
            row.check_sort()?;
        }
        Ok(())
    }
}

/// Build a `{id, label}` relation link from a raw target row. Just identity + label — no URL.
fn link(target: Option<&dyn SeaRow>, raw: &Value) -> Value {
    match target {
        Some(t) => {
            let id = raw.get(t.pk_col()).cloned().unwrap_or(Value::Null);
            json!({ "id": id, "label": t.label_of(raw) })
        }
        None => {
            let id = raw.get("id").cloned().unwrap_or(Value::Null);
            json!({ "id": id, "label": default_label(raw) })
        }
    }
}

// ---- MetaModel builder ----

pub struct MetaModel<E: EntityTrait> {
    /// Public identifier / URL segment. Defaults to `slugify(table_name)`; override before register.
    pub slug: String,
    validate_row: Option<RowValidator>,
    /// The label as SQL — what lets a relation pointing here sort and search by it. Set by
    /// [`label_sql`](MetaModel::label_sql) or [`label_column`](MetaModel::label_column), else the
    /// [`default_label_column`]. `None`: the label is `#<pk>`, and nothing sorts by it.
    label: Option<Label>,
    /// The label shown is the one the database computed ([`computed_label`]); else [`default_label`],
    /// which falls past a NULL to the next conventional column.
    declared_label: bool,
    table: String,
    fields: Vec<MetaField>,
    relations: Vec<MetaRelation>,
    nm: HashMap<String, Nm>,
    /// The primary-key column's name.
    pk: String,
    /// The entity-wide settings: `view_path`, `picker_create`, `picker_create_fields`, `row_class`.
    meta: EntityMeta,
    /// `(constraint, message)`: the words for a refusal ([`constraint_message`](MetaModel::constraint_message)).
    constraint_messages: Vec<(String, String)>,
    /// The entity the model is of: the type is what matters.
    _entity: E,
}

impl<E: EntityTrait + EntityName> MetaModel<E> {
    pub fn new(entity: E) -> Self {
        let table = entity.table_name().to_string();
        let slug = slugify(&table);
        let pk = pk_column::<E>().map(|c| c.as_str().to_string()).unwrap_or_default();

        let raw = introspect_relations::<E>();
        let fk_cols: Vec<String> = raw.iter().filter(|r| r.owns_fk).map(|r| r.from_col.clone()).collect();

        let fields: Vec<MetaField> = <E::Column as Iterable>::iter()
            .map(|c| {
                let name = c.as_str().to_string();
                let is_pk = name == pk;
                let is_fk = fk_cols.contains(&name);
                let def = c.def();
                let lt = logical_type(def.get_column_type());
                MetaField {
                    options: enum_variants(def.get_column_type()),
                    // NOT NULL, nothing to fall back on, and not the key the database assigns.
                    required: !def.is_null() && def.get_column_default().is_none() && !is_pk,
                    nullable: def.is_null(),
                    // A native date-time or time column can't be written through the engine (an
                    // instant is integer seconds, `.datetime()`; TIME.md §1), so it starts read-only:
                    // shown and sorted, never offered as an input.
                    read_only: is_pk || lt == LogicalType::DateTime,
                    hidden: is_fk,
                    is_pk,
                    ..MetaField::base(name, lt)
                }
            })
            .collect();

        let relations = raw
            .into_iter()
            .map(|r| MetaRelation {
                fk_column: r.owns_fk.then(|| r.from_col.clone()),
                read_only: !r.owns_fk,
                owns_fk: r.owns_fk,
                from_col: r.from_col,
                to_col: r.to_col,
                ..MetaRelation::base(r.name, r.target, r.cardinality)
            })
            .collect();

        Self {
            slug,
            validate_row: None,
            label: default_label_column(&fields).map(|c| Label::column(&c)),
            declared_label: false,
            table,
            fields,
            relations,
            nm: HashMap::new(),
            pk,
            meta: EntityMeta::default(),
            constraint_messages: Vec::new(),
            _entity: entity,
        }
    }

    pub fn fields(&self) -> impl Iterator<Item = &MetaField> {
        self.fields.iter()
    }
    /// A column, to configure before registering. **Panics** if there is no such column — this is a
    /// wiring mistake, and failing at startup is the point.
    ///
    /// The message names the table and lists what *is* there, because the usual way to arrive here
    /// is a column that was renamed or removed out from under an app's setup code, and "no field
    /// 'purged_at'" on its own doesn't say which model or what to write instead.
    pub fn field(&mut self, name: &str) -> &mut MetaField {
        let (table, known) = (self.table.clone(), self.field_names());
        self.fields.iter_mut().find(|f| f.name == name).unwrap_or_else(|| {
            panic!("{table}: no column '{name}'. It has: {known}")
        })
    }

    fn field_names(&self) -> String {
        self.fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>().join(", ")
    }

    fn relation_names(&self) -> String {
        self.relations.iter().map(|r| r.name.as_str()).collect::<Vec<_>>().join(", ")
    }
    pub fn relations(&self) -> impl Iterator<Item = &MetaRelation> {
        self.relations.iter()
    }
    /// A relation, to configure before registering. **Panics** if there is no such relation, naming
    /// the table and what it does have — see [`field`](MetaModel::field).
    pub fn relation(&mut self, name: &str) -> &mut MetaRelation {
        let (table, known) = (self.table.clone(), self.relation_names());
        self.relations.iter_mut().find(|r| r.name == name).unwrap_or_else(|| {
            panic!("{table}: no relation '{name}'. It has: {known}")
        })
    }

    /// Label rows by an SQL expression the database computes beside each row: several columns
    /// (`"{self}.first_name || ' ' || {self}.last_name"`), or what a row needs when its own columns
    /// don't say which one it is — a licence `CZ.66.1234 (Jan Novak)`, named by its holder in another
    /// table. `{self}` stands for this table (quoted; the alias of the join when a
    /// relation sorts by it), and the expression's own subqueries use aliases of their own:
    ///
    /// ```ignore
    /// license.label_sql(
    ///     "{self}.number || coalesce(' (' || (SELECT p.first_name || ' ' || p.last_name \
    ///                                         FROM person p WHERE p.id = {self}.person_id) || ')', '')",
    /// );
    /// ```
    ///
    /// Read as text in the same `SELECT` as the rows, so it costs no query: every relation cell, select
    /// option, picker row and chip pointing here shows it, sorts by it and finds by it, and so does
    /// this entity's own search. It is no column: never in a table, a form or CSV, never written. A
    /// NULL label shows blank, so `coalesce` the optional parts. The SQL is the app's and must run on
    /// its database; [`Crud::check`](crate::crud::Crud::check) runs it once at startup
    /// ([CRUD.md → Row labels](https://github.com/tmshlvck/relativelylight/blob/main/docs/CRUD.md#row-labels)).
    pub fn label_sql(&mut self, sql: impl Into<String>) -> &mut Self {
        self.set_label(Label { sql: sql.into(), bare: false })
    }

    /// Label rows by one of their columns, and let relations pointing here sort (as the column's
    /// type: numbers as numbers) and search by it. A label of several columns, or of other tables, is
    /// [`label_sql`](MetaModel::label_sql). Panics if the column isn't this entity's, as
    /// [`field`](MetaModel::field).
    pub fn label_column(&mut self, col: &str) -> &mut Self {
        if !self.fields.iter().any(|f| f.name == col) {
            panic!("{}: no column '{col}' to label rows by. It has: {}", self.table, self.field_names());
        }
        self.set_label(Label::column(col))
    }

    /// Make `label` the row's label, shown as the database computes it.
    fn set_label(&mut self, label: Label) -> &mut Self {
        self.label = Some(label);
        self.declared_label = true;
        self
    }

    /// The junction behind `rel`, when it is an N:M.
    fn nm_of(&self, rel: &MetaRelation) -> Option<&Nm> {
        self.nm.get(&rel.name).filter(|_| rel.is_nm)
    }

    /// A raw row's own key, as its N:M junction rows hold it.
    fn junction_key(&self, raw: &Value) -> DbValue {
        key_to_db(raw.get(&self.pk).unwrap_or(&Value::Null))
    }

    /// The label a raw row (read with [`LABEL_AS`] beside it) is shown by.
    fn label_text(&self, raw: &Value) -> String {
        match self.declared_label {
            true => computed_label(raw),
            false => default_label(raw),
        }
    }

    /// The words a form shows when the database refuses a write to this entity through the
    /// constraint (or unique index) named `constraint` — a unique index, a foreign key, a `CHECK`, or
    /// a trigger raising one of those with `CONSTRAINT = '…'`. The form re-renders as it does for a
    /// validator's refusal, with the message under the field the database named, else in its banner
    /// ([CRUD.md → When the database refuses a write](https://github.com/tmshlvck/relativelylight/blob/main/docs/CRUD.md#when-the-database-refuses-a-write)).
    ///
    /// Without one the form says "already used" for a unique violation and "refused by the
    /// database" otherwise: the database's own message names tables and constraints, so it is not
    /// shown. Only a database that names its constraints (PostgreSQL, not SQLite) finds these.
    ///
    /// ```ignore
    /// work_order.constraint_message("work_order_customer_address", "The address must be one of the airline's own.");
    /// ```
    pub fn constraint_message(&mut self, constraint: &str, message: impl Into<String>) -> &mut Self {
        self.constraint_messages.retain(|(c, _)| c != constraint);
        self.constraint_messages.push((constraint.to_string(), message.into()));
        self
    }

    /// Check a written row as a whole: `Err(errors)` refuses the write, with field messages under
    /// their fields and general ones in the banner. Runs on every surface after each field's own
    /// checks, over the fields the write carries.
    pub fn validate_row<F>(&mut self, f: F) -> &mut Self
    where
        F: Fn(&Map<String, Value>) -> std::result::Result<(), ValidationErrors>
            + Send
            + Sync
            + 'static,
    {
        self.validate_row = Some(Box::new(f));
        self
    }

    /// Where a row of this entity is viewed as a **page of the app's own** — `"/post/{id}"`, `{id}`
    /// replaced with the row's id (percent-encoded). Every surface that shows a row points there:
    /// a table's **View** (the built-in dialog is then not offered: `?show=` opens nothing), and a
    /// relation's link to one of these rows, as its `href` without the script (with it, the link
    /// still opens the row in a dialog over the page — see `Engine::picker_view`).
    ///
    /// The page is the app's route, so its gate is the app's check: `Engine` is ungated, so ask
    /// `Engine::decide(slug, Operation::Read, &headers)` before `Engine::get`, as a table does
    /// before its own dialog. Point it at a page of your own, not at a table's `?show=`, which this
    /// turns off.
    ///
    /// ```ignore
    /// post.view_path("/post/{id}");
    /// ```
    pub fn view_path(&mut self, template: impl Into<String>) -> &mut Self {
        self.meta.view_path = Some(template.into());
        self
    }

    /// Whether "+ New" on a relation field pointing at this entity may create one of its rows —
    /// whatever `Engine::picker_create` says for the rest. `false` for a table your own pages show
    /// read-only, or rows that need more than a form to make; `true` to offer it for this target
    /// alone. A relation's own [`MetaRelation::picker_create`] still wins, and the gate still decides per
    /// caller. Its button isn't drawn when off, and the picker's create URLs for it answer `400`.
    ///
    /// ```ignore
    /// user.picker_create(false);   // accounts are made by an administrator, never from a form
    /// ```
    pub fn picker_create(&mut self, on: bool) -> &mut Self {
        self.meta.picker_create = Some(on);
        self
    }

    /// The fields "+ New"'s create form shows for this entity, in this order — as `Form::fields`.
    /// Without it the form shows every writable column. It covers every relation that points here.
    /// **Panics** if a name is neither a field nor a relation of this entity, as
    /// [`field`](MetaModel::field).
    ///
    /// ```ignore
    /// airline.picker_create_fields(["name", "hq"]);   // what a new airline needs on the spot
    /// ```
    pub fn picker_create_fields<I, S>(&mut self, names: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let names: Vec<String> = names.into_iter().map(Into::into).collect();
        for name in &names {
            let known = self.fields.iter().any(|f| &f.name == name)
                || self.relations.iter().any(|r| &r.name == name);
            if !known {
                panic!(
                    "{}: no field or relation '{name}' for picker_create_fields. It has: {}; {}",
                    self.table,
                    self.field_names(),
                    self.relation_names()
                );
            }
        }
        self.meta.picker_create_fields = names;
        self
    }

    /// A CSS class for each row, from the row: how a table says something without a column
    /// saying it. Like the [display formatters](MetaField::format_cell) it belongs to the entity, so
    /// every table of it uses it — its own page, `Admin`, an accounts panel — but not a picker's
    /// list. The closure gets a [`RowCtx`] (the `row()` and the request's `headers()`) and returns
    /// the class, or `None`:
    ///
    /// ```ignore
    /// invoice.row_class(|cx| match cx.row()["status"].as_str() {
    ///     Some("overdue") => Some("table-danger".into()),
    ///     Some("draft") => Some("text-body-secondary".into()),
    ///     _ => None,
    /// });
    /// ```
    ///
    /// The class lands in the `<tr class>` attribute, escaped like any other value (it is not
    /// HTML); Bootstrap's `table-*` contextual classes are the obvious things to reach for.
    pub fn row_class<F>(&mut self, class: F) -> &mut Self
    where
        F: Fn(&RowCtx) -> Option<String> + Send + Sync + 'static,
    {
        self.meta.row_class = Some(RowClass::new(class));
        self
    }

    /// The order this entity's rows come in wherever a listing asks for none: ascending by
    /// `column` — a field, or a to-one relation, which sorts by the label it shows. Call again (or
    /// [`default_sort_desc`](MetaModel::default_sort_desc)) for secondary keys; the primary key
    /// still breaks the last tie. It orders a relation's options pointing here, the picker, every
    /// [`Table`](crate::crud::Table) of the entity (a table's own `sort`, and the URL's, come
    /// first), and anything else that lists the entity unsorted — [`Engine::list`](crate::crud::Engine::list)
    /// applies it.
    ///
    /// ```ignore
    /// work_type.default_sort("position");   // tick boxes in the order the printed form has them
    /// note.default_sort_desc("created_at"); // newest first
    /// ```
    ///
    /// Checked when the model is registered, which **panics** naming a column that isn't a
    /// sortable, readable field or a to-one relation of this entity; a relation's target must also
    /// know its label as SQL ([`label_column`](MetaModel::label_column)), which
    /// [`Crud::check`](crate::crud::Crud::check) reports, as does the first table to render.
    pub fn default_sort(&mut self, column: impl Into<String>) -> &mut Self {
        self.meta.default_sort.push((column.into(), false));
        self
    }

    /// [`default_sort`](MetaModel::default_sort), descending.
    pub fn default_sort_desc(&mut self, column: impl Into<String>) -> &mut Self {
        self.meta.default_sort.push((column.into(), true));
        self
    }

    /// Refuse a default sort key this model can't order by, naming it: what registering checks,
    /// once every other setting (a field made write-only, a relation hidden) is in. Whether a
    /// relation's target knows its label waits for [`Crud::check`](crate::crud::Crud::check).
    fn check_default_sort(&self) {
        let cols = self.columns();
        for (name, _) in &self.meta.default_sort {
            let why = match find(&cols, name) {
                None => format!("no field or relation '{name}'. It has: {}; {}", self.field_names(), self.relation_names()),
                Some(Column::Field { write_only: true, .. }) => {
                    format!("'{name}' is write-only, and ordering rows by it would tell how its values compare")
                }
                Some(Column::Field { sortable: false, .. }) => format!("column '{name}' is not sortable"),
                Some(Column::Field { .. }) => continue,
                Some(Column::Relation { cardinality: Cardinality::ToOne, fk_column: Some(_), .. }) => continue,
                Some(Column::Relation { .. }) => {
                    format!("cannot sort by '{name}': a row has many {name}, so there is no single label to order on")
                }
            };
            panic!("{}: default_sort: {why}", self.table);
        }
    }

    /// Declare a relation to another model (required for N:M). Chainable.
    pub fn relate<T>(&mut self, other: &MetaModel<T>) -> &mut Self
    where
        E: Related<T> + Send + Sync + 'static,
        E::Model: ModelTrait<Entity = E> + Serialize + Send + Sync,
        T: EntityTrait + EntityName + Copy + Send + Sync + 'static,
        T::Model: Serialize + Send + Sync,
    {
        let to = <E as Related<T>>::to();
        let via = <E as Related<T>>::via();
        let junction = table_ref_name(&to.from_tbl);
        let target_col = first_identity_col(&to.from_col);
        let source_col = via.as_ref().map(|d| first_identity_col(&d.to_col)).unwrap_or_default();

        self.nm.insert(
            other.slug.clone(),
            Nm {
                junction,
                source_col,
                target_col,
            },
        );
        self.relations.push(MetaRelation {
            from_col: self.pk.clone(),
            is_nm: true,
            ..MetaRelation::base(other.slug.clone(), other.table.clone(), Cardinality::ToMany)
        });
        self
    }

    fn columns(&self) -> Vec<Column> {
        let mut out = Vec::new();
        let mut emitted: Vec<String> = Vec::new();
        for f in &self.fields {
            if let Some(r) = self
                .relations
                .iter()
                .find(|r| r.owns_fk && r.fk_column.as_deref() == Some(f.name.as_str()))
            {
                out.push(relation_column(r, self.relation_required(r)));
                emitted.push(r.name.clone());
            } else if !f.hidden {
                out.push(Column::Field {
                    name: f.name.clone(),
                    logical_type: f.logical_type,
                    read_only: f.read_only,
                    write_only: f.write_only,
                    create_only: f.create_only,
                    nullable: f.nullable,
                    // The schema facts, narrowed by the app's config: a field it has made unwritable
                    // can't be required of a caller. Kept here rather than in `MetaField::required` so
                    // flipping `read_only` after `MetaModel::new` does the right thing.
                    required: f.required && !f.read_only && !f.hidden,
                    options: f.options.clone(),
                    option_labels: f.option_labels.clone(),
                    label: f.label.clone(),
                    description: f.description.clone(),
                    default: f.default.clone(),
                    display: f.display,
                    // `Json`/`Other` order by whatever the backend's internal representation happens
                    // to compare as — a total order, but not one that means anything to a reader.
                    sortable: !matches!(f.logical_type, LogicalType::Json | LogicalType::Other),
                    format_cell: f.format_cell.clone(),
                    format_view: f.format_view.clone(),
                });
            }
        }
        for r in &self.relations {
            if !r.hidden && !emitted.contains(&r.name) {
                out.push(relation_column(r, self.relation_required(r)));
            }
        }
        out
    }

    /// Whether a relation must be given on create: a to-one that owns its foreign key, over a
    /// required (NOT NULL, no default) column, that the caller may write. The **one** rule — the
    /// save refuses its absence by it and the form marks it (`Column::Relation::required`), so the
    /// two can't disagree.
    fn relation_required(&self, r: &MetaRelation) -> bool {
        !r.read_only
            && !r.hidden
            && r.owns_fk
            && r.fk_column.as_ref().is_some_and(|fk| self.fields.iter().any(|f| &f.name == fk && f.required))
    }

    fn read_scalars(&self, full: &Value) -> Map<String, Value> {
        let mut m = Map::new();
        for f in &self.fields {
            if f.hidden || f.write_only {
                continue;
            }
            let v = full.get(&f.name).cloned().unwrap_or(Value::Null);
            // A decimal reads as its text, which is what `rust_decimal` serializes by default. Its
            // `serde-float` / `serde-arbitrary-precision` features make it a JSON number instead,
            // and one number's text is the decimal's own only with the latter; the form, the CSV
            // and `FmtCtx::value()` get text either way, so one decimal has one form here.
            let v = match (f.logical_type, v) {
                (LogicalType::Decimal, Value::Number(n)) => Value::String(n.to_string()),
                (_, v) => v,
            };
            let v = match &f.on_read {
                Some(t) => t(&v),
                None => v,
            };
            m.insert(f.name.clone(), v);
        }
        m
    }

    /// Coerce + validate writable scalar fields; split out relation ops (to-one FK / N:M ids).
    fn prepare_write(&self, obj: &Map<String, Value>, is_create: bool) -> Result<Prepared> {
        let mut errs = ValidationErrors::new();
        let (mut scalars, mut to_one, mut nm_ops) = (Vec::new(), Vec::new(), Vec::new());

        for f in &self.fields {
            if f.hidden || f.read_only || (is_create && f.is_pk) {
                continue;
            }
            // A field the caller *can* write and must: absent on create is a client error (422 with the
            // field named), where letting it through produced a 500 carrying the database's own message.
            // Skipped for update, where an absent field means "leave it alone" — requiring it there would
            // make partial updates impossible.
            let Some(raw) = obj.get(&f.name) else {
                if is_create && f.required {
                    errs.field(&f.name, "required");
                }
                continue;
            };
            if f.create_only && !is_create {
                errs.field(&f.name, "set only when the record is created");
                continue;
            }
            let coerced = coerce(f.logical_type, raw).and_then(|v| match column::<E>(&f.name) {
                Some(c) => decimal_fits(c.def().get_column_type(), v),
                None => Ok(v),
            });
            let checked = coerced.map(|v| f.normalize_blank(v)).and_then(|norm| {
                // An explicit `null` for a NOT NULL column is the same client error, and it is one on
                // *update* too — nulling such a column can never succeed.
                if f.required && norm.is_null() {
                    return Err("required".to_string());
                }
                // A closed set is checked before the app's own validator, so a predicate never sees a
                // value the column can't hold. Without this the database decided — a 500 on a real
                // enum column, or silently-stored nonsense where the "enum" is a text column.
                if let Some(e) = f.options_error(&norm) {
                    return Err(e);
                }
                match &f.validate {
                    Some(v) => v(&norm).map(|()| norm),
                    None => Ok(norm),
                }
            });
            match checked {
                Err(e) => errs.field(&f.name, e),
                Ok(norm) => {
                    let out = match &f.on_write {
                        Some(t) => t(norm),
                        None => norm,
                    };
                    scalars.push((f.name.clone(), out));
                }
            }
        }

        for r in &self.relations {
            if r.read_only || r.hidden {
                continue;
            }
            // A to-one over a NOT NULL foreign key must be given on create and can't be unlinked —
            // the same rule as a required scalar, named by the relation the form shows.
            let fk_field = r.fk_column.as_ref().and_then(|fk| self.fields.iter().find(|f| &f.name == fk));
            let Some(v) = obj.get(&r.name) else {
                if is_create && self.relation_required(r) {
                    errs.field(&r.name, "required");
                }
                continue;
            };
            if r.owns_fk {
                if v.is_null() && fk_field.is_some_and(|f| !f.nullable) {
                    errs.field(&r.name, "required");
                    continue;
                }
                if let Some(fk) = &r.fk_column {
                    to_one.push((fk.clone(), v.clone()));
                }
            } else if r.is_nm {
                nm_ops.push((r.name.clone(), v.as_array().cloned().unwrap_or_default()));
            }
        }

        if let Some(rv) = &self.validate_row {
            let map: Map<String, Value> = scalars.iter().cloned().collect();
            if let Err(e) = rv(&map) {
                e.fields.into_iter().for_each(|(k, m)| errs.field(k, m));
                e.errors.into_iter().for_each(|m| errs.general(m));
            }
        }

        if errs.is_empty() {
            // The row validator saw the scalars alone; the foreign keys are written as columns too.
            scalars.extend(to_one);
            Ok((scalars, nm_ops))
        } else {
            Err(Error::Validation(errs))
        }
    }
}

/// A relation's backend-agnostic metadata. `target` is the raw table name here; `SeaAccessor::columns`
/// maps it to the target's slug via the registry.
fn relation_column(r: &MetaRelation, required: bool) -> Column {
    Column::Relation {
        required,
        name: r.name.clone(),
        target: r.target.clone(),
        cardinality: r.cardinality,
        fk_column: r.fk_column.clone(),
        read_only: r.read_only,
        label: r.label.clone(),
        description: r.description.clone(),
        // Filled in by `SeaAccessor::columns`, which can ask the registry whether the *target* has a
        // label column. A bare `MetaModel` can't know: the target is another model entirely.
        sortable: false,
        picker_view: r.picker_view,
        picker_create: r.picker_create,
        picker_threshold: r.picker_threshold,
    }
}

struct RawRel {
    name: String,
    target: String,
    cardinality: Cardinality,
    owns_fk: bool,
    from_col: String,
    to_col: String,
}

fn introspect_relations<E: EntityTrait>() -> Vec<RawRel> {
    <E::Relation as Iterable>::iter()
        .map(|r| {
            let def = r.def();
            RawRel {
                name: format!("{r:?}").to_lowercase(),
                target: table_ref_name(&def.to_tbl),
                cardinality: match def.rel_type {
                    RelationType::HasOne => Cardinality::ToOne,
                    RelationType::HasMany => Cardinality::ToMany,
                },
                owns_fk: !def.is_owner,
                from_col: first_identity_col(&def.from_col),
                to_col: first_identity_col(&def.to_col),
            }
        })
        .collect()
}

// ---- SeaAccessor: the SeaORM `Accessor` implementation ----

struct SeaAccessor<E: EntityTrait> {
    db: DatabaseConnection,
    model: MetaModel<E>,
    registry: Arc<SeaRegistry>,
}

impl<E> SeaAccessor<E>
where
    E: EntityTrait + Send + Sync,
    E::Model: Serialize + Sync,
    E::ActiveModel: ActiveModelTrait<Entity = E>,
{
    /// Resolve a relation name from `?sort=` into the relation and the target column its label comes
    /// from — or say, specifically, why that relation can't be ordered.
    fn sortable_relation(&self, name: &str) -> Result<(&MetaRelation, Label)> {
        let rel = self
            .model
            .relations
            .iter()
            .find(|r| r.name == name)
            .ok_or_else(|| Error::BadRequest(format!("unknown column: {name}")))?;
        if !rel.owns_fk || rel.cardinality != Cardinality::ToOne {
            return Err(Error::BadRequest(format!(
                "cannot sort by '{name}': a row has many {name}, so there is no single label to order on"
            )));
        }
        let label = self.registry.by_table(&rel.target).and_then(|t| t.label()).ok_or_else(|| {
            Error::BadRequest(format!(
                "cannot sort by '{name}': the database doesn't know the label of '{}' \
                 (declare it with MetaModel::label_column or MetaModel::label_sql)",
                rel.target
            ))
        })?;
        Ok((rel, label))
    }

    /// The FK column behind a to-one relation name, if `name` is one — `"zone"` → `"zone_id"`.
    fn fk_column_of(&self, name: &str) -> Option<String> {
        self.model
            .relations
            .iter()
            .find(|r| r.name == name && r.owns_fk && r.cardinality == Cardinality::ToOne)
            .and_then(|r| r.fk_column.clone())
    }

    /// A relation filtered through a subquery, when `name` is one: a relation that doesn't own its
    /// foreign key — an N:M (through its link table) or the other side of a to-one (`author.post`).
    fn linked_relation(&self, name: &str) -> Option<&MetaRelation> {
        self.model.relations.iter().find(|r| r.name == name && !r.owns_fk)
    }

    /// The rows linked through `rel` to a target row whose key is one of `keys`; `None`, the rows
    /// linked to none (`filter[tag]=`, as `filter[zone]=` is the rows with no zone). The subquery
    /// is search's, keyed by id instead of label.
    fn linked(&self, rel: &MetaRelation, keys: Option<&[String]>) -> Result<Expr> {
        use sea_orm::sea_query::ExprTrait;
        if keys.is_some_and(|k| k.is_empty()) {
            return Ok(nothing()); // an empty set allows nothing
        }
        let target = self.registry.by_table(&rel.target).ok_or_else(|| {
            Error::BadRequest(format!("cannot filter by '{}': its target is not registered", rel.name))
        })?;
        // Where the links are, the column naming our row, and the one naming the target's.
        let (from, ours, theirs) = match self.model.nm_of(rel) {
            Some(nm) => (nm.junction.clone(), nm.source_col.clone(), nm.target_col.clone()),
            None => (rel.target.clone(), rel.to_col.clone(), target.pk_col()),
        };
        let t = Alias::new(&from);
        let mut sub = Query::select()
            .column((t.clone(), Alias::new(&ours)))
            .from(t.clone())
            // `NOT IN` a set holding a NULL is never true: the rows with no link need it gone.
            .and_where(Expr::col((t.clone(), Alias::new(&ours))).is_not_null())
            .to_owned();
        if let Some(keys) = keys {
            let vals: Vec<DbValue> = keys.iter().map(|k| target.pk_value(k)).collect();
            sub.and_where(Expr::col((t, Alias::new(&theirs))).is_in(vals));
        }
        let here = Expr::col((Alias::new(&self.model.table), Alias::new(&rel.from_col)));
        Ok(match keys {
            Some(_) => here.in_subquery(sub),
            None => here.not_in_subquery(sub),
        })
    }

    /// The column a filter names: a to-one relation's FK, else the column itself. A filter may
    /// name a *relation* — `filter[zone]=7` on a record table is the FK match its user means,
    /// spelled in the vocabulary the columns publish, so a caller never has to know the column is
    /// called `zone_id`.
    fn filter_column(&self, name: &str) -> Result<E::Column> {
        let col_name = self.fk_column_of(name).unwrap_or_else(|| name.to_string());
        column::<E>(&col_name).ok_or_else(|| Error::BadRequest(format!("unknown column: {name}")))
    }

    /// The fields the search box looks in: searchable, and shown (never a hidden or write-only one,
    /// which a search would turn into an oracle on its value).
    fn searchable_fields(&self) -> impl Iterator<Item = &MetaField> {
        self.model.fields.iter().filter(|f| f.searchable && !f.hidden && !f.write_only)
    }

    /// One search term over everything the table shows, as printed (CRUD.md → Search): an `OR` of a
    /// branch per field, the row's own label, and each relation's labels. Nothing to look in matches
    /// nothing.
    fn search_any(&self, term: &str, period: Option<(i64, i64)>) -> Result<Condition> {
        use sea_orm::sea_query::ExprTrait;
        let mut any = Condition::any();
        let needle = term.to_lowercase();
        for f in self.searchable_fields() {
            let col = field_col::<E>(&f.name)?;
            if f.display.as_ref().is_some_and(|d| d.is_datetime()) {
                if let Some((from, to)) = period {
                    any = any.add(col.between(from, to));
                }
                continue;
            }
            let shown = match f.logical_type {
                LogicalType::Text => col.clone(),
                LogicalType::Int
                | LogicalType::Float
                | LogicalType::Decimal
                | LogicalType::Date
                | LogicalType::Uuid
                | LogicalType::Enum => {
                    as_text(col.clone())
                }
                _ => continue,
            };
            any = any.add(contains(shown, term));
            // A choice shown by its label ("In review") matches by the label.
            let labelled: Vec<String> = f
                .option_labels
                .iter()
                .filter(|(_, label)| label.to_lowercase().contains(&needle))
                .map(|(value, _)| value.clone())
                .collect();
            if !labelled.is_empty() {
                any = any.add(as_text(col).is_in(labelled));
            }
        }
        // The row's own label, unless it is one column searched above: it spans columns ("Jan
        // Novak" is in neither alone), or other tables (a licence found by its holder's name).
        if let Some(label) = self.model.label.as_ref().filter(|l| !l.bare) {
            any = any.add(contains(label.text(&self.model.table), term));
        }
        // Each relation by its labels, as its cells show them to any reader of this table.
        let here = Alias::new(&self.model.table);
        for rel in self.model.relations.iter().filter(|r| r.searchable && !r.hidden) {
            let Some(target) = self.registry.by_table(&rel.target) else { continue };
            let Some(label) = target.label() else { continue };
            let t = Alias::new(&rel.target);
            let labelled = |key: &str| {
                Query::select()
                    .column((t.clone(), Alias::new(key)))
                    .from(t.clone())
                    .and_where(contains(label.text(&rel.target), term))
                    .to_owned()
            };
            let keys = match self.model.nm_of(rel) {
                // N:M: the rows linked to a matching target.
                Some(nm) => {
                    let link = Alias::new(&nm.junction);
                    Query::select()
                        .column((link.clone(), Alias::new(&nm.source_col)))
                        .from(link.clone())
                        .and_where(Expr::col((link, Alias::new(&nm.target_col))).in_subquery(labelled(&target.pk_col())))
                        .to_owned()
                }
                // To-one (`from` is our FK) or the other side of a to-many (`to` is theirs).
                None => labelled(&rel.to_col),
            };
            any = any.add(Expr::col((here.clone(), Alias::new(&rel.from_col))).in_subquery(keys));
        }
        if any.is_empty() {
            any = any.add(nothing());
        }
        Ok(any)
    }

    /// Build the query condition from a `ListQuery` (shared by `list` and `delete_many`).
    fn build_condition(&self, q: &ListQuery) -> Result<Condition> {
        let mut cond = Condition::all();
        for (col, term) in &q.search {
            cond = cond.add(match col {
                Some(name) => {
                    let f = self
                        .searchable_fields()
                        .find(|f| f.name == *name)
                        .ok_or_else(|| Error::BadRequest(format!("unknown column: {name}")))?;
                    if !f.logical_type.is_text() {
                        return Err(Error::BadRequest(format!(
                            "column '{name}' is not text: use filter[{name}] for an exact match"
                        )));
                    }
                    Condition::all().add(contains(field_col::<E>(&f.name)?, term))
                }
                None => self.search_any(term, q.search_period)?,
            });
        }
        for (name, val) in &q.eq {
            if let Some(rel) = self.linked_relation(name) {
                let key = [val.clone()];
                cond = cond.add(self.linked(rel, (!val.is_empty()).then_some(&key[..]))?);
                continue;
            }
            let c = self.filter_column(name)?;
            // An empty value means "no value" — `filter[zone]=` finds the rows with no zone, which an
            // equality can't otherwise express. Clearing a filter in the UI drops the key entirely, so
            // the two stay distinct.
            cond = cond.add(if val.is_empty() {
                c.is_null()
            } else {
                match str_to_db(c.def().get_column_type(), val) {
                    // A value the column can't hold (a malformed date) is a typed NULL, and the query
                    // builder writes `= NULL` as `IS NULL`, which would match the rows with no date.
                    // It matches nothing, said outright.
                    DbValue::ChronoDate(None) | DbValue::Decimal(None) => nothing(),
                    v => c.eq(v),
                }
            });
        }
        for (name, from, to) in &q.range {
            let c = self.filter_column(name)?;
            let def = c.def();
            if let Some(from) = from {
                cond = cond.add(c.gte(str_to_db(def.get_column_type(), from)));
            }
            if let Some(to) = to {
                cond = cond.add(c.lte(str_to_db(def.get_column_type(), to)));
            }
        }
        for (name, values) in &q.one_of {
            if let Some(rel) = self.linked_relation(name) {
                cond = cond.add(self.linked(rel, Some(values))?);
                continue;
            }
            let c = self.filter_column(name)?;
            // An empty set allows nothing. Said outright rather than left to how a backend renders
            // `IN ()`, which is a syntax error on some and "no condition" in a careless builder.
            cond = cond.add(match values.is_empty() {
                true => nothing(),
                false => c.is_in(str_values(c, values)),
            });
        }
        if !q.pk_in.is_empty() {
            let c = require_pk::<E>()?;
            cond = cond.add(c.is_in(str_values(c, &q.pk_in)));
        }
        Ok(cond)
    }

    /// `sel` reading the label beside each row, when the model has one: the one place the label's
    /// SQL becomes part of a read, for every read that labels rows (a listing, and the rows behind
    /// another entity's links).
    fn select(&self, sel: Select<E>) -> Selector<SelectModel<Labelled<E::Model>>> {
        let sel = match &self.model.label {
            Some(label) => sel.column_as(label.text(&self.model.table), LABEL_AS),
            None => sel,
        };
        sel.into_model()
    }

    /// Turn labelled model rows into listing items, finished (relations resolved) unless `terse`.
    async fn rows_to_items(&self, rows: &[Labelled<E::Model>], terse: bool, cut: bool) -> Result<Vec<RowItem>> {
        let pk_col = &self.model.pk;
        let raws: Vec<Value> = rows.iter().map(Labelled::raw).collect();
        let mut finished = if terse { Vec::new() } else { self.finish_many(&raws, cut).await? }.into_iter();
        Ok(raws
            .iter()
            .map(|raw| RowItem {
                id: raw.get(pk_col).cloned().unwrap_or(Value::Null),
                label: self.model.label_text(raw),
                row: finished.next(),
            })
            .collect())
    }

    /// Coerce + validate one write body into the pieces a row insert/update needs. Pure: no database, so
    /// a batch can run this for every row before opening a transaction.
    fn prepare(&self, body: &Value, is_create: bool) -> Result<Prepared> {
        let obj = body.as_object().ok_or_else(|| Error::BadRequest("expected a JSON object".into()))?;
        self.model.prepare_write(obj, is_create)
    }

    /// The finished, ready-to-send row: visible scalars (`on_read` applied) + resolved relations.
    async fn finish(&self, raw: &Value) -> Result<Value> {
        Ok(self.finish_many(std::slice::from_ref(raw), true).await?.remove(0))
    }

    /// Finish a page of rows, resolving each relation for all of them at once: one `IN (…)` query
    /// per relation (per [`IN_CHUNK`] keys) however many rows there are. `cut` caps an inverse
    /// to-many at [`INVERSE_SHOWN`]; only an unpaginated listing (the CSV export) asks for all.
    async fn finish_many(&self, raws: &[Value], cut: bool) -> Result<Vec<Value>> {
        let mut out: Vec<Map<String, Value>> = raws.iter().map(|r| self.model.read_scalars(r)).collect();
        for r in self.model.relations.iter().filter(|r| !r.hidden) {
            for (row, v) in out.iter_mut().zip(self.resolve_many(r, raws, cut).await?) {
                row.insert(r.name.clone(), v);
            }
        }
        Ok(out.into_iter().map(Value::Object).collect())
    }

    /// One relation of every row in `raws`, in order: a link (to-one) or an array of links (to-many,
    /// N:M).
    async fn resolve_many(&self, r: &MetaRelation, raws: &[Value], cut: bool) -> Result<Vec<Value>> {
        let target = self.registry.by_table(&r.target);
        // The distinct non-null keys this relation joins on, in first-seen order.
        let key_col = if r.is_nm { &self.model.pk } else { &r.from_col };
        let keys_of = |raw: &Value| raw.get(key_col).filter(|k| !k.is_null()).cloned();
        let mut seen = std::collections::HashSet::new();
        let keys: Vec<Value> =
            raws.iter().filter_map(keys_of).filter(|k| seen.insert(text(Some(k)))).collect();

        if r.is_nm {
            let mut by_key: HashMap<String, Vec<Value>> = HashMap::new();
            if let (Some(nm), Some(t), false) = (self.model.nm_of(r), target.as_deref(), keys.is_empty()) {
                by_key = self.nm_links(nm, t, &keys).await?;
            }
            return Ok(raws
                .iter()
                .map(|raw| {
                    let k = text(keys_of(raw).as_ref());
                    Value::Array(by_key.remove(&k).unwrap_or_default())
                })
                .collect());
        }

        let rows = match (&target, keys.is_empty()) {
            (Some(t), false) => {
                let col = if r.owns_fk { t.pk_col() } else { r.to_col.clone() };
                t.list_in(&col, &keys).await?
            }
            _ => Vec::new(),
        };
        let t = target.as_deref();

        if r.owns_fk {
            let pk = t.map(|t| t.pk_col()).unwrap_or_default();
            let by_pk: HashMap<String, &Value> =
                rows.iter().map(|tr| (text(tr.get(&pk)), tr)).collect();
            return Ok(raws
                .iter()
                .map(|raw| match keys_of(raw) {
                    None => Value::Null,
                    Some(fk) => {
                        let id = text(Some(&fk));
                        match by_pk.get(&id) {
                            Some(tr) => link(t, tr),
                            None => json!({ "id": fk, "label": format!("#{id}") }),
                        }
                    }
                })
                .collect());
        }

        // Inverse (has_many / has_one): the target rows whose `to_col` holds this row's `from_col`.
        let mut by_key: HashMap<String, Vec<Value>> = HashMap::new();
        for tr in &rows {
            let k = text(tr.get(&r.to_col));
            by_key.entry(k).or_default().push(link(t, tr));
        }
        Ok(raws
            .iter()
            .map(|raw| {
                let mut links =
                    keys_of(raw).and_then(|k| by_key.get(&text(Some(&k))).cloned()).unwrap_or_default();
                if r.cardinality == Cardinality::ToOne {
                    return links.into_iter().next().unwrap_or(Value::Null);
                }
                if cut && links.len() > INVERSE_SHOWN {
                    let more = links.len() - INVERSE_SHOWN;
                    links.truncate(INVERSE_SHOWN);
                    links.push(json!({ "more": more }));
                }
                Value::Array(links)
            })
            .collect())
    }

    /// The links of an N:M relation from each of `keys` (this entity's keys, by their text), in the
    /// target's key order: the junction's pairs, then the targets through the target's own
    /// [`list_in`](SeaRow::list_in), so they are labelled as everywhere else. Two queries per
    /// [`IN_CHUNK`] keys, however many rows.
    async fn nm_links(&self, nm: &Nm, target: &dyn SeaRow, keys: &[Value]) -> Result<HashMap<String, Vec<Value>>> {
        use sea_orm::sea_query::ExprTrait; // Expr's comparisons; scoped so it can't shadow serde_json's is_null
        use sea_orm::FromQueryResult;
        let pk = require_pk::<E>()?;
        let (src, dst) = (Alias::new(&nm.source_col), Alias::new(&nm.target_col));
        // Target key (text) → the source keys (text) linked to it.
        let mut sources: HashMap<String, Vec<String>> = HashMap::new();
        let mut targets: Vec<Value> = Vec::new();
        for chunk in keys.chunks(IN_CHUNK) {
            let pairs = Query::select()
                .columns([src.clone(), dst.clone()])
                .from(Alias::new(&nm.junction))
                .and_where(Expr::col(src.clone()).is_in(json_values(pk, chunk)))
                .to_owned();
            let stmt = self.db.get_database_backend().build(&pairs);
            for pair in Value::find_by_statement(stmt).all(&self.db).await? {
                let to = pair.get(&nm.target_col).cloned().unwrap_or(Value::Null);
                let linked = sources.entry(text(Some(&to))).or_default();
                if linked.is_empty() {
                    targets.push(to);
                }
                linked.push(text(pair.get(&nm.source_col)));
            }
        }
        let mut by_key: HashMap<String, Vec<Value>> = HashMap::new();
        if targets.is_empty() {
            return Ok(by_key);
        }
        let tpk = target.pk_col();
        for row in target.list_in(&tpk, &targets).await? {
            for k in sources.get(&text(row.get(&tpk))).into_iter().flatten() {
                by_key.entry(k.clone()).or_default().push(link(Some(target), &row));
            }
        }
        Ok(by_key)
    }

    /// Replace a just-written row's N:M link sets on `db`: for each relation, its junction rows
    /// from the row deleted, then one inserted per id.
    async fn write_links<C: ConnectionTrait>(&self, db: &C, full: &Value, links: &[(String, Vec<Value>)]) -> Result<()> {
        use sea_orm::sea_query::ExprTrait; // Expr's comparisons; scoped so it can't shadow serde_json's is_null
        let src = self.model.junction_key(full);
        for (rel, ids) in links {
            let Some(nm) = self.model.nm.get(rel) else { continue };
            db.execute(&nm.unlink(|c| c.eq(src.clone()))).await?;
            for id in ids {
                let ins = Query::insert()
                    .into_table(Alias::new(&nm.junction))
                    .columns([Alias::new(&nm.source_col), Alias::new(&nm.target_col)])
                    .values_panic([src.clone().into(), key_to_db(id).into()])
                    .to_owned();
                db.execute(&ins).await?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl<E> SeaRow for SeaAccessor<E>
where
    E: EntityTrait + Send + Sync,
    E::Model: Serialize + Sync,
    E::ActiveModel: ActiveModelTrait<Entity = E>,
{
    fn slug(&self) -> &str {
        &self.model.slug
    }
    fn pk_col(&self) -> String {
        self.model.pk.clone()
    }
    fn label_of(&self, raw: &Value) -> String {
        self.model.label_text(raw)
    }
    fn label(&self) -> Option<Label> {
        self.model.label.clone()
    }
    fn pk_value(&self, key: &str) -> DbValue {
        match pk_column::<E>() {
            Some(c) => str_to_db(c.def().get_column_type(), key),
            None => DbValue::from(key.to_string()),
        }
    }
    async fn list_in(&self, col: &str, vals: &[Value]) -> Result<Vec<Value>> {
        let c = known_column::<E>(col)?;
        let mut out = Vec::new();
        for chunk in vals.chunks(IN_CHUNK) {
            let mut sel = E::find().filter(c.is_in(json_values(c, chunk)));
            if let Some(pk) = pk_column::<E>() {
                sel = sel.order_by(pk, Order::Asc);
            }
            out.extend(self.select(sel).all(&self.db).await?.iter().map(Labelled::raw));
        }
        Ok(out)
    }
    fn check_sort(&self) -> Result<()> {
        for (name, _) in &self.model.meta.default_sort {
            if column::<E>(name).is_none() {
                self.sortable_relation(name).map_err(|e| match e {
                    Error::BadRequest(why) => Error::BadRequest(format!("{}: default_sort: {why}", self.model.slug)),
                    e => e,
                })?;
            }
        }
        Ok(())
    }
    async fn check_label(&self) -> Result<()> {
        let Some(label) = &self.model.label else { return Ok(()) };
        let table = &self.model.table;
        let probe = Query::select().expr(label.text(table)).from(Alias::new(table)).limit(0).to_owned();
        self.db.query_all(&probe).await.map(drop).map_err(|e| {
            Error::Backend(format!("{}: its label does not run: {e}", self.model.slug))
        })
    }
}

/// One write body, coerced and validated into the pieces a row insert/update needs: its columns
/// (scalars and to-one foreign keys), and its N:M link sets.
type Prepared = (Vec<(String, Value)>, Vec<(String, Vec<Value>)>);

/// The write helpers, which need the same bounds as the `Accessor` impl (a default `ActiveModel` to insert
/// into, and a `Model` that can become one to update).
impl<E> SeaAccessor<E>
where
    E: EntityTrait + Send + Sync,
    E::Model: Serialize + Sync + IntoActiveModel<E::ActiveModel>,
    E::ActiveModel: ActiveModelTrait<Entity = E> + Default + Send + Sync,
{
    /// A refused write as this entity knows it: the app's words for the constraint, and the field
    /// or to-one relation the database's column is — when the database named one, of this table
    /// (a refusal from another table, an N:M link's say, names none of these fields).
    fn refine(&self, e: Error) -> Error {
        let Error::Conflict(mut c) = e else { return e };
        if let Some(name) = &c.constraint {
            let words = self.model.constraint_messages.iter().find(|(n, _)| n == name);
            c.message = words.map(|(_, m)| m.clone());
        }
        let ours = c.table.as_deref().is_none_or(|t| t == self.model.table);
        if let (Some(column), true) = (&c.column, ours) {
            c.field = self.columns().iter().find_map(|col| match col {
                Column::Relation { name, fk_column: Some(fk), .. } if fk == column => Some(name.clone()),
                Column::Field { name, .. } if name == column => Some(name.clone()),
                _ => None,
            });
        }
        Error::Conflict(c)
    }

    /// Insert a prepared row (and its N:M links) on `txn`, returning the **raw** stored row. Relations are
    /// not resolved here: that reads through the pool, which would need a second connection while `txn`
    /// holds the first — a deadlock on a single-connection pool. Callers that want the finished view call
    /// [`finish`](Self::finish) after committing.
    async fn insert_prepared(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        prepared: Prepared,
    ) -> Result<Value> {
        let (columns, links) = prepared;
        let mut am = <E::ActiveModel as Default>::default();
        set_columns::<E>(&mut am, &columns)?;
        let full = serde_json::to_value(am.insert(txn).await?).unwrap();
        self.write_links(txn, &full, &links).await?;
        Ok(full)
    }

    /// Update a prepared row on `txn`; `None` when there is no such row. Raw, as
    /// [`insert_prepared`](Self::insert_prepared).
    async fn update_prepared(
        &self,
        txn: &sea_orm::DatabaseTransaction,
        pk: &str,
        prepared: Prepared,
    ) -> Result<Option<Value>> {
        let (columns, links) = prepared;
        let Some(model) = E::find().filter(pk_condition::<E>(pk)?).one(txn).await? else {
            return Ok(None);
        };
        let mut am = model.into_active_model();
        set_columns::<E>(&mut am, &columns)?;
        let full = serde_json::to_value(am.update(txn).await?).unwrap();
        self.write_links(txn, &full, &links).await?;
        Ok(Some(full))
    }
}

#[async_trait]
impl<E> Accessor for SeaAccessor<E>
where
    E: EntityTrait + Send + Sync,
    E::Model: Serialize + Sync + IntoActiveModel<E::ActiveModel>,
    E::ActiveModel: ActiveModelTrait<Entity = E> + Default + Send + Sync,
{
    fn slug(&self) -> &str {
        &self.model.slug
    }
    fn pk(&self) -> String {
        self.model.pk.clone()
    }
    fn meta(&self) -> EntityMeta {
        self.model.meta.clone()
    }
    fn columns(&self) -> Vec<Column> {
        let mut cols = self.model.columns();
        for c in &mut cols {
            if let Column::Relation { target, cardinality, fk_column, sortable, .. } = c {
                let t = self.registry.by_table(target);
                // Sortable exactly when the cell's label can be turned into an `ORDER BY`: one
                // target row per row (so there is a single label to order on), reached through a
                // column of *this* table (so it can be joined), and a target that knows which of
                // its columns the label comes from.
                *sortable = *cardinality == Cardinality::ToOne
                    && fk_column.is_some()
                    && t.as_ref().and_then(|t| t.label()).is_some();
                // The engine wants the target's slug, not its table.
                if let Some(t) = t {
                    *target = t.slug().to_string();
                }
            }
        }
        cols
    }

    async fn list(&self, q: &ListQuery, terse: bool) -> Result<Page> {
        let mut sel = E::find().filter(self.build_condition(q)?);
        for (name, desc) in &q.sort {
            let ord = if *desc { Order::Desc } else { Order::Asc };
            // SQLite sorts NULL first on ASC, PostgreSQL sorts it last. Say which, so the same query
            // doesn't put the row with no zone at opposite ends of the list on two backends.
            if let Some(c) = column::<E>(name) {
                sel = sel.order_by_with_nulls(c, ord, NullOrdering::Last);
                continue;
            }
            let (rel, label) = self.sortable_relation(name)?;
            // Order by the label the cell actually shows, not the FK id behind it. A to-one join
            // cannot multiply rows (the FK points at a unique key), so `total` and the page
            // boundaries are unaffected. Joined under an alias of the relation's own, so a table
            // pointing at itself, or at one table twice, still names each side once.
            let target = Alias::new(rel.target.clone());
            let alias = format!("rl_sort_{}", rel.name);
            sel = sel
                .join_as(
                    JoinType::LeftJoin,
                    RelationDef {
                        rel_type: RelationType::HasOne,
                        from_tbl: TableRef::Table(Alias::new(self.model.table.clone()).into_iden().into(), None),
                        to_tbl: TableRef::Table(target.clone().into_iden().into(), None),
                        from_col: Identity::Unary(Alias::new(rel.from_col.clone()).into_iden()),
                        to_col: Identity::Unary(Alias::new(rel.to_col.clone()).into_iden()),
                        is_owner: false,
                        skip_fk: false,
                        on_delete: None,
                        on_update: None,
                        on_condition: None,
                        fk_name: None,
                        condition_type: ConditionType::All,
                    },
                    Alias::new(&alias),
                );
            // A row with no target last, either way: a label joined from columns is `' '` there,
            // not NULL, so `NULLS LAST` alone wouldn't put it there.
            use sea_orm::sea_query::ExprTrait;
            sel = sel
                .order_by(Expr::col((Alias::new(&alias), Alias::new(&rel.to_col))).is_null(), Order::Asc)
                .order_by_with_nulls(label.on(&alias), ord, NullOrdering::Last);
        }
        // Always break ties on the primary key. Without it an `ORDER BY` on a non-unique column — the
        // ttl of ten thousand records that nearly all share one value — leaves the row order inside a
        // tie up to the database, and nothing obliges it to choose the same one for the query that
        // fetches page 1 and the query that fetches page 2. Rows then duplicate across pages and
        // others are never shown at all. Unique key last = every ordering total, every page stable.
        if let Some(pk) = pk_column::<E>() {
            sel = sel.order_by(pk, Order::Asc);
        }
        let sel = self.select(sel);
        if q.all {
            let rows = sel.all(&self.db).await?;
            let total = rows.len() as u64;
            let data = self.rows_to_items(&rows, terse, false).await?;
            return Ok(Page { total, page: 1, per_page: total, data });
        }
        let per_page = if q.per_page == 0 { 25 } else { q.per_page };
        let page = if q.page == 0 { 1 } else { q.page };
        let paginator = sel.paginate(&self.db, per_page);
        let total = paginator.num_items().await?;
        let rows = paginator.fetch_page(page - 1).await?;
        let data = self.rows_to_items(&rows, terse, true).await?;
        Ok(Page { total, page, per_page, data })
    }

    async fn get(&self, pk: &str) -> Result<Option<Value>> {
        let Some(m) = E::find().filter(pk_condition::<E>(pk)?).one(&self.db).await? else {
            return Ok(None);
        };
        self.finish(&serde_json::to_value(m).unwrap()).await.map(Some)
    }

    async fn create(&self, body: &Value) -> Result<Value> {
        let prepared = self.prepare(body, true)?;
        let full = async {
            let txn = self.db.begin().await?;
            let full = self.insert_prepared(&txn, prepared).await?;
            txn.commit().await?;
            Ok(full)
        }
        .await
        .map_err(|e| self.refine(e))?;
        self.finish(&full).await
    }

    async fn update(&self, pk: &str, body: &Value) -> Result<Option<Value>> {
        let prepared = self.prepare(body, false)?;
        let full = async {
            let txn = self.db.begin().await?;
            let Some(full) = self.update_prepared(&txn, pk, prepared).await? else {
                return Ok(None);
            };
            txn.commit().await?;
            Ok(Some(full))
        }
        .await
        .map_err(|e| self.refine(e))?;
        let Some(full) = full else { return Ok(None) };
        self.finish(&full).await.map(Some)
    }

    /// One transaction for the whole batch — see [`Accessor::write_batch`] for why this can't be a loop
    /// over `create`.
    async fn write_batch(&self, rows: Vec<(Option<String>, Value)>) -> Result<BatchApplied> {
        // Phase 1, **before** anything is written: validate every row and collect *all* the complaints.
        // A spreadsheet with four bad cells should be reported in one pass, not one error per re-upload —
        // and this is also what keeps the transaction below short.
        let mut prepared = Vec::with_capacity(rows.len());
        let mut rejected = Vec::new();
        for (i, (pk, body)) in rows.iter().enumerate() {
            match self.prepare(body, pk.is_none()) {
                Ok(p) => prepared.push((pk.clone(), p)),
                Err(e) => rejected.push((i, e)),
            }
        }
        if !rejected.is_empty() {
            return Err(Error::BatchRejected(rejected));
        }

        // Phase 2: apply them all, or none. A database-level failure (a unique violation, a foreign key)
        // can only be found by trying, so this aborts at the first one — dropping the transaction without
        // committing rolls back everything before it.
        let txn = self.db.begin().await?;
        let mut applied = BatchApplied::default();
        for (i, (pk, p)) in prepared.into_iter().enumerate() {
            let reject = |e| Error::BatchRejected(vec![(i, self.refine(e))]);
            match &pk {
                Some(pk) => {
                    let found = self.update_prepared(&txn, pk, p).await.map_err(reject)?;
                    found.ok_or_else(|| reject(Error::NotFound))?;
                    applied.updated += 1;
                }
                None => {
                    self.insert_prepared(&txn, p).await.map_err(reject)?;
                    applied.created += 1;
                }
            }
        }
        txn.commit().await?;
        Ok(applied)
    }

    async fn delete(&self, pk: &str) -> Result<Option<Value>> {
        // Snapshot the finished view *before* the transaction: `finish` resolves relations (a to-one
        // sibling or an N:M target reads via the pool), and doing that while a write transaction holds
        // a connection would need a second one — deadlocking a single-connection pool (e.g. in-memory
        // SQLite). Relations still exist here since nothing's been deleted yet.
        let Some(model) = E::find().filter(pk_condition::<E>(pk)?).one(&self.db).await? else {
            return Ok(None);
        };
        let raw = serde_json::to_value(&model).unwrap();
        let finished = self.finish(&raw).await?;

        // Then delete atomically: clear N:M junction rows, then the row itself.
        let txn = self.db.begin().await?;
        use sea_orm::sea_query::ExprTrait; // Expr's comparisons; scoped so it can't shadow serde_json's is_null
        let src = self.model.junction_key(&raw);
        for nm in self.model.nm.values() {
            txn.execute(&nm.unlink(|c| c.eq(src.clone()))).await?;
        }
        let res = E::delete_many().filter(pk_condition::<E>(pk)?).exec(&txn).await?;
        txn.commit().await?;
        if res.rows_affected == 0 {
            return Ok(None); // deleted concurrently between the snapshot and the transaction
        }
        Ok(Some(finished))
    }

    async fn delete_many(&self, q: &ListQuery) -> Result<Vec<Value>> {
        let pk_c = require_pk::<E>()?;
        let cond = self.build_condition(q)?;

        // Snapshot the rows *before* the transaction, for the same two reasons the single-row
        // `delete` above does it: `finish` resolves relations through the pool, which would need a
        // second connection while a write transaction holds one (deadlocking a single-connection
        // pool), and once the rows are gone there is nothing left to describe. This is what lets an
        // observer answer "which parent just changed?" for a bulk delete — see `observe::WriteEvent`.
        let models = E::find().filter(cond.clone()).all(&self.db).await?;
        let raws: Vec<Value> = models.iter().map(|m| serde_json::to_value(m).unwrap()).collect();
        let deleted = self.finish_many(&raws, true).await?;

        let txn = self.db.begin().await?;
        use sea_orm::sea_query::ExprTrait; // Expr's comparisons; scoped so it can't shadow serde_json's is_null
        // Clear N:M junction rows for the matching source rows (subquery) BEFORE deleting parents.
        for nm in self.model.nm.values() {
            let sub = E::find().filter(cond.clone()).select_only().column(pk_c).into_query();
            txn.execute(&nm.unlink(|c| c.in_subquery(sub))).await?;
        }
        E::delete_many().filter(cond).exec(&txn).await?;
        txn.commit().await?;
        Ok(deleted)
    }
}

/// `try_set`, not `set`: SeaORM 2.0's `set` panics on a value its column can't hold, and these values
/// come from a request.
fn set_columns<E: EntityTrait>(am: &mut E::ActiveModel, cols: &[(String, Value)]) -> Result<()>
where
    E::ActiveModel: ActiveModelTrait<Entity = E>,
{
    let mut errs = ValidationErrors::new();
    for (name, jv) in cols {
        if let Some(c) = column::<E>(name) {
            if am.try_set(c, json_to_db(c.def().get_column_type(), jv)).is_err() {
                errs.field(name, "invalid value");
            }
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(Error::Validation(errs)) }
}

/// A tiny entity for the metadata tests: one NOT NULL and one nullable text column, plus a nullable
/// int, so introspection has something to read `ColumnDef::is_null()` off.
#[cfg(test)]
mod nullable_tests {
    use super::*;
    use crate::crud::{Crud, Engine};

    mod thing {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, serde::Serialize, serde::Deserialize)]
        #[sea_orm(table_name = "thing")]
        pub struct Model {
            #[sea_orm(primary_key)]
            pub id: i32,
            pub name: String,             // NOT NULL
            pub nickname: Option<String>, // nullable
            pub note: Option<String>,     // nullable
            pub rank: Option<i32>,        // nullable int
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }

    #[test]
    fn typed_validators_and_normalizers_lift_onto_a_field() {
        use crate::validate::{int_range, ipv4, normalize};
        let mut mm = MetaModel::new(thing::Entity);
        let check = |f: &MetaField, v: Value| (f.validate.as_ref().unwrap())(&v);
        let f = mm.field("name").validate_str(ipv4);
        assert!(check(f, json!("1.2.3.4")).is_ok() && check(f, json!("bad")).is_err());
        assert!(check(f, Value::Null).is_ok(), "null is nullability's concern");
        assert!(check(f, json!(5)).is_err(), "wrong type");
        let f = mm.field("rank").validate_int(int_range(0, 10));
        assert!(check(f, json!(5)).is_ok() && check(f, json!(11)).is_err() && check(f, Value::Null).is_ok());
        let f = mm.field("note").on_write_str(normalize::ensure_trailing_dot);
        let t = f.on_write.as_ref().unwrap();
        assert_eq!(t(json!("example.com")), json!("example.com."));
        assert_eq!(t(json!(5)), json!(5), "a non-string passes through");
    }

    #[test]
    fn the_default_label_is_the_first_conventional_text_column() {
        let mm = MetaModel::new(thing::Entity);
        assert_eq!(mm.label.as_ref().map(|l| l.sql.as_str()), Some("{self}.\"name\""));
        assert!(!mm.declared_label, "shown by `default_label`, which falls past a NULL");
        let row = json!({"id": 3, "name": null});
        assert_eq!(mm.label_text(&row), "#3");
    }

    /// The published shape the renderer sees for each column.
    fn nullability(mm: &MetaModel<thing::Entity>) -> Vec<(String, bool)> {
        mm.columns()
            .into_iter()
            .filter_map(|c| match c {
                Column::Field { name, nullable, .. } => Some((name, nullable)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn nullability_is_read_from_the_entity() {
        let mm = MetaModel::new(thing::Entity);
        assert_eq!(
            nullability(&mm),
            vec![
                ("id".to_string(), false),
                ("name".to_string(), false),
                ("nickname".to_string(), true),
                ("note".to_string(), true),
                ("rank".to_string(), true),
            ]
        );
    }

    /// Coerce + validate one write body (a JSON object).
    fn write<E: EntityTrait + EntityName>(mm: &MetaModel<E>, body: Value, is_create: bool) -> Result<Prepared> {
        mm.prepare_write(body.as_object().unwrap(), is_create)
    }

    /// Coerce + normalize one write body, returning the scalars that would be written.
    fn scalars(mm: &MetaModel<thing::Entity>, body: Value) -> Vec<(String, Value)> {
        write(mm, body, true).expect("no validation errors").0
    }

    /// The validation errors a write would produce, for the cases that must not reach the database.
    fn write_errors<E: EntityTrait + EntityName>(mm: &MetaModel<E>, body: Value, is_create: bool) -> ValidationErrors {
        match write(mm, body, is_create) {
            Err(Error::Validation(v)) => v,
            other => panic!("expected validation errors, got {:?}", other.map(|_| "ok")),
        }
    }

    /// Whether the published shape requires `field` of a caller.
    fn published_required<E: EntityTrait + EntityName>(mm: &MetaModel<E>, field: &str) -> Vec<bool> {
        mm.columns()
            .iter()
            .filter_map(|c| match c {
                Column::Field { name, required, .. } if name == field => Some(*required),
                _ => None,
            })
            .collect()
    }

    /// An entity with a **real** enum column, so introspection has variants to find. `db_type = "Enum"`
    /// is what makes `ColumnDef::get_column_type()` report `ColumnType::Enum`; a `DeriveActiveEnum` with
    /// `db_type = "String"` is a text column as far as the schema knows, which is the case the app has to
    /// declare `options` for (`options_from`, or by hand — tested separately below).
    mod enum_thing {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, EnumIter, DeriveActiveEnum, serde::Serialize, serde::Deserialize)]
        #[sea_orm(rs_type = "String", db_type = "Enum", enum_name = "post_status")]
        pub enum Status {
            #[sea_orm(string_value = "draft")]
            Draft,
            #[sea_orm(string_value = "review")]
            Review,
            #[sea_orm(string_value = "published")]
            Published,
        }

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, serde::Serialize, serde::Deserialize)]
        #[sea_orm(table_name = "enum_thing")]
        pub struct Model {
            #[sea_orm(primary_key)]
            pub id: i32,
            pub status: Status,          // NOT NULL enum
            pub mood: Option<Status>,    // nullable enum
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        impl ActiveModelBehavior for ActiveModel {}
    }

    #[test]
    fn enum_variants_are_introspected_and_published() {
        let mm = MetaModel::new(enum_thing::Entity);
        let opts: Vec<(String, Vec<String>)> =
            mm.fields().map(|f| (f.name.clone(), f.options.clone())).collect();
        assert_eq!(
            opts,
            vec![
                ("id".to_string(), vec![]),
                ("status".to_string(), vec!["draft".into(), "review".into(), "published".into()]),
                ("mood".to_string(), vec!["draft".into(), "review".into(), "published".into()]),
            ],
            "declaration order, for both the NOT NULL and the nullable column"
        );
        // …and they reach the published shape, which is what the form reads.
        let published: Vec<Vec<String>> = mm
            .columns()
            .iter()
            .filter_map(|c| match c {
                Column::Field { name, options, .. } if name == "status" => Some(options.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(published, vec![vec!["draft".to_string(), "review".into(), "published".into()]]);
    }

    #[test]
    fn a_value_outside_the_set_is_refused() {
        let mm = MetaModel::new(enum_thing::Entity);
        let write = |body: Value| write(&mm, body, true);

        // A variant goes through.
        assert!(write(serde_json::json!({ "status": "review" })).is_ok());
        // Anything else is a field error rather than whatever the database would have said — including a
        // near miss, a wrong case (database enums are case-sensitive), and a non-string.
        for bad in [
            serde_json::json!({ "status": "reviewed" }),
            serde_json::json!({ "status": "Review" }),
            serde_json::json!({ "status": "" }),
            serde_json::json!({ "status": 1 }),
        ] {
            match write(bad.clone()) {
                Err(Error::Validation(v)) => assert_eq!(
                    v.fields.get("status").map(String::as_str),
                    Some("must be one of: draft, review, published"),
                    "{bad}"
                ),
                other => panic!("{bad} should have been refused, got {:?}", other.map(|_| "ok")),
            }
        }

        // A nullable enum still accepts null — absence is `required`'s business, not the set's.
        assert!(write(serde_json::json!({ "status": "draft", "mood": null })).is_ok());
    }

    #[test]
    fn options_can_be_declared_by_hand_on_a_text_column() {
        // The common SQLite shape: a `DeriveActiveEnum` with `db_type = "String"` is just text, so there
        // is nothing to introspect and the app supplies the set. The check and the widget key off the
        // list, not off the logical type.
        let mut mm = MetaModel::new(thing::Entity);
        assert!(mm.field("name").options.is_empty(), "a text column has no set by default");
        mm.field("name").options = vec!["alpha".into(), "beta".into()];

        assert!(write(&mm, json!({ "name": "beta" }), true).is_ok());
        let errs = write_errors(&mm, json!({ "name": "gamma" }), true);
        assert_eq!(errs.fields.get("name").map(String::as_str), Some("must be one of: alpha, beta"));
    }

    /// A string-backed enum the schema sees as text: `db_type = "String"`, so nothing to introspect.
    mod colour {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, EnumIter, DeriveActiveEnum)]
        #[sea_orm(rs_type = "String", db_type = "String(StringLen::None)")]
        pub enum Colour {
            #[sea_orm(string_value = "red")]
            Red,
            #[sea_orm(string_value = "light_blue")]
            LightBlue,
        }
    }

    #[test]
    fn options_from_takes_the_string_values_of_an_active_enum() {
        let mut mm = MetaModel::new(thing::Entity);
        mm.field("name").options_from::<colour::Colour>();
        // The stored values, in declaration order — not the Rust variant names.
        assert_eq!(mm.field("name").options, vec!["red".to_string(), "light_blue".into()]);
        let errs = write_errors(&mm, serde_json::json!({ "name": "LightBlue" }), true);
        assert_eq!(errs.fields.get("name").map(String::as_str), Some("must be one of: red, light_blue"));
        assert!(write(&mm, json!({ "name": "light_blue" }), true).is_ok());
    }

    /// An entity whose `NOT NULL` timestamp is filled by a **hook**, not by the database and not by the
    /// caller — the `auth_user.created_at` shape, which is the configuration `required` interacts with
    /// most awkwardly.
    mod stamped {
        use sea_orm::entity::prelude::*;

        #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, serde::Serialize, serde::Deserialize)]
        #[sea_orm(table_name = "stamped")]
        pub struct Model {
            #[sea_orm(primary_key)]
            pub id: i32,
            pub title: String,
            /// NOT NULL, no database default, never sent by a client.
            pub created_at: i64,
        }

        #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
        pub enum Relation {}

        #[async_trait::async_trait]
        impl ActiveModelBehavior for ActiveModel {
            async fn before_save<C: ConnectionTrait>(mut self, _db: &C, insert: bool) -> Result<Self, DbErr> {
                if insert {
                    self.created_at = sea_orm::ActiveValue::Set(1_700_000_000);
                }
                Ok(self)
            }
        }
    }

    #[tokio::test]
    async fn a_hook_stamped_column_is_filled_even_though_the_caller_never_sends_it() {
        // The schema says `created_at` is required — NOT NULL, no default, not the key. That is the fact
        // introspection reads, and on its own it would make every create a 422.
        let mut mm = MetaModel::new(stamped::Entity);
        assert!(mm.field("created_at").required, "the raw schema fact");

        // Marking it read-only is what an app must do for a hook-filled column (both examples do), and it
        // is what exempts it: a caller has no way to supply it, so requiring it of them is nonsense.
        mm.field("created_at").read_only = true;
        assert_eq!(published_required(&mm, "created_at"), vec![false], "not required *of the caller*");

        // Now prove the whole chain against a real database: the engine omits the column, the hook fills
        // it during the insert, and the row comes back stamped. (`stamped_engine` registers this model.)
        let (db, engine) = stamped_engine().await;
        // A create body with no `created_at` — which is how every real client writes.
        let created = engine
            .create("stamped", &serde_json::json!({ "title": "t" }))
            .await
            .expect("the create must succeed, not 422 and not 500");

        assert_eq!(created.get("title").and_then(|v| v.as_str()), Some("t"));
        assert_eq!(
            created.get("created_at").and_then(|v| v.as_i64()),
            Some(1_700_000_000),
            "the before_save hook stamped it, and the read reflects it"
        );
        let row = stamped::Entity::find().one(&db).await.expect("query").expect("one row");
        assert_eq!(row.created_at, 1_700_000_000, "…and it is what the database holds");

        // **Forget** the `read_only` and the same create is refused: from the engine's side a hook-filled
        // column is indistinguishable from one nothing fills.
        let errs = write_errors(&MetaModel::new(stamped::Entity), json!({ "title": "t" }), true);
        assert_eq!(
            errs.fields.get("created_at").map(String::as_str),
            Some("required"),
            "mark a hook-filled column read_only, or it is required of the caller"
        );
    }

    /// Build a live engine over an in-memory SQLite holding the `stamped` table.
    async fn stamped_engine() -> (sea_orm::DatabaseConnection, Engine) {
        use crate::authz::Open;
        use sea_orm::{ConnectionTrait, Database, Schema};
        let db = Database::connect("sqlite::memory:").await.expect("sqlite");
        let schema = Schema::new(db.get_database_backend());
        let stmt = schema.create_table_from_entity(stamped::Entity);
        db.execute(&stmt).await.expect("create table");
        let mut mm = MetaModel::new(stamped::Entity);
        mm.field("created_at").read_only = true;
        let mut crud = Crud::new(db.clone());
        crud.register(mm, Open);
        (db, crud.into_engine())
    }

    async fn stamped_count(db: &sea_orm::DatabaseConnection) -> usize {
        stamped::Entity::find().all(db).await.expect("query").len()
    }

    #[tokio::test]
    async fn a_batch_write_applies_every_row_or_none_of_them() {
        let (db, engine) = stamped_engine().await;
        let row = |t: &str| (None, serde_json::json!({ "title": t }));

        // All good → all applied.
        let applied = engine
            .write_batch("stamped", vec![row("a"), row("b"), row("c")])
            .await
            .expect("all valid");
        assert_eq!((applied.created, applied.updated), (3, 0));
        assert_eq!(stamped_count(&db).await, 3);

        // One bad row anywhere in the file → **nothing** applied, not even the rows before it. This is the
        // whole point: a file that fails on line 40 must not half-import a spreadsheet.
        let bad = vec![row("d"), (None, serde_json::json!({})), row("e")];
        match engine.write_batch("stamped", bad).await {
            Err(Error::BatchRejected(rows)) => {
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].0, 1, "the offending row is named by index");
                assert_eq!(rows[0].1.one_line(), "title: required");
            }
            other => panic!("expected a rejection, got {:?}", other.map(|_| "ok")),
        }
        assert_eq!(stamped_count(&db).await, 3, "the good rows around it were rolled back");

        // Every invalid row is reported in one pass, so a spreadsheet is fixed once rather than per upload.
        let many_bad =
            vec![(None, serde_json::json!({})), row("f"), (None, serde_json::json!({ "title": null }))];
        match engine.write_batch("stamped", many_bad).await {
            Err(Error::BatchRejected(rows)) => {
                assert_eq!(rows.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![0, 2]);
            }
            other => panic!("expected two rejections, got {:?}", other.map(|_| "ok")),
        }
        assert_eq!(stamped_count(&db).await, 3);
    }

    #[tokio::test]
    async fn a_csv_import_is_all_or_nothing() {
        // The same guarantee through the CSV surface, which is where it matters to a user.
        let (db, engine) = stamped_engine().await;
        let cols = engine.columns("stamped").expect("registered");
        use crate::time::Tz;

        let good = "title\nalpha\nbeta\n";
        let report = crate::crud::import_csv(&engine, "stamped", &cols, good, &Tz::UTC).await.expect("import");
        assert_eq!((report.created, report.updated, report.errors.len()), (2, 0, 0));
        assert_eq!(stamped_count(&db).await, 2);

        // Now a file whose *second* data line updates a row that doesn't exist. The first line is a
        // perfectly good update — and it must be rolled back, which is the guarantee that matters and the
        // one a per-row loop cannot give.
        let before = stamped::Entity::find().one(&db).await.unwrap().unwrap();
        assert_eq!(before.title, "alpha");
        let bad = "id,title\n1,ALPHA\n999,ghost\n";
        let report = crate::crud::import_csv(&engine, "stamped", &cols, bad, &Tz::UTC).await.expect("import ran");
        assert_eq!((report.created, report.updated), (0, 0), "nothing applied");
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.errors[0].row, 3, "1-based line, header counted");
        assert_eq!(report.errors[0].message, "not found");
        assert_eq!(stamped_count(&db).await, 2, "no rows added");
        assert_eq!(
            stamped::Entity::find().one(&db).await.unwrap().unwrap().title,
            "alpha",
            "the valid update on the line before was rolled back"
        );
    }

    #[test]
    fn a_required_field_is_introspected_from_the_schema() {
        let mm = MetaModel::new(thing::Entity);
        // NOT NULL with no default → required. Nullable → not. The primary key → not: the database
        // assigns it, and it is read-only anyway.
        let flags: Vec<(String, bool)> =
            mm.fields().map(|f| (f.name.clone(), f.required)).collect();
        assert_eq!(
            flags,
            vec![
                ("id".to_string(), false),
                ("name".to_string(), true),
                ("nickname".to_string(), false),
                ("note".to_string(), false),
                ("rank".to_string(), false),
            ]
        );
    }

    #[test]
    fn a_missing_required_field_is_a_field_error_not_a_database_crash() {
        // Omitting `name` is a 422 naming the field, not a 500 carrying the database's message.
        let mm = MetaModel::new(thing::Entity);
        let errs = write_errors(&mm, serde_json::json!({ "nickname": "n" }), true);
        assert_eq!(errs.fields.get("name").map(String::as_str), Some("required"));

        // An explicit `null` is the same client error — and it is one on **update** too, where nulling a
        // NOT NULL column can never succeed.
        for is_create in [true, false] {
            let errs = write_errors(&mm, serde_json::json!({ "name": null }), is_create);
            assert_eq!(errs.fields.get("name").map(String::as_str), Some("required"), "create={is_create}");
        }

        // Absent on **update** is fine: that means "leave it alone", and requiring it would make a
        // partial update impossible.
        assert!(write(&mm, json!({ "nickname": "n" }), false).is_ok(), "a PATCH need not resend every column");

        // `required` means *present*, not non-empty: "" still satisfies a NOT NULL text column, as it did
        // before. A `non_empty` validator is how you ask for more.
        assert!(write(&mm, json!({ "name": "" }), true).is_ok(), "blank is a value; use a validator to refuse it");
    }

    #[test]
    fn the_app_can_opt_out_of_requiring_a_field() {
        // Needed when the *database* has a default the entity doesn't declare — SeaORM can't see it, so
        // introspection assumes the column is required.
        let mut mm = MetaModel::new(thing::Entity);
        mm.field("name").required = false;
        assert!(write(&mm, json!({ "nickname": "n" }), true).is_ok(), "opted out");

        // And making a field unwritable exempts it without touching `required` — which is what spares a
        // `created_at` filled by a `before_save` hook.
        let mut mm = MetaModel::new(thing::Entity);
        mm.field("name").read_only = true;
        assert!(write(&mm, json!({}), true).is_ok(), "read-only can't be required of a caller");
        // …and the published flag agrees, so the form doesn't mark a field it can't fill.
        assert_eq!(published_required(&mm, "name"), vec![false]);
    }

    #[test]
    fn a_blank_string_becomes_null_only_where_null_is_possible() {
        let mm = MetaModel::new(thing::Entity);
        let out = scalars(&mm, serde_json::json!({ "name": "", "nickname": "", "note": "  " }));
        assert_eq!(
            out,
            vec![
                // NOT NULL: "" is the only way to say "empty", so it's kept verbatim. This is what
                // keeps `MetaField::password()`'s blank-means-no-password behaviour working.
                ("name".to_string(), Value::String(String::new())),
                // Nullable: a blank input means "nothing here" → SQL NULL, not "".
                ("nickname".to_string(), Value::Null),
                // Only an *empty* string is canonicalized; whitespace is content.
                ("note".to_string(), Value::String("  ".into())),
            ]
        );
    }

    #[test]
    fn values_and_explicit_nulls_pass_through_untouched() {
        let mm = MetaModel::new(thing::Entity);
        let out = scalars(
            &mm,
            serde_json::json!({ "name": "thing", "nickname": "nick", "note": null, "rank": 3 }),
        );
        assert_eq!(
            out,
            vec![
                ("name".to_string(), Value::String("thing".into())),
                ("nickname".to_string(), Value::String("nick".into())),
                ("note".to_string(), Value::Null),
                ("rank".to_string(), Value::from(3)),
            ]
        );
    }

    #[test]
    fn blank_is_null_can_be_switched_off_per_field() {
        // For a column where "" and NULL are meaningfully different to the app.
        let mut mm = MetaModel::new(thing::Entity);
        mm.field("nickname").blank_is_null = false;
        // `name` is NOT NULL, so a create body carries it — this test is about `nickname`.
        let out = scalars(&mm, serde_json::json!({ "name": "t", "nickname": "" }));
        assert_eq!(
            out,
            vec![
                ("name".to_string(), Value::String("t".into())),
                ("nickname".to_string(), Value::String(String::new())),
            ]
        );
    }

    #[test]
    fn a_validator_sees_the_canonical_value() {
        // The normalization runs before `validate`, so a predicate lifted with `validate_str` gets
        // `null` (which it passes — nullability is the column's concern) rather than "".
        let mut mm = MetaModel::new(thing::Entity);
        mm.field("nickname").validate_str(crate::validate::non_empty);
        let out = scalars(&mm, serde_json::json!({ "name": "t", "nickname": "" }));
        assert_eq!(
            out,
            vec![("name".to_string(), Value::String("t".into())), ("nickname".to_string(), Value::Null)],
            "blank was not rejected as empty"
        );
        // …and a real value still goes through the predicate, which still rejects what it should
        // (`non_empty` treats whitespace as empty).
        assert!(write(&mm, json!({ "name": "t", "nickname": "nick" }), true).is_ok());
        assert!(write(&mm, json!({ "name": "t", "nickname": "   " }), true).is_err(), "whitespace-only is still rejected");
    }

    #[test]
    fn the_metadata_json_carries_nullability() {
        let mm = MetaModel::new(thing::Entity);
        let cols = mm.columns();
        let engine_view: Vec<Value> = cols
            .into_iter()
            .filter_map(|c| match c {
                Column::Field { name, nullable, .. } => {
                    Some(serde_json::json!({ "name": name, "nullable": nullable }))
                }
                _ => None,
            })
            .collect();
        assert!(engine_view.iter().any(|c| c["name"] == "nickname" && c["nullable"] == true));
        assert!(engine_view.iter().any(|c| c["name"] == "name" && c["nullable"] == false));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::verify_password;

    fn text_field(name: &str) -> MetaField {
        MetaField { required: true, ..MetaField::base(name.into(), LogicalType::Text) }
    }

    #[test]
    fn password_helper_hashes_nonempty_and_disables_login_when_empty() {
        let mut f = text_field("password_hash");
        f.password();

        assert!(f.write_only, "password field must be write-only");
        assert_eq!(f.label.as_deref(), Some("Password"));
        let on_write = f.on_write.as_ref().expect("password() sets on_write");

        // Non-empty plaintext → a verifiable argon2 hash (and the plaintext isn't stored verbatim).
        let hashed = on_write(Value::String("s3cret".into()));
        let hash = hashed.as_str().unwrap();
        assert_ne!(hash, "s3cret");
        assert!(verify_password(hash, "s3cret"));
        assert!(!verify_password(hash, "wrong"));

        // Empty plaintext → empty hash, which no password can verify against (login disabled).
        let empty = on_write(Value::String(String::new()));
        assert_eq!(empty.as_str(), Some(""));
        assert!(!verify_password("", ""));
        assert!(!verify_password("", "anything"));
    }

    #[test]
    fn password_helper_keeps_a_preset_label() {
        let mut f = text_field("secret");
        f.label = Some("Passphrase".into());
        f.password();
        assert_eq!(f.label.as_deref(), Some("Passphrase"));
    }
}
