//! An exact decimal column (`NUMERIC` / `DECIMAL`, a `rust_decimal::Decimal` field) end to end:
//! every way a value goes in and comes out, with values an `f64` can't hold exactly.
//!
//! The same checks run on in-memory SQLite and, when `RL_TEST_POSTGRES_URL` names a database, on
//! PostgreSQL — the backend this matters for. SQLite has no exact decimal: it keeps a `NUMERIC`
//! value as a `REAL`, and SeaORM reads it back through an `f64`, so on SQLite the values here
//! (≤ 15 significant digits) are exact and longer ones would not be. PostgreSQL keeps them exactly
//! and rounds a value with more decimal places than the column's scale, which the crate refuses
//! instead.
//!
//! ```text
//! podman run --rm -d -p 5432:5432 -e POSTGRES_PASSWORD=pw docker.io/library/postgres:17-alpine
//! RL_TEST_POSTGRES_URL=postgres://postgres:pw@localhost/postgres cargo test decimal
//! ```

use crate::authz::Open;
use crate::crud::{
    csv_io, parse_decimal, Crud, Engine, Form, ListQuery, MetaModel, Outcome, Table, ViewState,
};
use crate::time::Tz;
use http::HeaderMap;
use sea_orm::prelude::Decimal;
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, DbBackend, Statement};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

mod item {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "rl_decimal_item")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub name: String,
        /// Money: `NUMERIC(12, 2)`.
        #[sea_orm(column_type = "Decimal(Some((12, 2)))")]
        pub price: Decimal,
        /// A quantity: unconstrained `NUMERIC`.
        pub qty: Option<Decimal>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

const SLUG: &str = "rl_decimal_item";

async fn engine(db: &DatabaseConnection) -> Engine {
    let ddl = match db.get_database_backend() {
        DbBackend::Postgres => {
            "CREATE TABLE rl_decimal_item (id SERIAL PRIMARY KEY, name TEXT NOT NULL, \
                                price NUMERIC(12, 2) NOT NULL, qty NUMERIC)"
        }
        // What SeaORM's schema builder writes for these columns on SQLite: REAL affinity. Under a
        // `NUMERIC` one SQLite stores a whole number as an INTEGER, which SeaORM can't read back
        // into a `Decimal` at all (it reads one through an `f64`).
        _ => {
            "CREATE TABLE rl_decimal_item (id INTEGER PRIMARY KEY, name TEXT NOT NULL, \
              price real(12, 2) NOT NULL, qty real_decimal)"
        }
    };
    db.execute_unprepared("DROP TABLE IF EXISTS rl_decimal_item")
        .await
        .unwrap();
    db.execute_unprepared(ddl).await.unwrap();
    let mut m = MetaModel::new(item::Entity);
    // What a formatter is handed: the decimal's text, never a JSON number.
    m.field("qty").format_cell(|cx| {
        let kind = if cx.value().is_string() {
            "text"
        } else {
            "other"
        };
        format!("{kind}:{}", crate::crud::esc(cx.value()))
    });
    let mut crud = Crud::new(db.clone());
    crud.register(m, Open);
    crud.into_engine()
}

/// The stored `(price, qty)` of row `id` as the database prints them, or `None` for no row.
async fn stored(db: &DatabaseConnection, id: i32) -> Option<(String, Option<String>)> {
    let sql = format!(
        "SELECT CAST(price AS TEXT) AS price, CAST(qty AS TEXT) AS qty FROM rl_decimal_item WHERE id = {id}"
    );
    let row = db
        .query_one_raw(Statement::from_string(db.get_database_backend(), sql))
        .await
        .unwrap()?;
    Some((
        row.try_get("", "price").unwrap(),
        row.try_get("", "qty").unwrap(),
    ))
}

async fn count(db: &DatabaseConnection) -> i64 {
    let sql = "SELECT COUNT(*) AS n FROM rl_decimal_item";
    let row = db
        .query_one_raw(Statement::from_string(db.get_database_backend(), sql))
        .await
        .unwrap()
        .unwrap();
    row.try_get("", "n").unwrap()
}

/// `a` and `b` are the same number, exactly (`0.10` is `0.1`).
fn same(a: &str, b: &str) -> bool {
    match (parse_decimal(a), parse_decimal(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

#[track_caller]
fn assert_same(got: &str, want: &str, what: &str) {
    assert!(same(got, want), "{what}: stored {got:?}, typed {want:?}");
}

async fn submit(e: &Engine, body: &str) -> crate::crud::Result<Outcome> {
    let form = match body.split('&').find_map(|kv| kv.strip_prefix("_id=")) {
        Some(id) => Form::new(e, SLUG).edit(id),
        None => Form::new(e, SLUG),
    };
    form.submit(
        &HeaderMap::new(),
        IP,
        body.as_bytes(),
        &ViewState::default(),
    )
    .await
}

#[track_caller]
fn field_error(outcome: crate::crud::Result<Outcome>, field: &str) -> String {
    match outcome {
        Ok(Outcome::Invalid(s)) => s.field_error(field).unwrap_or_default().to_string(),
        other => panic!("expected a field error on {field}, got {other:?}"),
    }
}

/// The `value` of the input named `name` in a rendered form.
fn input_value<'h>(html: &'h str, name: &str) -> &'h str {
    let at = html
        .find(&format!(r#"name="{name}""#))
        .unwrap_or_else(|| panic!("no input {name}: {html}"));
    let rest = &html[at..];
    let v = &rest[rest.find(r#"value=""#).unwrap() + 7..];
    &v[..v.find('"').unwrap()]
}

async fn ids(e: &Engine, q: ListQuery) -> Vec<Value> {
    let page = e
        .list(SLUG, &ListQuery { per_page: 50, ..q }, false)
        .await
        .unwrap();
    page.data.iter().map(|r| r.id.clone()).collect()
}

async fn exercise(db: DatabaseConnection) {
    let e = engine(&db).await;

    // ---- Create through the form: values an f64 can't represent, stored exactly. --------------
    let ok = submit(&e, "_op=create&name=a&price=0.1&qty=1234.565").await;
    assert!(matches!(ok, Ok(Outcome::Done(_))), "{ok:?}");
    let (price, qty) = stored(&db, 1).await.unwrap();
    assert_same(&price, "0.1", "price");
    assert_same(&qty.unwrap(), "1234.565", "qty");

    let ok = submit(
        &e,
        "_op=create&name=b&price=9999999999.99&qty=99999999999.99",
    )
    .await;
    assert!(matches!(ok, Ok(Outcome::Done(_))), "{ok:?}");
    let (price, qty) = stored(&db, 2).await.unwrap();
    assert_same(&price, "9999999999.99", "price at NUMERIC(12,2)'s largest");
    assert_same(&qty.unwrap(), "99999999999.99", "qty");

    // ---- Update, and the inline edit's path (the same form submit with only one field). --------
    let ok = submit(&e, "_op=update&_id=1&name=a&price=0.30&qty=0.3").await;
    assert!(matches!(ok, Ok(Outcome::Done(_))), "{ok:?}");
    assert_same(
        &stored(&db, 1).await.unwrap().0,
        "0.3",
        "price after update",
    );
    let ok = submit(&e, "_op=update&_id=1&qty=").await;
    assert!(matches!(ok, Ok(Outcome::Done(_))), "{ok:?}");
    assert_eq!(
        stored(&db, 1).await.unwrap().1,
        None,
        "a blank nullable decimal is NULL"
    );
    let ok = submit(&e, "_op=update&_id=1&qty=%2B.5").await; // "+.5"
    assert!(matches!(ok, Ok(Outcome::Done(_))), "{ok:?}");
    assert_same(&stored(&db, 1).await.unwrap().1.unwrap(), "0.5", "+.5");

    // ---- Refused, with the field's error, and nothing written. ---------------------------------
    let before = (count(&db).await, stored(&db, 1).await);
    for bad in [
        "12,50", "abc", "1e3", "1.2.3", "1_000", "%201%202", "-", ".", "NaN",
    ] {
        let err = field_error(
            submit(&e, &format!("_op=create&name=x&price={bad}")).await,
            "price",
        );
        assert!(err.starts_with("expected a decimal number"), "{bad}: {err}");
        let err = field_error(
            submit(&e, &format!("_op=update&_id=1&qty={bad}")).await,
            "qty",
        );
        assert!(err.starts_with("expected a decimal number"), "{bad}: {err}");
    }
    // The column's scale and precision: refused, never rounded (PostgreSQL would store 1234.57).
    let err = field_error(
        submit(&e, "_op=create&name=x&price=1234.565").await,
        "price",
    );
    assert_eq!(err, "at most 2 decimal places");
    let err = field_error(
        submit(&e, "_op=create&name=x&price=99999999999.99").await,
        "price",
    );
    assert_eq!(err, "too large: at most 10 digits before the decimal point");
    // More digits than a decimal holds is refused too, not cut to fit.
    let err = field_error(
        submit(&e, "_op=update&_id=1&qty=0.1234567890123456789012345678901").await,
        "qty",
    );
    assert!(err.starts_with("expected a decimal number"), "{err}");
    assert_eq!(
        (count(&db).await, stored(&db, 1).await),
        before,
        "nothing was written"
    );
    // Control: trailing zeros past the scale are the same number, and fit.
    let ok = submit(&e, "_op=create&name=c&price=10.250&qty=-2").await;
    assert!(matches!(ok, Ok(Outcome::Done(_))), "{ok:?}");
    let ok = submit(&e, "_op=create&name=d&price=9.5").await;
    assert!(matches!(ok, Ok(Outcome::Done(_))), "{ok:?}");
    assert_same(&stored(&db, 3).await.unwrap().0, "10.25", "10.250");

    // Rows now: 1 a 0.3/0.5, 2 b 9999999999.99/99999999999.99, 3 c 10.25/-2, 4 d 9.5/NULL.

    // ---- The engine's API: JSON strings in, JSON strings out. ----------------------------------
    let row = e.get(SLUG, "1").await.unwrap();
    assert!(
        row["price"].is_string() && same(row["price"].as_str().unwrap(), "0.3"),
        "{row}"
    );
    let made = e
        .create(SLUG, &json!({"name": "e", "price": "0.10", "qty": 7}))
        .await
        .unwrap();
    assert!(
        made["qty"].is_string(),
        "a JSON number is accepted and read back as text: {made}"
    );
    let id = made["id"].as_i64().unwrap().to_string();
    assert!(e
        .create(SLUG, &json!({"name": "f", "price": true}))
        .await
        .is_err());
    e.delete(SLUG, &id).await.unwrap();

    // ---- Filters: equality by value, not by text; ranges; sort in numeric order. ---------------
    let eq = |v: &str| ListQuery {
        eq: vec![("price".into(), v.into())],
        ..Default::default()
    };
    assert_eq!(
        ids(&e, eq("0.30")).await,
        vec![json!(1)],
        "0.30 matches a stored 0.3"
    );
    assert_eq!(ids(&e, eq("0.3")).await, vec![json!(1)]);
    assert_eq!(ids(&e, eq("0.31")).await, Vec::<Value>::new(), "control");
    assert_eq!(
        ids(&e, eq("garbage")).await,
        Vec::<Value>::new(),
        "a non-number matches nothing"
    );
    let range = |from: Option<&str>, to: Option<&str>| ListQuery {
        range: vec![("price".into(), from.map(Into::into), to.map(Into::into))],
        ..Default::default()
    };
    assert_eq!(
        ids(&e, range(Some("9.5"), Some("10.25"))).await,
        vec![json!(3), json!(4)]
    );
    assert_eq!(
        ids(&e, range(Some("9.50"), Some("10.249"))).await,
        vec![json!(4)]
    );
    assert_eq!(ids(&e, range(None, Some("0.30"))).await, vec![json!(1)]);
    let sorted = |desc: bool| ListQuery {
        sort: vec![("price".into(), desc)],
        ..Default::default()
    };
    // As text "10.25" < "9.5"; as numbers 9.5 < 10.25.
    assert_eq!(
        ids(&e, sorted(false)).await,
        vec![json!(1), json!(4), json!(3), json!(2)]
    );
    assert_eq!(
        ids(&e, sorted(true)).await,
        vec![json!(2), json!(3), json!(4), json!(1)]
    );

    // The table's range control, from the URL: number inputs that step by any amount.
    let table = Table::new(&e, SLUG).range_filter("price");
    let html = table
        .render_for(
            &HeaderMap::new(),
            &ViewState::from_query(
                "filter%5Bprice%5D%5Bfrom%5D=9.50&filter%5Bprice%5D%5Bto%5D=10.25",
            ),
        )
        .await
        .unwrap();
    assert!(
        html.contains(r#"name="filter[price][from]""#) && html.contains(r#"step="any""#),
        "{html}"
    );
    assert!(
        html.contains(">c<") && html.contains(">d<") && !html.contains(">b<"),
        "{html}"
    );

    // Search by the number as shown.
    let found = ids(
        &e,
        ListQuery {
            search: vec![(None, "99999999999.99".into())],
            ..Default::default()
        },
    )
    .await;
    assert_eq!(found, vec![json!(2)]);

    // ---- Reading: the cell, the formatter's value, the Edit form, the View dialog. -------------
    let html = Table::new(&e, SLUG)
        .render_for(&HeaderMap::new(), &ViewState::default())
        .await
        .unwrap();
    assert!(
        html.contains("text:99999999999.99"),
        "the formatter gets the exact text: {html}"
    );
    assert!(html.contains("9999999999.99"), "{html}");
    let html = Form::new(&e, SLUG)
        .edit("2")
        .render_for(&HeaderMap::new(), &ViewState::default())
        .await
        .unwrap();
    assert!(
        html.contains(r#"inputmode="decimal""#) && !html.contains(r#"type="number""#),
        "{html}"
    );
    assert_same(
        input_value(&html, "price"),
        "9999999999.99",
        "the Edit form's price",
    );
    assert_same(
        input_value(&html, "qty"),
        "99999999999.99",
        "the Edit form's qty",
    );
    let html = Form::new(&e, SLUG)
        .edit("1")
        .render_for(&HeaderMap::new(), &ViewState::default())
        .await
        .unwrap();
    assert_same(input_value(&html, "price"), "0.3", "the Edit form's 0.3");
    let html = Table::new(&e, SLUG)
        .render_for(&HeaderMap::new(), &ViewState::from_query("show=2"))
        .await
        .unwrap();
    assert!(
        html.contains("99999999999.99") && html.contains("9999999999.99"),
        "the View dialog: {html}"
    );

    // A rejected form shows the value as typed, so the user can correct it.
    let html = match submit(&e, "_op=create&name=x&price=12%2C50").await {
        Ok(Outcome::Invalid(s)) => Form::new(&e, SLUG)
            .render_for(&HeaderMap::new(), &s)
            .await
            .unwrap(),
        other => panic!("{other:?}"),
    };
    assert_eq!(input_value(&html, "price"), "12,50", "{html}");

    // ---- CSV: exported as the exact text, imported back unchanged; a bad cell is the row's error.
    let cols = e.columns(SLUG).unwrap();
    let file = csv_io::export_csv(&e, SLUG, &cols, &ListQuery::default(), &Tz::UTC)
        .await
        .unwrap();
    assert!(
        file.contains("99999999999.99") && file.contains("9999999999.99"),
        "{file}"
    );
    assert!(
        !file.contains("e+") && !file.contains("0000000"),
        "no float rendering: {file}"
    );
    let before: Vec<_> = stored_all(&db, &[1, 2, 3, 4]).await;
    let report = csv_io::import_csv(&e, SLUG, &cols, &file, &Tz::UTC)
        .await
        .unwrap();
    assert_eq!(
        (report.updated, report.errors.len()),
        (4, 0),
        "{:?}",
        report.errors
    );
    assert_eq!(
        stored_all(&db, &[1, 2, 3, 4]).await,
        before,
        "the round trip changes nothing"
    );

    let new = "name,price,qty\nimported,0.1,1234.565\n";
    let report = csv_io::import_csv(&e, SLUG, &cols, new, &Tz::UTC)
        .await
        .unwrap();
    assert_eq!(
        (report.created, report.errors.len()),
        (1, 0),
        "{:?}",
        report.errors
    );
    let id = ids(
        &e,
        ListQuery {
            eq: vec![("name".into(), "imported".into())],
            ..Default::default()
        },
    )
    .await;
    let id = id[0].as_i64().unwrap() as i32;
    let (price, qty) = stored(&db, id).await.unwrap();
    assert_same(&price, "0.1", "imported price");
    assert_same(&qty.unwrap(), "1234.565", "imported qty");

    let n = count(&db).await;
    let bad = "name,price\nbad,\"12,50\"\nworse,1.234\n";
    let report = csv_io::import_csv(&e, SLUG, &cols, bad, &Tz::UTC)
        .await
        .unwrap();
    assert_eq!(report.errors.len(), 2, "{:?}", report.errors);
    assert!(
        report.errors[0]
            .message
            .contains("expected a decimal number"),
        "{:?}",
        report.errors
    );
    assert!(
        report.errors[1]
            .message
            .contains("at most 2 decimal places"),
        "{:?}",
        report.errors
    );
    assert_eq!(count(&db).await, n, "nothing was written");
}

async fn stored_all(db: &DatabaseConnection, ids: &[i32]) -> Vec<Option<(String, Option<String>)>> {
    let mut out = Vec::new();
    for id in ids {
        out.push(stored(db, *id).await);
    }
    out
}

#[tokio::test]
async fn a_decimal_round_trips_exactly_on_sqlite() {
    exercise(Database::connect("sqlite::memory:").await.unwrap()).await;
}

#[tokio::test]
async fn a_decimal_round_trips_exactly_on_postgres() {
    let Ok(url) = std::env::var("RL_TEST_POSTGRES_URL") else {
        eprintln!("skipped: set RL_TEST_POSTGRES_URL to run the decimal checks on PostgreSQL");
        return;
    };
    let db = Database::connect(url).await.unwrap();
    exercise(db.clone()).await;
    // PostgreSQL keeps what a float can't, past SQLite's 15 digits.
    let e = engine(&db).await;
    let long = "123456789012345.123456789";
    let ok = submit(&e, &format!("_op=create&name=long&price=1&qty={long}")).await;
    assert!(matches!(ok, Ok(Outcome::Done(_))), "{ok:?}");
    assert_eq!(stored(&db, 1).await.unwrap().1.as_deref(), Some(long));
    let html = Form::new(&e, SLUG)
        .edit("1")
        .render_for(&HeaderMap::new(), &ViewState::default())
        .await
        .unwrap();
    assert_eq!(input_value(&html, "qty"), long);
    assert_eq!(
        input_value(&html, "price"),
        "1.00",
        "the column's scale, as PostgreSQL keeps it"
    );
    db.execute_unprepared("DROP TABLE rl_decimal_item")
        .await
        .unwrap();
}

#[test]
fn parse_decimal_takes_one_spelling() {
    let d = |s: &str| parse_decimal(s).map(|d| d.to_string());
    assert_eq!(d("12"), Some("12".into()));
    assert_eq!(
        d(" -0.30 "),
        Some("-0.30".into()),
        "the scale typed is kept"
    );
    assert_eq!(d("+.5"), Some("0.5".into()));
    assert_eq!(d("5."), Some("5".into()));
    assert_eq!(d("1234.565"), Some("1234.565".into()));
    for bad in [
        "", "-", ".", "+-1", "1,5", "1 000", "1_000", "1e3", "0x10", "NaN", "inf", "١٢",
    ] {
        assert_eq!(d(bad), None, "{bad:?}");
    }
    // Past what a decimal holds: refused, not rounded.
    assert_eq!(d("0.1234567890123456789012345678901"), None);
    assert_eq!(d("99999999999999999999999999999999"), None);
    assert_eq!(
        parse_decimal("0.30"),
        parse_decimal("0.3"),
        "equal as numbers"
    );
    assert_eq!(
        parse_decimal("0.1").unwrap() + parse_decimal("0.2").unwrap(),
        Decimal::new(3, 1)
    );
}

#[test]
fn coerce_makes_a_decimal_its_text() {
    use crate::crud::{engine::coerce, LogicalType::Decimal as D};
    assert_eq!(coerce(D, &json!("12.50")), Ok(json!("12.50")));
    assert_eq!(coerce(D, &json!("+1")), Ok(json!("1")));
    assert_eq!(coerce(D, &json!(12)), Ok(json!("12")));
    assert_eq!(coerce(D, &json!(0.1)), Ok(json!("0.1")));
    assert_eq!(coerce(D, &json!(1e21)), Ok(json!("1000000000000000000000")));
    assert_eq!(coerce(D, &json!("")), Ok(Value::Null));
    assert_eq!(coerce(D, &Value::Null), Ok(Value::Null));
    for bad in [json!("12,50"), json!(true), json!([1]), json!("1e3")] {
        assert!(coerce(D, &bad).is_err(), "{bad}");
    }
}

mod float_field {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    /// A `NUMERIC` column the model reads into an `f64`: the crate won't round a write into it.
    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "float_field")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        #[sea_orm(column_type = "Decimal(Some((10, 2)))")]
        pub amount: f64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

#[tokio::test]
async fn a_float_field_on_a_decimal_column_is_refused_not_rounded() {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    db.execute_unprepared(
        "CREATE TABLE float_field (id INTEGER PRIMARY KEY, amount real(10, 2) NOT NULL)",
    )
    .await
    .unwrap();
    let mut crud = Crud::new(db.clone());
    crud.register(MetaModel::new(float_field::Entity), Open);
    let e = crud.into_engine();
    let outcome = Form::new(&e, "float_field")
        .submit(
            &HeaderMap::new(),
            IP,
            b"_op=create&amount=0.1",
            &ViewState::default(),
        )
        .await;
    assert_eq!(field_error(outcome, "amount"), "invalid value");
    let page = e
        .list("float_field", &ListQuery::default(), false)
        .await
        .unwrap();
    assert_eq!(page.total, 0, "nothing was written");
}
