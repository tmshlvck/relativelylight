//! A write the database refuses, shown in the form: a unique violation, a check constraint, and a
//! foreign-key violation raised by a trigger, on create and on edit. Each re-renders the form
//! (`Outcome::Invalid`) with the message under the field the database named — when the form shows
//! it — else in the banner, and the operator's input still in it; nothing is committed and nothing
//! audited. The `Engine` itself still answers `Error::Conflict`.
//!
//! SQLite names no constraint and no column, so there every refusal lands in the banner. The
//! PostgreSQL half runs when `RL_TEST_POSTGRES_URL` names a database:
//!
//! ```text
//! podman run --rm -d -p 5432:5432 -e POSTGRES_PASSWORD=pw docker.io/library/postgres:17-alpine
//! RL_TEST_POSTGRES_URL=postgres://postgres:pw@localhost/postgres cargo test refusal
//! ```
//!
//! The trigger is CLIMB's: a work order's customer address must be one of its operator's, which
//! a link table says, so no foreign key can.

use crate::authz::Open;
use crate::crud::{ConflictKind, Crud, Engine, Error, Form, MetaModel, Outcome, Table, ViewState};
use crate::observe::{WriteEvent, WriteObserver};
use async_trait::async_trait;
use http::HeaderMap;
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

mod address {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "rlr_address")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub street: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

mod work_order {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "rlr_work_order")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub title: String,
        pub code: Option<String>,
        pub operator_id: i32,
        pub customer_address_id: Option<i32>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(
            belongs_to = "super::address::Entity",
            from = "Column::CustomerAddressId",
            to = "super::address::Column::Id"
        )]
        CustomerAddress,
    }

    impl ActiveModelBehavior for ActiveModel {}
}

/// Address 1 is operator 1's, address 2 operator 2's; work order 1 is operator 1's, at address 1,
/// coded `WO-1`. `code` is unique, a title is unique per operator and at most 20 characters.
const SQLITE: &[&str] = &[
    "CREATE TABLE rlr_address (id INTEGER PRIMARY KEY, street TEXT NOT NULL)",
    "CREATE TABLE rlr_work_order (id INTEGER PRIMARY KEY, \
       title TEXT NOT NULL CHECK (length(title) <= 20), code TEXT UNIQUE, \
       operator_id INTEGER NOT NULL, customer_address_id INTEGER REFERENCES rlr_address(id), \
       UNIQUE (operator_id, title))",
];

/// The same, named, plus the link table and CLIMB's trigger.
const POSTGRES: &[&str] = &[
    "DROP TABLE IF EXISTS rlr_work_order, rlr_operator_address, rlr_address CASCADE",
    "CREATE TABLE rlr_address (id SERIAL PRIMARY KEY, street TEXT NOT NULL)",
    "CREATE TABLE rlr_operator_address (operator_id INTEGER NOT NULL, \
       address_id INTEGER NOT NULL REFERENCES rlr_address(id), PRIMARY KEY (operator_id, address_id))",
    "CREATE TABLE rlr_work_order (id SERIAL PRIMARY KEY, \
       title TEXT NOT NULL CONSTRAINT rlr_work_order_title_short CHECK (length(title) <= 20), \
       code TEXT CONSTRAINT rlr_work_order_code UNIQUE, operator_id INTEGER NOT NULL, \
       customer_address_id INTEGER REFERENCES rlr_address(id), \
       CONSTRAINT rlr_work_order_title_per_operator UNIQUE (operator_id, title))",
    "CREATE OR REPLACE FUNCTION rlr_work_order_address() RETURNS trigger AS $$
     BEGIN
       IF NEW.customer_address_id IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM rlr_operator_address
          WHERE operator_id = NEW.operator_id AND address_id = NEW.customer_address_id) THEN
         RAISE EXCEPTION 'address % is not operator %''s', NEW.customer_address_id, NEW.operator_id
           USING ERRCODE = 'foreign_key_violation', COLUMN = 'customer_address_id',
                 CONSTRAINT = 'work_order_customer_address';
       END IF;
       RETURN NEW;
     END $$ LANGUAGE plpgsql",
];

/// After the seed: which operator's each address is, and the trigger holding work orders to it.
const POSTGRES_AFTER: &[&str] = &[
    "INSERT INTO rlr_operator_address VALUES (1, 1), (2, 2)",
    "CREATE TRIGGER rlr_work_order_address BEFORE INSERT OR UPDATE ON rlr_work_order \
       FOR EACH ROW EXECUTE FUNCTION rlr_work_order_address()",
];

const SEED: &[&str] = &[
    "INSERT INTO rlr_address (street) VALUES ('Schiphol'), ('Ruzyne')",
    "INSERT INTO rlr_work_order (title, code, operator_id, customer_address_id) \
       VALUES ('C-check', 'WO-1', 1, 1)",
];

const ADDRESS_WORDS: &str = "The address must be one of the airline&#39;s own.";

/// Counts the writes the engine reports to its observer.
#[derive(Default)]
struct Audit(AtomicUsize);

#[async_trait]
impl WriteObserver for Audit {
    async fn on_write(&self, _event: &WriteEvent<'_>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

async fn engine(db: &DatabaseConnection, schema: &[&str], words: bool) -> (Engine, Arc<Audit>) {
    let after = if schema == POSTGRES {
        POSTGRES_AFTER
    } else {
        &[]
    };
    for stmt in schema.iter().chain(SEED).chain(after) {
        db.execute_unprepared(stmt).await.unwrap();
    }
    let mut crud = Crud::new(db.clone());
    let mut address = MetaModel::new(address::Entity);
    address.label_column("street");
    crud.register(address, Open);
    let mut wo = MetaModel::new(work_order::Entity);
    if words {
        wo.constraint_message(
            "work_order_customer_address",
            "The address must be one of the airline's own.",
        );
    }
    crud.register(wo, Open);
    let mut engine = crud.into_engine();
    let audit = Arc::new(Audit::default());
    engine.on_write(audit.clone());
    (engine, audit)
}

fn h() -> HeaderMap {
    HeaderMap::new()
}

fn q(query: &str) -> ViewState {
    ViewState::from_query(query)
}

async fn titles(db: &DatabaseConnection) -> Vec<String> {
    let sql = "SELECT title FROM rlr_work_order ORDER BY id";
    let rows = db
        .query_all_raw(Statement::from_string(db.get_database_backend(), sql))
        .await
        .unwrap();
    rows.iter()
        .map(|r| r.try_get::<String>("", "title").unwrap())
        .collect()
}

/// Submit `body` through `form` (or `table` at `state`), expect it refused, and render it again.
async fn refused_form(form: &Form<'_>, body: &str) -> String {
    let out = form
        .submit(&h(), IP, body.as_bytes(), &ViewState::default())
        .await
        .unwrap();
    let Outcome::Invalid(again) = out else {
        panic!("refused: {out:?}")
    };
    form.render_for(&h(), &again).await.unwrap()
}

async fn refused_table(table: &Table<'_>, state: &str, body: &str) -> String {
    let out = table
        .submit(&h(), IP, body.as_bytes(), &q(state))
        .await
        .unwrap();
    let Outcome::Invalid(again) = out else {
        panic!("refused: {out:?}")
    };
    table.render_for(&h(), &again).await.unwrap()
}

/// The message under `field` (`invalid-feedback` right after its input), if any.
fn under(html: &str, field: &str) -> Option<String> {
    let start = html.find(&format!(r#"for="f-{field}""#))?;
    let rest = &html[start..];
    let end = rest[1..]
        .find(r#"<label class="form-label""#)
        .map(|i| i + 1)
        .unwrap_or(rest.len());
    let block = &rest[..end];
    let (_, after) = block.split_once(r#"<div class="invalid-feedback d-block">"#)?;
    Some(after.split_once("</div>")?.0.to_string())
}

/// The banner's messages: the alert above the fields.
fn banner(html: &str) -> String {
    match html.split_once(r#"alert alert-danger"#) {
        Some((_, rest)) => rest
            .split_once("</div>")
            .map(|(b, _)| b.to_string())
            .unwrap_or_default(),
        None => String::new(),
    }
}

#[tokio::test]
async fn on_sqlite_a_refusal_lands_in_the_banner() {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    let (e, audit) = engine(&db, SQLITE, true).await;
    let new = Form::new(&e, "rlr_work_order");

    // A unique violation: SQLite names no column, so the banner says it, with the input kept.
    let html = refused_form(
        &new,
        "_op=create&title=A-check&code=WO-1&operator_id=1&customeraddress=1",
    )
    .await;
    assert!(
        banner(&html).contains("Another row already has this value."),
        "{html}"
    );
    assert!(
        under(&html, "code").is_none(),
        "no column to put it under: {html}"
    );
    assert!(
        html.contains(r#"value="A-check""#) && html.contains(r#"value="WO-1""#),
        "{html}"
    );

    // A check constraint, on an edit.
    let edit = Form::new(&e, "rlr_work_order").edit("1");
    let html = refused_form(
        &edit,
        "_op=update&_id=1&title=A+title+far+too+long+to+fit&operator_id=1",
    )
    .await;
    assert!(
        banner(&html).contains("The database refused this change."),
        "{html}"
    );
    assert!(
        !html.contains("CHECK constraint"),
        "not the database's own words: {html}"
    );
    assert!(html.contains("far too long"), "the input kept: {html}");

    // The table's dialog reopens the same way.
    let table = Table::new(&e, "rlr_work_order");
    let html = refused_table(
        &table,
        "new=1",
        "_op=create&title=B-check&code=WO-1&operator_id=1",
    )
    .await;
    assert!(
        html.contains("<dialog") && banner(&html).contains("already has this value"),
        "{html}"
    );
    let html = refused_table(
        &table,
        "edit=1",
        "_op=update&_id=1&title=A+title+far+too+long+to+fit&operator_id=1",
    )
    .await;
    assert!(
        html.contains("<dialog") && banner(&html).contains("refused this change"),
        "{html}"
    );
    assert_eq!(titles(&db).await, ["C-check"], "nothing committed");
    assert_eq!(audit.0.load(Ordering::SeqCst), 0, "nothing audited");

    // The engine says Conflict, as before.
    let r = e
        .create(
            "rlr_work_order",
            &json!({"title": "D", "code": "WO-1", "operator_id": 1}),
        )
        .await;
    assert!(
        matches!(&r, Err(Error::Conflict(c)) if c.kind == ConflictKind::Unique),
        "{r:?}"
    );

    // Control: a write the database accepts.
    let out = new
        .submit(
            &h(),
            IP,
            b"_op=create&title=A-check&code=WO-2&operator_id=1",
            &ViewState::default(),
        )
        .await
        .unwrap();
    assert!(matches!(out, Outcome::Done(_)), "{out:?}");
    assert_eq!(audit.0.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn on_postgres_a_refusal_lands_under_the_field_it_names() {
    let Ok(url) = std::env::var("RL_TEST_POSTGRES_URL") else {
        eprintln!("skipped: set RL_TEST_POSTGRES_URL to run the refusal checks on PostgreSQL");
        return;
    };
    let db = Database::connect(url).await.unwrap();
    let (e, audit) = engine(&db, POSTGRES, true).await;
    let new = Form::new(&e, "rlr_work_order");
    let edit = Form::new(&e, "rlr_work_order").edit("1");

    // The trigger's foreign-key violation, on create: under the address, in the app's words.
    let html = refused_form(
        &new,
        "_op=create&title=A-check&code=WO-2&operator_id=1&customeraddress=2",
    )
    .await;
    assert_eq!(
        under(&html, "customeraddress").as_deref(),
        Some(ADDRESS_WORDS),
        "{html}"
    );
    assert_eq!(banner(&html), "", "{html}");
    assert!(
        html.contains(r#"value="A-check""#) && html.contains(r#"<option value="2" selected>"#),
        "{html}"
    );
    // …and on edit.
    let html = refused_form(
        &edit,
        "_op=update&_id=1&title=C-check&operator_id=1&customeraddress=2",
    )
    .await;
    assert_eq!(
        under(&html, "customeraddress").as_deref(),
        Some(ADDRESS_WORDS),
        "{html}"
    );
    // …and in a table's dialog.
    let table = Table::new(&e, "rlr_work_order");
    let html = refused_table(
        &table,
        "edit=1",
        "_op=update&_id=1&title=C-check&operator_id=1&customeraddress=2",
    )
    .await;
    assert!(html.contains("<dialog"), "{html}");
    assert_eq!(
        under(&html, "customeraddress").as_deref(),
        Some(ADDRESS_WORDS),
        "{html}"
    );

    // A unique violation: PostgreSQL's key names the column, "already used" goes under it.
    let html = refused_form(&new, "_op=create&title=A-check&code=WO-1&operator_id=1").await;
    assert_eq!(
        under(&html, "code").as_deref(),
        Some("already used"),
        "{html}"
    );
    assert!(html.contains(r#"value="WO-1""#), "{html}");
    db.execute_unprepared(
        "INSERT INTO rlr_work_order (title, code, operator_id) VALUES ('B-check', 'WO-2', 1)",
    )
    .await
    .unwrap();
    let html = refused_form(
        &edit,
        "_op=update&_id=1&title=C-check&code=WO-2&operator_id=1&customeraddress=1",
    )
    .await;
    assert_eq!(
        under(&html, "code").as_deref(),
        Some("already used"),
        "on edit: {html}"
    );

    // A key of two columns names no one field: the banner.
    let html = refused_form(
        &edit,
        "_op=update&_id=1&title=B-check&operator_id=1&customeraddress=1&code=WO-1",
    )
    .await;
    assert!(
        banner(&html).contains("Another row already has this value."),
        "{html}"
    );
    // A check constraint names no column either, and its own words name the table: not shown.
    let html = refused_form(
        &edit,
        "_op=update&_id=1&title=A+title+far+too+long+to+fit&operator_id=1",
    )
    .await;
    assert!(
        banner(&html).contains("The database refused this change."),
        "{html}"
    );
    assert!(!html.contains("rlr_work_order_title_short"), "{html}");

    // The trigger naming a column this form doesn't show: the banner, in the app's words. (The
    // stored address stopped being the operator's; an edit of the title alone trips it.)
    db.execute_unprepared("DELETE FROM rlr_operator_address WHERE address_id = 1")
        .await
        .unwrap();
    let titled = Form::new(&e, "rlr_work_order").edit("1").fields(["title"]);
    let html = refused_form(&titled, "_op=update&_id=1&title=C-check+2").await;
    assert!(banner(&html).contains(ADDRESS_WORDS), "{html}");
    db.execute_unprepared("INSERT INTO rlr_operator_address VALUES (1, 1)")
        .await
        .unwrap();

    assert_eq!(
        titles(&db).await,
        ["C-check", "B-check"],
        "nothing committed"
    );
    assert_eq!(audit.0.load(Ordering::SeqCst), 0, "nothing audited");

    // The engine says Conflict, with what the database said and which field it means.
    let r = e
        .create(
            "rlr_work_order",
            &json!({"title": "D", "operator_id": 1, "customeraddress": 2}),
        )
        .await;
    let Err(Error::Conflict(c)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(c.kind, ConflictKind::ForeignKey);
    assert_eq!(c.constraint.as_deref(), Some("work_order_customer_address"));
    assert_eq!(c.column.as_deref(), Some("customer_address_id"));
    assert_eq!(c.field.as_deref(), Some("customeraddress"));
    assert_eq!(
        c.message.as_deref(),
        Some("The address must be one of the airline's own.")
    );
    assert!(
        c.db_message.contains("address 2 is not operator 1's"),
        "{c:?}"
    );

    // Without the app's words: the default under the field, never the trigger's own message.
    let (bare, _) = engine(&db, POSTGRES, false).await;
    let form = Form::new(&bare, "rlr_work_order");
    let html = refused_form(
        &form,
        "_op=create&title=A-check&operator_id=1&customeraddress=2",
    )
    .await;
    assert_eq!(
        under(&html, "customeraddress").as_deref(),
        Some("refused by the database"),
        "{html}"
    );
    assert!(!html.contains("is not operator"), "{html}");

    // Control: the operator's own address saves.
    let out = form
        .submit(
            &h(),
            IP,
            b"_op=create&title=A-check&operator_id=1&customeraddress=1",
            &ViewState::default(),
        )
        .await
        .unwrap();
    assert!(matches!(out, Outcome::Done(_)), "{out:?}");

    db.execute_unprepared(POSTGRES[0]).await.unwrap();
    db.execute_unprepared("DROP FUNCTION rlr_work_order_address")
        .await
        .unwrap();
}
