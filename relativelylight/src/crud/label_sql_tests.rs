//! A row label computed in the database (`MetaModel::label_sql`, CRUD.md → Row labels): shown
//! wherever another table shows or picks the row, sorted and searched by, read in the same `SELECT`
//! as the rows, never written, and checked at startup by `Crud::check`.

use crate::authz::Open;
use crate::crud::{Crud, Engine, Form, ListQuery, MetaModel, Page, Picker, ViewState};
use http::HeaderMap;
use sea_orm::{ConnectionTrait, Database, DatabaseConnection};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

// ---- entities: person ← license ← type_rating; course N—M license; work_order ← work_log ← sign_off ----

mod person {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};
    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "person")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub first_name: String,
        pub last_name: String,
        pub manager_id: Option<i32>,
    }
    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(belongs_to = "Entity", from = "Column::ManagerId", to = "Column::Id")]
        Manager,
    }
    impl ActiveModelBehavior for ActiveModel {}
}

mod license {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};
    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "license")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub number: String,
        pub person_id: Option<i32>,
    }
    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(belongs_to = "super::person::Entity", from = "Column::PersonId", to = "super::person::Column::Id")]
        Person,
    }
    impl Related<super::person::Entity> for Entity {
        fn to() -> RelationDef {
            Relation::Person.def()
        }
    }
    impl ActiveModelBehavior for ActiveModel {}
}

mod type_rating {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};
    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "type_rating")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub name: String,
        pub license_id: Option<i32>,
    }
    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(belongs_to = "super::license::Entity", from = "Column::LicenseId", to = "super::license::Column::Id")]
        License,
    }
    impl Related<super::license::Entity> for Entity {
        fn to() -> RelationDef {
            Relation::License.def()
        }
    }
    impl ActiveModelBehavior for ActiveModel {}
}

mod course {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};
    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "course")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub title: String,
    }
    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}
    impl Related<super::license::Entity> for Entity {
        fn to() -> RelationDef {
            super::course_license::Relation::License.def()
        }
        fn via() -> Option<RelationDef> {
            Some(super::course_license::Relation::Course.def().rev())
        }
    }
    impl ActiveModelBehavior for ActiveModel {}
}

mod course_license {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};
    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "course_license")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub course_id: i32,
        #[sea_orm(primary_key, auto_increment = false)]
        pub license_id: i32,
    }
    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(belongs_to = "super::course::Entity", from = "Column::CourseId", to = "super::course::Column::Id")]
        Course,
        #[sea_orm(belongs_to = "super::license::Entity", from = "Column::LicenseId", to = "super::license::Column::Id")]
        License,
    }
    impl ActiveModelBehavior for ActiveModel {}
}

mod work_order {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};
    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "work_order")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub number: String,
    }
    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}
    impl ActiveModelBehavior for ActiveModel {}
}

mod work_log {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};
    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "work_log")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub work_done: String,
        pub work_order_id: i32,
    }
    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(belongs_to = "super::work_order::Entity", from = "Column::WorkOrderId", to = "super::work_order::Column::Id")]
        WorkOrder,
    }
    impl ActiveModelBehavior for ActiveModel {}
}

mod sign_off {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};
    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "sign_off")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub signed_by: String,
        pub work_log_id: i32,
    }
    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(belongs_to = "super::work_log::Entity", from = "Column::WorkLogId", to = "super::work_log::Column::Id")]
        WorkLog,
    }
    impl ActiveModelBehavior for ActiveModel {}
}

const SEED: &[&str] = &[
    "CREATE TABLE person (id INTEGER PRIMARY KEY, first_name TEXT NOT NULL, last_name TEXT NOT NULL, manager_id INTEGER)",
    "CREATE TABLE license (id INTEGER PRIMARY KEY, number TEXT NOT NULL, person_id INTEGER)",
    "CREATE TABLE type_rating (id INTEGER PRIMARY KEY, name TEXT NOT NULL, license_id INTEGER)",
    "CREATE TABLE course (id INTEGER PRIMARY KEY, title TEXT NOT NULL)",
    "CREATE TABLE course_license (course_id INTEGER NOT NULL, license_id INTEGER NOT NULL, PRIMARY KEY (course_id, license_id))",
    "CREATE TABLE work_order (id INTEGER PRIMARY KEY, number TEXT NOT NULL)",
    "CREATE TABLE work_log (id INTEGER PRIMARY KEY, work_done TEXT NOT NULL, work_order_id INTEGER NOT NULL)",
    "CREATE TABLE sign_off (id INTEGER PRIMARY KEY, signed_by TEXT NOT NULL, work_log_id INTEGER NOT NULL)",
    // Zara manages Jan, Adam manages Eva: by manager, Eva (Adam) comes before Jan (Zara).
    "INSERT INTO person VALUES (1, 'Jan', 'Novak', 4), (2, 'Eva', 'Svoboda', 3), (3, 'Adam', 'Adams', NULL), (4, 'Zara', 'Zeman', NULL)",
    // Number order is 2, 1, 3; id order 1, 2, 3; licence 3 has no holder.
    "INSERT INTO license VALUES (1, 'CZ.66.1234', 1), (2, 'CZ.66.0001', 2), (3, 'CZ.66.9999', NULL)",
    "INSERT INTO type_rating VALUES (1, 'A320', 1), (2, 'B737', 2), (3, 'ATR72', 3), (4, 'E190', NULL)",
    "INSERT INTO course VALUES (1, 'CRM'), (2, 'Dangerous goods')",
    "INSERT INTO course_license VALUES (1, 1), (1, 3), (2, 2)",
    "INSERT INTO work_order VALUES (1, 'ACE-WO-202611-0001'), (2, 'ACE-WO-202611-0002')",
    "INSERT INTO work_log VALUES (1, 'Replace left main wheel', 1), (2, 'Inspect brakes', 2)",
    "INSERT INTO sign_off VALUES (1, 'B1 engineer', 1), (2, 'B2 engineer', 2)",
];

/// A licence by its number and its holder's name, with no empty brackets when there is none.
const LICENSE_LABEL: &str = "{self}.number || coalesce(' (' || (SELECT p.first_name || ' ' || p.last_name \
                             FROM person p WHERE p.id = {self}.person_id) || ')', '')";

/// A work log item by its work order's number — a table away — and what was done.
const WORK_LOG_LABEL: &str =
    "(SELECT w.number FROM work_order w WHERE w.id = {self}.work_order_id) || ': ' || {self}.work_done";

async fn seeded(extra: &[&str]) -> DatabaseConnection {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    for stmt in SEED.iter().chain(extra) {
        db.execute_unprepared(stmt).await.unwrap();
    }
    db
}

/// Every entity registered; `labels` decides whether licences and work logs get their SQL labels
/// (the baseline for the query counts is without).
fn crud(db: DatabaseConnection, labels: bool) -> Crud {
    let mut person = MetaModel::new(person::Entity);
    person.label_sql("{self}.last_name || ', ' || {self}.first_name");
    let mut license = MetaModel::new(license::Entity);
    if labels {
        license.label_sql(LICENSE_LABEL);
    } else {
        license.label_column("number");
    }
    let rating = MetaModel::new(type_rating::Entity);
    let mut course = MetaModel::new(course::Entity);
    course.relate(&license);
    let mut order = MetaModel::new(work_order::Entity);
    order.label_column("number");
    let mut log = MetaModel::new(work_log::Entity);
    if labels {
        log.label_sql(WORK_LOG_LABEL);
    }
    let sign = MetaModel::new(sign_off::Entity);
    let mut crud = Crud::new(db);
    crud.register(person, Open)
        .register(license, Open)
        .register(rating, Open)
        .register(course, Open)
        .register(order, Open)
        .register(log, Open)
        .register(sign, Open);
    crud
}

async fn engine() -> Engine {
    crud(seeded(&[]).await, true).into_engine()
}

fn h() -> HeaderMap {
    HeaderMap::new()
}

fn q(query: &str) -> ViewState {
    ViewState::from_query(query)
}

fn rows(p: &Page) -> Vec<&Value> {
    p.data.iter().map(|i| i.row.as_ref().unwrap()).collect()
}

fn ids(p: &Page) -> Vec<i64> {
    p.data.iter().map(|i| i.id.as_i64().unwrap()).collect()
}

async fn list(e: &Engine, slug: &str, query: ListQuery) -> Page {
    e.list(slug, &ListQuery { per_page: 50, ..query }, false).await.unwrap()
}

fn sorted(rel: &str, desc: bool) -> ListQuery {
    ListQuery { sort: vec![(rel.into(), desc)], ..Default::default() }
}

fn search(term: &str) -> ListQuery {
    ListQuery { search: vec![(None, term.into())], ..Default::default() }
}

// ---- shown wherever another table shows or picks the row ----

#[tokio::test]
async fn a_relation_cell_shows_the_computed_label() {
    let e = engine().await;
    let p = list(&e, "type_rating", ListQuery::default()).await;
    let licenses: Vec<&Value> = rows(&p).iter().map(|r| &r["license"]).collect();
    assert_eq!(
        licenses,
        [
            &json!({"id": 1, "label": "CZ.66.1234 (Jan Novak)"}),
            &json!({"id": 2, "label": "CZ.66.0001 (Eva Svoboda)"}),
            &json!({"id": 3, "label": "CZ.66.9999"}), // no holder, no empty brackets
            &Value::Null,
        ]
    );
    // The licence's own listing labels its rows the same, and keeps the label out of the row.
    let own = list(&e, "license", ListQuery::default()).await;
    assert_eq!(own.data[0].label, "CZ.66.1234 (Jan Novak)");
    let row = own.data[0].row.as_ref().unwrap().as_object().unwrap();
    let mut keys: Vec<&str> = row.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["id", "number", "person"], "the label is not a column of the row");
    // A single row (View) has the same relation link as its row in a page.
    let one = e.get("type_rating", "1").await.unwrap();
    assert_eq!(one["license"]["label"], "CZ.66.1234 (Jan Novak)");
}

#[tokio::test]
async fn a_select_lists_its_options_by_the_computed_label() {
    let e = engine().await;
    let html = Form::new(&e, "type_rating").render_for(&h(), &ViewState::default()).await.unwrap();
    for label in ["CZ.66.1234 (Jan Novak)", "CZ.66.0001 (Eva Svoboda)", "CZ.66.9999<"] {
        assert!(html.contains(label), "{label} among the options: {html}");
    }
    // The positive control for the form test below: this form does show the licence's number.
    assert!(html.contains(r#"name="license""#), "{html}");
}

#[tokio::test]
async fn the_picker_and_a_chip_show_it_and_the_picker_finds_by_it() {
    let mut e = engine().await;
    e.picker_path("/pick").picker_threshold(1);
    // The chip: an edit form past the threshold shows the chosen licence, not a select.
    let html = Form::new(&e, "type_rating").edit("1").render_for(&h(), &ViewState::default()).await.unwrap();
    assert!(html.contains("CZ.66.1234 (Jan Novak)"), "the chip: {html}");
    assert!(!html.contains("CZ.66.0001 (Eva Svoboda)"), "a picker, not a select: {html}");

    let picker = Picker::new(&e);
    let all = picker.render_for(&h(), &q("pick=type_rating.license")).await.unwrap();
    for label in ["CZ.66.1234 (Jan Novak)", "CZ.66.0001 (Eva Svoboda)", "CZ.66.9999"] {
        assert!(all.contains(label), "{label} in the picker: {all}");
    }
    // A licence's own label is searched: "Novak" is in no column of it.
    let found = picker.render_for(&h(), &q("pick=type_rating.license&q=Novak")).await.unwrap();
    assert!(found.contains("CZ.66.1234 (Jan Novak)"), "{found}");
    assert!(!found.contains("CZ.66.0001"), "{found}");
}

// ---- sorted and searched by ----

#[tokio::test]
async fn a_relation_sorts_by_the_computed_label() {
    let e = engine().await;
    // 0001 (Eva), 1234 (Jan), 9999: neither the ids' order nor the ratings' names'.
    assert_eq!(ids(&list(&e, "type_rating", sorted("license", false)).await), [2, 1, 3, 4]);
    // The rating with no licence last either way.
    assert_eq!(ids(&list(&e, "type_rating", sorted("license", true)).await), [3, 1, 2, 4]);
}

#[tokio::test]
async fn the_pointing_table_is_searched_by_the_computed_label() {
    let e = engine().await;
    assert_eq!(ids(&list(&e, "type_rating", search("Novak")).await), [1]);
    assert_eq!(ids(&list(&e, "type_rating", search("svoboda")).await), [2], "case-insensitive");
    assert_eq!(ids(&list(&e, "type_rating", search("Nobody")).await), Vec::<i64>::new());
}

#[tokio::test]
async fn a_table_pointing_at_itself_sorts_by_the_label() {
    let e = engine().await;
    // Eva (managed by Adams), Jan (by Zeman), then Adam and Zara with no manager.
    assert_eq!(ids(&list(&e, "person", sorted("manager", false)).await), [2, 1, 3, 4]);
    let p = list(&e, "person", ListQuery::default()).await;
    assert_eq!(rows(&p)[0]["manager"]["label"], "Zeman, Zara");
}

// ---- never on a form, never written ----

#[tokio::test]
async fn the_label_is_never_on_a_form_and_never_written() {
    let e = engine().await;
    let html = Form::new(&e, "license").render_for(&h(), &ViewState::default()).await.unwrap();
    assert!(html.contains(r#"name="number""#), "the control: the form shows the licence's columns: {html}");
    assert!(!html.contains("rl_label"), "{html}");

    // A body naming the label is written as if it didn't: the label is computed.
    let made = e
        .create("license", &json!({"number": "CZ.66.4242", "person": 2, "\u{1}rl_label": "forged"}))
        .await
        .unwrap();
    let id = made["id"].clone();
    let p = list(&e, "type_rating", ListQuery::default()).await;
    assert_eq!(p.data.len(), 4);
    let own = e.list("license", &ListQuery { pk_in: vec![id.to_string()], ..Default::default() }, true).await.unwrap();
    assert_eq!(own.data[0].label, "CZ.66.4242 (Eva Svoboda)");
    e.update("license", &id.to_string(), &json!({"\u{1}rl_label": "forged"})).await.unwrap();
    let own = e.list("license", &ListQuery { pk_in: vec![id.to_string()], ..Default::default() }, true).await.unwrap();
    assert_eq!(own.data[0].label, "CZ.66.4242 (Eva Svoboda)");
}

// ---- further away ----

#[tokio::test]
async fn a_label_two_tables_away_needs_no_nesting() {
    let e = engine().await;
    let p = list(&e, "sign_off", ListQuery::default()).await;
    assert_eq!(rows(&p)[0]["worklog"]["label"], "ACE-WO-202611-0001: Replace left main wheel");
    assert_eq!(ids(&list(&e, "sign_off", search("WO-202611-0002")).await), [2]);
    assert_eq!(ids(&list(&e, "sign_off", sorted("worklog", true)).await), [2, 1]);
}

#[tokio::test]
async fn an_nm_relation_links_by_the_computed_label() {
    let e = engine().await;
    let p = list(&e, "course", ListQuery::default()).await;
    let links: Vec<&Value> = rows(&p).iter().map(|r| &r["license"]).collect();
    assert_eq!(
        links,
        [
            &json!([{"id": 1, "label": "CZ.66.1234 (Jan Novak)"}, {"id": 3, "label": "CZ.66.9999"}]),
            &json!([{"id": 2, "label": "CZ.66.0001 (Eva Svoboda)"}]),
        ]
    );
    // Searched through the junction as well.
    assert_eq!(ids(&list(&e, "course", search("Svoboda")).await), [2]);
}

// ---- checked at startup ----

#[tokio::test]
async fn a_broken_label_fails_the_check_naming_its_model() {
    // The control: the fixture's labels pass.
    crud(seeded(&[]).await, true).check().await.unwrap();

    let db = seeded(&[]).await;
    let mut license = MetaModel::new(license::Entity);
    license.label_sql("{self}.numbr");
    let mut crud = Crud::new(db);
    crud.register(MetaModel::new(person::Entity), Open).register(license, Open);
    let err = crud.check().await.unwrap_err().to_string();
    assert!(err.contains("license: its label does not run"), "{err}");
    assert!(err.contains("numbr"), "the database's own words: {err}");
}

// ---- what it costs ----

/// What `f` cost, in statements.
async fn cost<T>(queries: &AtomicUsize, f: impl std::future::Future<Output = T>) -> (usize, T) {
    queries.store(0, Ordering::SeqCst);
    let out = f.await;
    (queries.load(Ordering::SeqCst), out)
}

async fn counted(labels: bool) -> (Engine, Arc<AtomicUsize>) {
    // 500 more licences, each with a holder and a type rating.
    let extra = [
        "WITH RECURSIVE n(i) AS (SELECT 10 UNION ALL SELECT i + 1 FROM n WHERE i < 509) \
         INSERT INTO person (id, first_name, last_name) SELECT i, 'P', 'n' || i FROM n",
        "WITH RECURSIVE n(i) AS (SELECT 10 UNION ALL SELECT i + 1 FROM n WHERE i < 509) \
         INSERT INTO license (id, number, person_id) SELECT i, 'L' || i, i FROM n",
        "WITH RECURSIVE n(i) AS (SELECT 10 UNION ALL SELECT i + 1 FROM n WHERE i < 509) \
         INSERT INTO type_rating (id, name, license_id) SELECT i, 'R' || i, i FROM n",
    ];
    let mut db = seeded(&extra).await;
    let queries = Arc::new(AtomicUsize::new(0));
    let q = queries.clone();
    db.set_metric_callback(move |_| {
        q.fetch_add(1, Ordering::SeqCst);
    });
    (crud(db, labels).into_engine(), queries)
}

#[tokio::test]
async fn the_label_costs_no_query_of_its_own() {
    let (plain, plain_q) = counted(false).await;
    let (labelled, labelled_q) = counted(true).await;
    let page = ListQuery { page: 1, per_page: 100, ..Default::default() };
    let options = ListQuery { all: true, ..Default::default() };

    let (base, p) = cost(&plain_q, plain.list("type_rating", &page, false)).await;
    assert!(base > 0, "the counter saw nothing, so the comparison below would pass vacuously");
    assert_eq!(rows(&p.unwrap())[14]["license"]["label"], "L20");
    let (with, p) = cost(&labelled_q, labelled.list("type_rating", &page, false)).await;
    assert_eq!(rows(&p.unwrap())[14]["license"]["label"], "L20 (P n20)");
    assert_eq!(with, base, "a page of 100 relation cells");

    // A select of 503 licences: one statement, labels and all.
    let (base, _) = cost(&plain_q, plain.list("license", &options, true)).await;
    let (with, p) = cost(&labelled_q, labelled.list("license", &options, true)).await;
    let p = p.unwrap();
    assert_eq!(p.data.len(), 503);
    assert_eq!(p.data[500].label, "L507 (P n507)");
    assert_eq!((base, with), (1, 1));
}

// ---- the same on PostgreSQL ----

/// What a reader sees, on whichever database `e` is over: the cells, sort (by a relation, a table
/// pointing at itself, two tables away), search (another table's label, the row's own, through an
/// N:M junction).
async fn exercise(e: &Engine) {
    let p = list(e, "type_rating", ListQuery::default()).await;
    let labels: Vec<&Value> = rows(&p).iter().map(|r| &r["license"]["label"]).collect();
    assert_eq!(labels, [&json!("CZ.66.1234 (Jan Novak)"), &json!("CZ.66.0001 (Eva Svoboda)"), &json!("CZ.66.9999"), &Value::Null]);
    assert_eq!(ids(&list(e, "type_rating", sorted("license", false)).await), [2, 1, 3, 4]);
    assert_eq!(ids(&list(e, "type_rating", sorted("license", true)).await), [3, 1, 2, 4]);
    assert_eq!(ids(&list(e, "type_rating", search("Novak")).await), [1]);
    assert_eq!(ids(&list(e, "license", search("Svoboda")).await), [2], "the row's own label");
    assert_eq!(ids(&list(e, "person", sorted("manager", false)).await), [2, 1, 3, 4]);
    let p = list(e, "sign_off", ListQuery::default()).await;
    assert_eq!(rows(&p)[0]["worklog"]["label"], "ACE-WO-202611-0001: Replace left main wheel");
    assert_eq!(ids(&list(e, "sign_off", sorted("worklog", true)).await), [2, 1]);
    assert_eq!(ids(&list(e, "sign_off", search("WO-202611-0002")).await), [2]);
    let p = list(e, "course", ListQuery::default()).await;
    assert_eq!(rows(&p)[1]["license"], json!([{"id": 2, "label": "CZ.66.0001 (Eva Svoboda)"}]));
    assert_eq!(ids(&list(e, "course", search("Svoboda")).await), [2]);
}

#[tokio::test]
async fn a_reader_sees_the_label_on_sqlite() {
    exercise(&engine().await).await;
}

#[tokio::test]
async fn a_reader_sees_the_label_on_postgres() {
    let Ok(url) = std::env::var("RL_TEST_POSTGRES_URL") else {
        eprintln!("skipped: set RL_TEST_POSTGRES_URL to run the label checks on PostgreSQL");
        return;
    };
    // A database of its own: other tests' tables on PostgreSQL share these names (`work_order`).
    let server = Database::connect(&url).await.unwrap();
    server.execute_unprepared("DROP DATABASE IF EXISTS rl_label_sql_tests").await.unwrap();
    server.execute_unprepared("CREATE DATABASE rl_label_sql_tests").await.unwrap();
    let own = format!("{}/rl_label_sql_tests", &url[..url.rfind('/').unwrap()]);
    let db = Database::connect(own).await.unwrap();
    for stmt in SEED {
        db.execute_unprepared(stmt).await.unwrap();
    }
    let crud = crud(db.clone(), true);
    crud.check().await.unwrap();
    exercise(&crud.into_engine()).await;

    let mut license = MetaModel::new(license::Entity);
    license.label_sql("{self}.numbr");
    let mut broken = Crud::new(db.clone());
    broken.register(license, Open);
    let err = broken.check().await.unwrap_err().to_string();
    assert!(err.contains("license: its label does not run"), "PostgreSQL checks it only when run: {err}");
    drop((db, broken));
    server.execute_unprepared("DROP DATABASE rl_label_sql_tests WITH (FORCE)").await.unwrap();
}
