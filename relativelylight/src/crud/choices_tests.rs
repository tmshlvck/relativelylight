//! A relation narrowed to the app's choices (`Form::choices`) over a real
//! database: filters on the target — a column, an N:M link table — narrow every input the relation
//! may become (the `<select>`, the multi-select, the picker past the threshold with its search and
//! pages), a current value outside them stays chosen and marked, a posted id outside them is
//! refused under the field, and "+ New" is not offered. And the filter they are made of, on a
//! table: by an N:M relation, and by the other side of a to-one. Each refusal has a control.
//!
//! The fixture is CLIMB's: a work order prints one of its airline's addresses, and an address is
//! an airline's through a link table, so no column of `address` says whose it is.

use crate::authz::Open;
use crate::crud::{Crud, Engine, Error, Form, MetaModel, Outcome, Picker, Table, ViewState};
use http::HeaderMap;
use sea_orm::{ConnectionTrait, Database, DatabaseConnection, Statement};
use std::net::{IpAddr, Ipv4Addr};

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

mod operator {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "operator")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub name: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

mod address {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "address")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub street: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        /// The other side of `work_order.customeraddress`: the work orders printing this address.
        #[sea_orm(has_many = "super::work_order::Entity")]
        WorkOrder,
    }

    impl Related<super::work_order::Entity> for Entity {
        fn to() -> RelationDef {
            Relation::WorkOrder.def()
        }
    }
    impl Related<super::operator::Entity> for Entity {
        fn to() -> RelationDef {
            super::operator_address::Relation::Operator.def()
        }
        fn via() -> Option<RelationDef> {
            Some(super::operator_address::Relation::Address.def().rev())
        }
    }
    impl ActiveModelBehavior for ActiveModel {}
}

mod operator_address {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "operator_address")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub operator_id: i32,
        #[sea_orm(primary_key, auto_increment = false)]
        pub address_id: i32,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(
            belongs_to = "super::operator::Entity",
            from = "Column::OperatorId",
            to = "super::operator::Column::Id"
        )]
        Operator,
        #[sea_orm(
            belongs_to = "super::address::Entity",
            from = "Column::AddressId",
            to = "super::address::Column::Id"
        )]
        Address,
    }
    impl ActiveModelBehavior for ActiveModel {}
}

mod tag {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "tag")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub name: String,
        pub kind: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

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
        pub title: String,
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

    impl Related<super::address::Entity> for Entity {
        fn to() -> RelationDef {
            Relation::CustomerAddress.def()
        }
    }
    impl Related<super::tag::Entity> for Entity {
        fn to() -> RelationDef {
            super::work_order_tag::Relation::Tag.def()
        }
        fn via() -> Option<RelationDef> {
            Some(super::work_order_tag::Relation::WorkOrder.def().rev())
        }
    }
    impl ActiveModelBehavior for ActiveModel {}
}

mod work_order_tag {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "work_order_tag")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub work_order_id: i32,
        #[sea_orm(primary_key, auto_increment = false)]
        pub tag_id: i32,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(
            belongs_to = "super::work_order::Entity",
            from = "Column::WorkOrderId",
            to = "super::work_order::Column::Id"
        )]
        WorkOrder,
        #[sea_orm(
            belongs_to = "super::tag::Entity",
            from = "Column::TagId",
            to = "super::tag::Column::Id"
        )]
        Tag,
    }
    impl ActiveModelBehavior for ActiveModel {}
}

/// KLM (operator 1) has addresses 1, 2, 4 and 6; CSA (2) has 3 and 5; address 7 is nobody's.
/// Work order 1 prints address 5 — CSA's, so not KLM's — and is tagged 2 (`aog`, kind `alert`).
async fn fixture(picker: bool) -> (Engine, DatabaseConnection) {
    fixture_on(Database::connect("sqlite::memory:").await.unwrap(), picker).await
}

async fn fixture_on(db: DatabaseConnection, picker: bool) -> (Engine, DatabaseConnection) {
    for stmt in [
        "CREATE TABLE operator (id INTEGER PRIMARY KEY, name TEXT NOT NULL)",
        "CREATE TABLE address (id INTEGER PRIMARY KEY, street TEXT NOT NULL)",
        "CREATE TABLE operator_address (operator_id INTEGER NOT NULL, address_id INTEGER NOT NULL, \
           PRIMARY KEY (operator_id, address_id))",
        "CREATE TABLE tag (id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL)",
        "CREATE TABLE work_order (id INTEGER PRIMARY KEY, title TEXT NOT NULL, \
           customer_address_id INTEGER REFERENCES address(id))",
        "CREATE TABLE work_order_tag (work_order_id INTEGER NOT NULL, tag_id INTEGER NOT NULL, \
           PRIMARY KEY (work_order_id, tag_id))",
        "INSERT INTO operator (id, name) VALUES (1, 'KLM'), (2, 'CSA')",
        "INSERT INTO address (id, street) VALUES (1, 'Schiphol 1'), (2, 'Schiphol 2'), \
           (3, 'Ruzyne 3'), (4, 'Schiphol 4'), (5, 'Ruzyne 5'), (6, 'Schiphol 6'), (7, 'Nowhere 7')",
        "INSERT INTO operator_address (operator_id, address_id) VALUES \
           (1, 1), (1, 2), (1, 4), (1, 6), (2, 3), (2, 5)",
        "INSERT INTO tag (id, name, kind) VALUES (1, 'urgent', 'ops'), (2, 'aog', 'alert'), \
           (3, 'routine', 'ops')",
        "INSERT INTO work_order (id, title, customer_address_id) VALUES (1, 'C-check', 5)",
        "INSERT INTO work_order_tag (work_order_id, tag_id) VALUES (1, 2)",
    ] {
        db.execute_unprepared(stmt).await.unwrap();
    }
    let mut crud = Crud::new(db.clone());
    let operator = MetaModel::new(operator::Entity);
    let mut address = MetaModel::new(address::Entity);
    address.label_column("street").relate(&operator);
    crud.register(operator, Open).register(address, Open);
    let tag = MetaModel::new(tag::Entity);
    let mut wo = MetaModel::new(work_order::Entity);
    wo.relate(&tag);
    crud.register(tag, Open).register(wo, Open);
    let mut engine = crud.into_engine();
    if picker {
        // Three addresses fit a `<select>`; more open the picker.
        engine
            .picker_path("/pick")
            .picker_threshold(3)
            .picker_create(true);
    }
    (engine, db)
}

fn h() -> HeaderMap {
    HeaderMap::new()
}

fn q(query: &str) -> ViewState {
    ViewState::from_query(query)
}

/// KLM's addresses, by the link table.
const KLM: [(&str, i32); 1] = [("operator", 1)];

fn form(e: &Engine) -> Form<'_> {
    Form::new(e, "work_order").choices("customeraddress", KLM)
}

fn edit(e: &Engine) -> Form<'_> {
    form(e).edit("1")
}

/// Address `id` as an option of the address `<select>` (its label is its street).
fn option(id: i32) -> String {
    let street = match id {
        3 | 5 => "Ruzyne",
        7 => "Nowhere",
        _ => "Schiphol",
    };
    format!(r#""{id}">{street} {id}</option>"#)
}

async fn stored(db: &DatabaseConnection, sql: &str) -> Vec<String> {
    let rows = db
        .query_all_raw(Statement::from_string(db.get_database_backend(), sql))
        .await
        .unwrap();
    rows.iter()
        .map(|r| {
            r.try_get_by_index::<i32>(0)
                .map(|n| n.to_string())
                .unwrap_or_default()
        })
        .collect()
}

#[tokio::test]
async fn a_select_offers_only_the_rows_the_filter_through_a_link_table_matches() {
    let (e, _db) = fixture(false).await;
    let all = Form::new(&e, "work_order")
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    for id in 1..=7 {
        assert!(
            all.contains(&option(id)),
            "control: unnarrowed, every address: {all}"
        );
    }
    let html = form(&e)
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    for id in [1, 2, 4, 6] {
        assert!(html.contains(&option(id)), "{id} is KLM's: {html}");
    }
    for id in [3, 5, 7] {
        assert!(!html.contains(&option(id)), "{id} is not: {html}");
    }
    assert!(
        html.contains(r#"<option value="">—</option>"#),
        "blank stays: the column is nullable"
    );

    // A filter nothing matches offers nothing.
    let none = Form::new(&e, "work_order").choices("customeraddress", [("operator", 99)]);
    let html = none.render_for(&h(), &ViewState::default()).await.unwrap();
    assert!((1..=7).all(|id| !html.contains(&option(id))), "{html}");
}

#[tokio::test]
async fn a_multi_select_offers_only_the_rows_a_column_filter_matches() {
    let (e, _db) = fixture(false).await;
    let html = Form::new(&e, "work_order")
        .choices("tag", [("kind", "ops")])
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert!(html.contains(r#"name="tag" multiple"#), "{html}");
    assert!(
        html.contains(r#""1">urgent<"#) && html.contains(r#""3">routine<"#),
        "{html}"
    );
    assert!(!html.contains(">aog<"), "{html}");
}

#[tokio::test]
async fn a_current_value_outside_the_choices_stays_chosen_marked_and_saved() {
    let (e, db) = fixture(false).await;
    let html = edit(&e)
        .choices("tag", [("kind", "ops")])
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert!(
        html.contains(r#"<option value="5" selected>Ruzyne 5 (not one of the choices)</option>"#),
        "the stored address, chosen and marked: {html}"
    );
    assert!(
        html.contains(r#"<option value="2" selected>aog (not one of the choices)</option>"#),
        "the linked tag likewise: {html}"
    );
    assert!(
        !html.contains(&option(3)),
        "the other outside rows are not offered: {html}"
    );

    // An unchanged save keeps both, though neither is among the choices.
    let body = b"_op=update&_id=1&title=C-check+redone&customeraddress=5&tag=2";
    let out = edit(&e)
        .choices("tag", [("kind", "ops")])
        .submit(&h(), IP, body, &ViewState::default())
        .await
        .unwrap();
    assert!(matches!(out, Outcome::Done(_)), "{out:?}");
    assert_eq!(
        stored(&db, "SELECT customer_address_id FROM work_order").await,
        ["5"]
    );
    assert_eq!(
        stored(&db, "SELECT tag_id FROM work_order_tag").await,
        ["2"]
    );

    // A table's edit dialog narrows nothing: only an app's own `Form` does.
    let html = Table::new(&e, "work_order")
        .render_for(&h(), &q("edit=1"))
        .await
        .unwrap();
    assert!(
        html.contains(&option(3)) && !html.contains("not one of the choices"),
        "{html}"
    );
}

#[tokio::test]
async fn a_posted_id_outside_the_choices_is_refused_under_the_field() {
    let (e, db) = fixture(false).await;
    // Create: address 3 is CSA's.
    let out = form(&e)
        .submit(
            &h(),
            IP,
            b"_op=create&title=A-check&customeraddress=3",
            &ViewState::default(),
        )
        .await
        .unwrap();
    let Outcome::Invalid(again) = out else {
        panic!("refused: {out:?}")
    };
    let html = form(&e).render_for(&h(), &again).await.unwrap();
    assert!(html.contains("not one of the choices"), "{html}");
    assert!(
        html.contains(r#"value="A-check""#),
        "the typed title is kept: {html}"
    );
    assert_eq!(
        stored(&db, "SELECT id FROM work_order").await,
        ["1"],
        "nothing written"
    );

    // Edit: moving from the stored 5 to another outside address is refused too…
    let out = edit(&e)
        .submit(
            &h(),
            IP,
            b"_op=update&_id=1&title=C-check&customeraddress=3",
            &ViewState::default(),
        )
        .await
        .unwrap();
    assert!(matches!(out, Outcome::Invalid(_)), "{out:?}");
    // …as is adding a tag outside the filter.
    let tags = Form::new(&e, "work_order")
        .edit("1")
        .choices("tag", [("kind", "ops")]);
    let keep_and_add = b"_op=update&_id=1&title=C-check&customeraddress=5&tag=2&tag=1";
    let out = tags
        .submit(&h(), IP, keep_and_add, &ViewState::default())
        .await
        .unwrap();
    assert!(
        matches!(out, Outcome::Done(_)),
        "control: the stored tag plus a chosen one: {out:?}"
    );
    let swap = b"_op=update&_id=1&title=C-check&customeraddress=5&tag=1&tag=4";
    let out = tags
        .submit(&h(), IP, swap, &ViewState::default())
        .await
        .unwrap();
    let Outcome::Invalid(again) = out else {
        panic!("refused: {out:?}")
    };
    let html = tags.render_for(&h(), &again).await.unwrap();
    assert!(html.contains("not one of the choices"), "{html}");
    assert_eq!(
        stored(&db, "SELECT tag_id FROM work_order_tag ORDER BY tag_id").await,
        ["1", "2"]
    );

    // Control: one of KLM's addresses saves.
    let out = edit(&e)
        .submit(
            &h(),
            IP,
            b"_op=update&_id=1&title=C-check&customeraddress=4",
            &ViewState::default(),
        )
        .await
        .unwrap();
    assert!(matches!(out, Outcome::Done(_)), "{out:?}");
    assert_eq!(
        stored(&db, "SELECT customer_address_id FROM work_order").await,
        ["4"]
    );
    // Blank is no address, not one outside the set.
    let out = edit(&e)
        .submit(
            &h(),
            IP,
            b"_op=update&_id=1&title=C-check&customeraddress=",
            &ViewState::default(),
        )
        .await
        .unwrap();
    assert!(matches!(out, Outcome::Done(_)), "{out:?}");
}

#[tokio::test]
async fn past_the_threshold_the_picker_opens_with_the_filter() {
    let (e, _db) = fixture(true).await;
    let html = form(&e)
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    let src = r#"data-rl-src="/pick?pick=work_order.customeraddress&#38;filter%5Boperator%5D=1""#;
    assert!(
        html.contains(src),
        "four of KLM's, past three: the picker, with the filter: {html}"
    );
    assert!(
        html.contains("4 address rows"),
        "the note counts the matching rows: {html}"
    );

    let rows = |html: &str| -> Vec<i32> {
        (1..=7)
            .filter(|id| html.contains(&format!(r#"id="pick-{id}""#)))
            .collect()
    };
    let picker = Picker::new(&e).per_page(3);
    let first = q("pick=work_order.customeraddress&filter[operator]=1");
    let page = picker.render_for(&h(), &first).await.unwrap();
    assert_eq!(rows(&page), [1, 2, 4], "the first page of KLM's: {page}");
    assert!(
        page.contains("filter%5Boperator%5D=1&#38;page=2"),
        "the pager keeps the filter: {page}"
    );
    let second = q("pick=work_order.customeraddress&filter[operator]=1&page=2");
    let page = picker.render_for(&h(), &second).await.unwrap();
    assert_eq!(rows(&page), [6], "{page}");
    // Searching stays inside it: "Ruzyne" is 3 and 5, both CSA's.
    let search = q("pick=work_order.customeraddress&filter[operator]=1&q=Ruzyne");
    let found = picker.render_for(&h(), &search).await.unwrap();
    assert_eq!(rows(&found), Vec::<i32>::new(), "{found}");
    assert!(
        found.contains(r#"<input type="hidden" name="filter[operator]" value="1">"#),
        "the search form keeps the filter: {found}"
    );
    // Control: the same relation's picker, unfiltered.
    let all = picker
        .render_for(&h(), &q("pick=work_order.customeraddress&q=Ruzyne"))
        .await
        .unwrap();
    assert_eq!(rows(&all), [3, 5], "{all}");
}

#[tokio::test]
async fn a_narrowed_field_offers_no_new_row() {
    let (e, _db) = fixture(true).await;
    let plus = "/pick?pick=work_order.customeraddress&#38;new=1";
    let html = Form::new(&e, "work_order")
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert!(html.contains(plus), "control: unnarrowed, + New: {html}");
    let small = Form::new(&e, "work_order").choices("customeraddress", [("operator", 2)]);
    let html = small.render_for(&h(), &ViewState::default()).await.unwrap();
    assert!(
        html.contains(r#"<select class="form-select" id="f-customeraddress""#),
        "{html}"
    );
    assert!(!html.contains(plus), "a select: {html}");
    let html = form(&e)
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert!(
        html.contains("rl-picked") && !html.contains(plus),
        "the picker: {html}"
    );
}

#[tokio::test]
async fn choices_must_name_a_relation_the_form_shows_and_filters_its_target_has() {
    let (e, _db) = fixture(false).await;
    let none: [(&str, &str); 0] = [];
    for (form, why) in [
        (
            Form::new(&e, "work_order").choices("title", [("kind", "x")]),
            "a field",
        ),
        (
            Form::new(&e, "work_order").choices("nothing", KLM),
            "no such relation",
        ),
        (
            Form::new(&e, "work_order")
                .fields(["title"])
                .choices("customeraddress", KLM),
            "not shown",
        ),
        (
            Form::new(&e, "work_order").choices("customeraddress", none),
            "no filter",
        ),
        (
            Form::new(&e, "work_order").choices("customeraddress", [("owner", 1)]),
            "no such filter",
        ),
    ] {
        let r = form.render_for(&h(), &ViewState::default()).await;
        assert!(
            matches!(&r, Err(Error::BadRequest(m)) if m.contains("choices")),
            "{why}: {r:?}"
        );
    }
}

#[tokio::test]
async fn a_table_filters_by_a_to_many_relation_and_refuses_to_pin_one() {
    let (e, _db) = fixture(false).await;
    filters_by_to_many(&e).await;
}

/// The subqueries on PostgreSQL too, when `RL_TEST_POSTGRES_URL` names a database (see
/// `refusal_tests` for a container to run).
#[tokio::test]
async fn a_table_filters_by_a_to_many_relation_on_postgres() {
    let Ok(url) = std::env::var("RL_TEST_POSTGRES_URL") else {
        eprintln!("skipped: set RL_TEST_POSTGRES_URL to run the relation filters on PostgreSQL");
        return;
    };
    let db = Database::connect(url).await.unwrap();
    let drop =
        "DROP TABLE IF EXISTS work_order_tag, work_order, tag, operator_address, address, operator";
    db.execute_unprepared(drop).await.unwrap();
    let (e, db) = fixture_on(db, false).await;
    filters_by_to_many(&e).await;
    let html = form(&e)
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert!(
        [1, 2, 4, 6].iter().all(|id| html.contains(&option(*id))),
        "{html}"
    );
    assert!(!html.contains(&option(3)), "{html}");
    db.execute_unprepared(drop).await.unwrap();
}

async fn filters_by_to_many(e: &Engine) {
    let rows = |html: &str| -> Vec<i32> {
        (1..=7)
            .filter(|id| html.contains(&format!(r#"id="row-{id}""#)))
            .collect()
    };
    let table = Table::new(e, "address");
    // N:M: the addresses linked to KLM; with no value, the addresses linked to nobody.
    let html = table
        .render_for(&h(), &q("filter[operator]=1"))
        .await
        .unwrap();
    assert_eq!(rows(&html), [1, 2, 4, 6], "{html}");
    let html = table
        .render_for(&h(), &q("filter[operator]="))
        .await
        .unwrap();
    assert_eq!(rows(&html), [7], "{html}");
    // The other side of a to-one: the address work order 1 prints.
    let html = table
        .render_for(&h(), &q("filter[workorder]=1"))
        .await
        .unwrap();
    assert_eq!(rows(&html), [5], "{html}");
    // A declared control works the same, and its chip names the operator.
    let declared = Table::new(e, "address").filter("operator");
    let html = declared
        .render_for(&h(), &q("filter[operator]=2"))
        .await
        .unwrap();
    assert_eq!(rows(&html), [3, 5], "{html}");
    assert!(html.contains("CSA"), "{html}");

    // A pin is written into each save: a to-many can't be one.
    let pinned = Table::new(e, "address").fixed_filter("operator", "1");
    let r = pinned.render_for(&h(), &ViewState::default()).await;
    assert!(
        matches!(&r, Err(Error::BadRequest(m)) if m.contains("cannot pin")),
        "{r:?}"
    );
    let set = Table::new(e, "address").fixed_in("operator", ["1"]);
    let r = set.render_for(&h(), &ViewState::default()).await;
    assert!(matches!(&r, Err(Error::BadRequest(_))), "{r:?}");
}
