//! A model's default order (`MetaModel::default_sort`) over a real database: a relation's options,
//! a narrowed relation's kept rows, the picker, a table, a filter's menu and `Engine::list` all
//! come in it; a table's own `sort` and the URL's come first; the primary key still breaks ties;
//! a column it can't order by is refused when the model is registered (or, for a relation whose
//! target has no label as SQL, by `Crud::check`). Each test has its control: the same fixture with
//! no default lists in primary-key order, as before.
//!
//! The fixture is CLIMB's: the tick boxes of a printed work order, whose `position` says their
//! order on the form and disagrees with their ids.

use crate::authz::Open;
use crate::crud::{Crud, Engine, Form, ListQuery, MetaModel, Picker, Table, ViewState};
use http::HeaderMap;
use sea_orm::{ConnectionTrait, Database};

mod crew {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "crew")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub callsign: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(has_many = "super::work_type::Entity")]
        WorkType,
    }

    impl Related<super::work_type::Entity> for Entity {
        fn to() -> RelationDef {
            Relation::WorkType.def()
        }
    }
    impl ActiveModelBehavior for ActiveModel {}
}

mod work_type {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "work_type")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub name: String,
        pub kind: String,
        pub position: i32,
        pub secret: String,
        pub crew_id: Option<i32>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(
            belongs_to = "super::crew::Entity",
            from = "Column::CrewId",
            to = "super::crew::Column::Id"
        )]
        Crew,
    }

    impl Related<super::crew::Entity> for Entity {
        fn to() -> RelationDef {
            Relation::Crew.def()
        }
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
        pub title: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl Related<super::work_type::Entity> for Entity {
        fn to() -> RelationDef {
            super::work_order_type::Relation::WorkType.def()
        }
        fn via() -> Option<RelationDef> {
            Some(super::work_order_type::Relation::WorkOrder.def().rev())
        }
    }
    impl ActiveModelBehavior for ActiveModel {}
}

mod work_order_type {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "work_order_type")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        pub work_order_id: i32,
        #[sea_orm(primary_key, auto_increment = false)]
        pub work_type_id: i32,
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
            belongs_to = "super::work_type::Entity",
            from = "Column::WorkTypeId",
            to = "super::work_type::Column::Id"
        )]
        WorkType,
    }
    impl ActiveModelBehavior for ActiveModel {}
}

/// By position the tick boxes are Lubricate (2), Clean (5, tied with 2 — the key breaks it), Test
/// (4), Inspect (1), Replace (3). By crew label (Alpha = 2, Zulu = 1): 2, 3, 5 then 1, 4.
/// Work order 1 ticks Inspect (1) and Test (4), both `check`s.
const NAMES: [&str; 6] = ["", "Inspect", "Lubricate", "Replace", "Test", "Clean"];
const BY_POSITION: [i64; 5] = [2, 5, 4, 1, 3];
const BY_KEY: [i64; 5] = [1, 2, 3, 4, 5];

/// The engine, `work_type` configured by `setup`, and `crew` knowing its label as SQL only when
/// `crew_label` (`callsign` is no conventional label column, so nothing guesses it).
async fn engine_with(
    crew_label: bool,
    setup: impl FnOnce(&mut MetaModel<work_type::Entity>),
) -> Crud {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    for stmt in [
        "CREATE TABLE crew (id INTEGER PRIMARY KEY, callsign TEXT NOT NULL)",
        "CREATE TABLE work_type (id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, \
           position INTEGER NOT NULL, secret TEXT NOT NULL, crew_id INTEGER REFERENCES crew(id))",
        "CREATE TABLE work_order (id INTEGER PRIMARY KEY, title TEXT NOT NULL)",
        "CREATE TABLE work_order_type (work_order_id INTEGER NOT NULL, work_type_id INTEGER NOT NULL, \
           PRIMARY KEY (work_order_id, work_type_id))",
        "INSERT INTO crew (id, callsign) VALUES (1, 'Zulu'), (2, 'Alpha')",
        "INSERT INTO work_type (id, name, kind, position, secret, crew_id) VALUES \
           (1, 'Inspect', 'check', 3, 'b', 1), (2, 'Lubricate', 'fix', 1, 'a', 2), \
           (3, 'Replace', 'fix', 4, 'c', 2), (4, 'Test', 'check', 2, 'd', 1), (5, 'Clean', 'fix', 1, 'e', 2)",
        "INSERT INTO work_order (id, title) VALUES (1, 'C-check')",
        "INSERT INTO work_order_type (work_order_id, work_type_id) VALUES (1, 1), (1, 4)",
    ] {
        db.execute_unprepared(stmt).await.unwrap();
    }
    let mut crud = Crud::new(db);
    let mut crew = MetaModel::new(crew::Entity);
    if crew_label {
        crew.label_column("callsign");
    }
    let mut wt = MetaModel::new(work_type::Entity);
    wt.label_column("name");
    wt.field("secret").write_only = true;
    setup(&mut wt);
    let mut wo = MetaModel::new(work_order::Entity);
    wo.relate(&wt);
    crud.register(crew, Open)
        .register(wt, Open)
        .register(wo, Open);
    crud
}

async fn engine(setup: impl FnOnce(&mut MetaModel<work_type::Entity>)) -> Engine {
    let crud = engine_with(true, setup).await;
    crud.check().await.unwrap();
    crud.into_engine()
}

fn by_position(wt: &mut MetaModel<work_type::Entity>) {
    wt.default_sort("position");
}

fn h() -> HeaderMap {
    HeaderMap::new()
}

fn q(query: &str) -> ViewState {
    ViewState::from_query(query)
}

/// The work types `html` shows, by name, in the order it shows them.
fn order(html: &str) -> Vec<i64> {
    let mut at: Vec<(usize, i64)> = (1..=5)
        .filter_map(|id| {
            html.find(&format!(">{}<", NAMES[id]))
                .map(|at| (at, id as i64))
        })
        .collect();
    at.sort_unstable();
    at.into_iter().map(|(_, id)| id).collect()
}

async fn listed(e: &Engine, q: ListQuery) -> Vec<i64> {
    let page = e.list("work_type", &q, true).await.unwrap();
    page.data.iter().map(|it| it.id.as_i64().unwrap()).collect()
}

// ---- the engine ----

#[tokio::test]
async fn an_unsorted_listing_comes_in_the_default_order_with_the_key_breaking_ties() {
    let e = engine(by_position).await;
    assert_eq!(
        listed(&e, ListQuery::default()).await,
        BY_POSITION,
        "Lubricate and Clean tie: key order"
    );
    let asked = ListQuery {
        sort: vec![("name".into(), false)],
        ..Default::default()
    };
    assert_eq!(
        listed(&e, asked).await,
        [5, 1, 2, 3, 4],
        "a sort asked for replaces it"
    );

    let control = engine(|_| {}).await;
    assert_eq!(
        listed(&control, ListQuery::default()).await,
        BY_KEY,
        "no default: key order, as before"
    );
}

#[tokio::test]
async fn a_descending_default_still_breaks_ties_ascending_on_the_key() {
    let e = engine(|wt| {
        wt.default_sort_desc("position");
    })
    .await;
    assert_eq!(listed(&e, ListQuery::default()).await, [3, 1, 4, 2, 5]);
}

#[tokio::test]
async fn a_default_by_a_to_one_relation_orders_by_its_label() {
    let e = engine(|wt| {
        wt.default_sort("crew").default_sort("position");
    })
    .await;
    // Alpha's (2, 5, 3 by position), then Zulu's (4, 1).
    assert_eq!(listed(&e, ListQuery::default()).await, [2, 5, 3, 4, 1]);
}

// ---- a relation's options ----

#[tokio::test]
async fn a_relation_offers_its_options_in_the_targets_default_order() {
    let e = engine(by_position).await;
    let html = Form::new(&e, "work_order")
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert!(
        html.contains("multiple"),
        "control: the N:M is a multi-select: {html}"
    );
    assert_eq!(order(&html), BY_POSITION, "{html}");

    let control = engine(|_| {}).await;
    let html = Form::new(&control, "work_order")
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert_eq!(order(&html), BY_KEY, "no default: key order: {html}");
}

#[tokio::test]
async fn narrowed_choices_and_the_chosen_rows_outside_them_follow_the_default_order() {
    let e = engine(by_position).await;
    let html = Form::new(&e, "work_order")
        .edit("1")
        .choices("work_type", [("kind", "fix")])
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    // The `fix`es by position, then the chosen `check`s, kept — Test (position 2) before Inspect (3).
    let shown: Vec<i64> = order(&html.replace(" (not one of the choices)", ""));
    assert_eq!(shown, [2, 5, 3, 4, 1], "{html}");

    let control = engine(|_| {}).await;
    let html = Form::new(&control, "work_order")
        .edit("1")
        .choices("work_type", [("kind", "fix")])
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert_eq!(
        order(&html.replace(" (not one of the choices)", "")),
        [2, 3, 5, 1, 4],
        "{html}"
    );
}

// ---- the picker ----

#[tokio::test]
async fn the_picker_lists_in_the_default_order_until_the_url_sorts() {
    let mut e = engine(by_position).await;
    e.picker_path("/pick");
    let picker = Picker::new(&e);
    let html = picker
        .render_for(&h(), &q("pick=work_order.work_type"))
        .await
        .unwrap();
    assert_eq!(order(&html), BY_POSITION, "{html}");
    let html = picker
        .render_for(&h(), &q("pick=work_order.work_type&sort=name"))
        .await
        .unwrap();
    assert_eq!(order(&html), [5, 1, 2, 3, 4], "the URL's sort wins: {html}");
}

// ---- a table ----

#[tokio::test]
async fn a_table_falls_back_to_the_default_after_the_url_and_its_own_sort() {
    let e = engine(by_position).await;
    let html = Table::new(&e, "work_type")
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert_eq!(order(&html), BY_POSITION, "{html}");
    assert!(
        html.contains(r#"aria-sort="ascending""#),
        "the header says what orders it: {html}"
    );

    let own = Table::new(&e, "work_type").sort_desc("name");
    let html = own.render_for(&h(), &ViewState::default()).await.unwrap();
    assert_eq!(
        order(&html),
        [4, 3, 2, 1, 5],
        "the table's own sort wins: {html}"
    );
    let html = own.render_for(&h(), &q("sort=name")).await.unwrap();
    assert_eq!(
        order(&html),
        [5, 1, 2, 3, 4],
        "and the URL's over both: {html}"
    );

    let html = Table::new(&e, "work_type")
        .render_for(&h(), &q("sort=name"))
        .await
        .unwrap();
    assert_eq!(order(&html), [5, 1, 2, 3, 4], "{html}");

    let control = engine(|_| {}).await;
    let html = Table::new(&control, "work_type")
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert_eq!(order(&html), BY_KEY, "no default: key order: {html}");
    assert!(
        !html.contains(r#"aria-sort="ascending""#),
        "and no header claims one: {html}"
    );
}

#[tokio::test]
async fn a_tables_links_leave_the_default_out_and_its_export_follows_it() {
    let e = engine(by_position).await;
    let html = Table::new(&e, "work_type")
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert!(
        html.contains(r#"href="?sort=position%3Adesc""#),
        "its header turns it around: {html}"
    );
    assert!(
        !html.contains(r#"href="?sort=position""#),
        "and no link spells out the default: {html}"
    );
    let csv = Table::new(&e, "work_type")
        .csv(&h(), &ViewState::default())
        .await
        .unwrap();
    let ids: Vec<i64> = csv
        .lines()
        .skip(1)
        .map(|l| l.split(',').next().unwrap().parse().unwrap())
        .collect();
    assert_eq!(ids, BY_POSITION, "{csv}");
}

#[tokio::test]
async fn a_filters_menu_of_the_entity_follows_its_default() {
    // The work order table filtered by its work types: the menu lists them.
    let e = engine(by_position).await;
    let html = Table::new(&e, "work_order")
        .filter("work_type")
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap();
    assert_eq!(order(&html), BY_POSITION, "{html}");
}

// ---- refused when registered ----

#[tokio::test]
#[should_panic(expected = "work_type: default_sort: no field or relation 'nope'")]
async fn an_unknown_column_is_refused_when_registered() {
    engine_with(true, |wt| {
        wt.default_sort("nope");
    })
    .await;
}

#[tokio::test]
#[should_panic(expected = "work_type: default_sort: 'secret' is write-only")]
async fn a_write_only_column_is_refused_when_registered() {
    engine_with(true, |wt| {
        wt.default_sort("secret");
    })
    .await;
}

#[tokio::test]
#[should_panic(expected = "work_type: default_sort: no field or relation 'crew_id'")]
async fn the_foreign_key_behind_a_relation_is_refused_for_the_relation_name() {
    engine_with(true, |wt| {
        wt.default_sort("crew_id");
    })
    .await;
}

#[tokio::test]
async fn a_relation_whose_target_has_no_label_column_is_refused_by_check() {
    let crud = engine_with(false, |wt| {
        wt.default_sort("crew");
    })
    .await;
    let err = crud.check().await.unwrap_err().to_string();
    assert!(
        err.contains("work_type: default_sort: cannot sort by 'crew'"),
        "{err}"
    );
    let e = crud.into_engine();
    let err = Table::new(&e, "work_type")
        .render_for(&h(), &ViewState::default())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("'crew'"),
        "and the table names it too: {err}"
    );

    // Control: with the label, both pass.
    let crud = engine_with(true, |wt| {
        wt.default_sort("crew");
    })
    .await;
    crud.check().await.unwrap();
}
