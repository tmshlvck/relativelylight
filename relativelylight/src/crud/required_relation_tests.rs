//! A to-one over a NOT NULL foreign key is marked required in the form — the `*` and no blank choice,
//! in the `<select>` and in the picker — by the same rule the save refuses a missing one by. The
//! control is a to-one over a nullable foreign key on the same model, which keeps both.
//!
//! The fixture: a `job` belongs to a `site` (`site_id NOT NULL`) and maybe to a `crew`
//! (`crew_id` nullable).

use crate::authz::Open;
use crate::crud::{Column, Crud, Engine, Form, MetaModel, Outcome, ViewState};
use http::HeaderMap;
use sea_orm::{ConnectionTrait, Database};
use std::net::{IpAddr, Ipv4Addr};

const IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

mod site {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "site")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub name: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}
    impl ActiveModelBehavior for ActiveModel {}
}

mod crew {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "crew")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub name: String,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}
    impl ActiveModelBehavior for ActiveModel {}
}

mod job {
    use sea_orm::entity::prelude::*;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, PartialEq, DeriveEntityModel, Serialize, Deserialize)]
    #[sea_orm(table_name = "job")]
    pub struct Model {
        #[sea_orm(primary_key)]
        pub id: i32,
        pub title: String,
        pub site_id: i32,
        pub crew_id: Option<i32>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {
        #[sea_orm(
            belongs_to = "super::site::Entity",
            from = "Column::SiteId",
            to = "super::site::Column::Id"
        )]
        Site,
        #[sea_orm(
            belongs_to = "super::crew::Entity",
            from = "Column::CrewId",
            to = "super::crew::Column::Id"
        )]
        Crew,
    }

    impl Related<super::site::Entity> for Entity {
        fn to() -> RelationDef {
            Relation::Site.def()
        }
    }
    impl Related<super::crew::Entity> for Entity {
        fn to() -> RelationDef {
            Relation::Crew.def()
        }
    }
    impl ActiveModelBehavior for ActiveModel {}
}

#[derive(Default)]
struct Setup {
    /// `job.site` marked read-only.
    site_read_only: bool,
    /// A picker route and this threshold, so a relation over more rows opens the picker.
    picker_threshold: Option<u64>,
}

async fn fixture(setup: Setup) -> Engine {
    let db = Database::connect("sqlite::memory:").await.unwrap();
    for stmt in [
        "CREATE TABLE site (id INTEGER PRIMARY KEY, name TEXT NOT NULL)",
        "CREATE TABLE crew (id INTEGER PRIMARY KEY, name TEXT NOT NULL)",
        "CREATE TABLE job (id INTEGER PRIMARY KEY, title TEXT NOT NULL, \
           site_id INTEGER NOT NULL REFERENCES site(id), crew_id INTEGER REFERENCES crew(id))",
        "INSERT INTO site (id, name) VALUES (1, 'Hangar 1'), (2, 'Hangar 2')",
        "INSERT INTO crew (id, name) VALUES (1, 'Night'), (2, 'Day')",
        "INSERT INTO job (id, title, site_id, crew_id) VALUES (1, 'Wheel change', 1, 1)",
    ] {
        db.execute_unprepared(stmt).await.unwrap();
    }
    let mut crud = Crud::new(db.clone());
    crud.register(MetaModel::new(site::Entity), Open);
    crud.register(MetaModel::new(crew::Entity), Open);
    let mut job = MetaModel::new(job::Entity);
    if setup.site_read_only {
        job.relation("site").read_only = true;
    }
    crud.register(job, Open);
    let mut engine = crud.into_engine();
    if let Some(n) = setup.picker_threshold {
        engine.picker_path("/pick").picker_threshold(n);
    }
    engine
}

async fn form(form: Form<'_>) -> String {
    form.render_for(&HeaderMap::new(), &ViewState::default())
        .await
        .expect("renders")
}

/// The one field `name` of a rendered form: from its label to the next field's.
fn field<'h>(html: &'h str, name: &str) -> &'h str {
    let start = html
        .find(&format!(r#"for="f-{name}""#))
        .unwrap_or_else(|| panic!("no field {name}"));
    let rest = &html[start..];
    &rest[..rest.find(r#"<div class="mb-3">"#).unwrap_or(rest.len())]
}

const STAR: &str = r#"title="Required">*</span>"#;
const BLANK: &str = r#"<option value="">"#;

fn published_required(e: &Engine, relation: &str) -> bool {
    let cols = e.columns("job").unwrap();
    match cols.iter().find(|c| c.name() == relation) {
        Some(Column::Relation { required, .. }) => *required,
        other => panic!("{relation} is not a relation: {other:?}"),
    }
}

#[tokio::test]
async fn a_not_null_to_one_is_published_required_and_a_nullable_one_is_not() {
    let e = fixture(Setup::default()).await;
    assert!(published_required(&e, "site"));
    assert!(!published_required(&e, "crew"));
}

#[tokio::test]
async fn the_create_form_marks_a_required_relation_and_offers_it_no_blank() {
    let e = fixture(Setup::default()).await;
    let html = form(Form::new(&e, "job")).await;
    let (site, crew) = (field(&html, "site"), field(&html, "crew"));
    assert!(site.contains(STAR), "{site}");
    assert!(!site.contains(BLANK), "{site}");
    assert!(
        site.contains(r#"<option value="1">"#),
        "the targets are still offered: {site}"
    );
    // The control: a nullable foreign key keeps its blank and has no star.
    assert!(!crew.contains(STAR), "{crew}");
    assert!(crew.contains(BLANK), "{crew}");
}

#[tokio::test]
async fn the_edit_form_offers_a_required_relation_no_blank_either() {
    let e = fixture(Setup::default()).await;
    let html = form(Form::new(&e, "job").edit("1")).await;
    let (site, crew) = (field(&html, "site"), field(&html, "crew"));
    assert!(site.contains(STAR) && !site.contains(BLANK), "{site}");
    assert!(
        site.contains(r#"<option value="1" selected>"#),
        "the row's value is chosen: {site}"
    );
    assert!(!crew.contains(STAR) && crew.contains(BLANK), "{crew}");
}

#[tokio::test]
async fn the_form_and_the_save_agree() {
    let e = fixture(Setup::default()).await;
    let f = Form::new(&e, "job");
    let (h, state) = (HeaderMap::new(), ViewState::default());
    let submit = |body: &'static str| f.submit(&h, IP, body.as_bytes(), &state);
    // The marked one is refused when missing…
    match submit("_op=create&title=Brakes&crew=").await {
        Ok(Outcome::Invalid(state)) => assert_eq!(state.field_error("site"), Some("required")),
        other => panic!("not refused: {:?}", other.map(|_| ())),
    }
    // …and the unmarked one is not.
    match submit("_op=create&title=Brakes&site=2&crew=").await {
        Ok(Outcome::Done(_)) => {}
        Ok(Outcome::Invalid(state)) => panic!("refused: {:?}", state.row_errors()),
        Err(err) => panic!("failed: {err}"),
    }
}

#[tokio::test]
async fn a_read_only_relation_is_not_required() {
    let e = fixture(Setup {
        site_read_only: true,
        ..Setup::default()
    })
    .await;
    assert!(
        !published_required(&e, "site"),
        "it can't be required of a caller who can't write it"
    );
    let html = form(Form::new(&e, "job")).await;
    assert!(
        !html.contains(r#"for="f-site""#),
        "and it isn't in the form"
    );
}

#[tokio::test]
async fn the_picker_input_of_a_required_relation_is_marked_and_cannot_be_cleared() {
    // Two rows each, over a threshold of one: both relations open the picker.
    let e = fixture(Setup {
        picker_threshold: Some(1),
        ..Setup::default()
    })
    .await;
    let html = form(Form::new(&e, "job")).await;
    let (site, crew) = (field(&html, "site"), field(&html, "crew"));
    assert!(
        site.contains("rl-picked") && crew.contains("rl-picked"),
        "both are pickers: {html}"
    );
    assert!(site.contains(STAR), "{site}");
    assert!(
        site.contains(r#"data-rl-required="true""#),
        "the dialog offers no clearing: {site}"
    );
    // Nothing is chosen yet, and nothing is posted as if it were: no empty hidden input.
    assert!(
        !site.contains(r#"type="hidden" name="site" value="""#),
        "{site}"
    );
    assert!(!crew.contains(STAR), "{crew}");
    assert!(crew.contains(r#"data-rl-required="false""#), "{crew}");
}
