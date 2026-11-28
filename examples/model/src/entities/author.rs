use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, serde::Serialize, serde::Deserialize)]
#[sea_orm(table_name = "author")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,
    pub name: String,
    pub country: String,
    /// Nullable, so the `email` / `url` form widgets have something optional to demonstrate.
    pub email: Option<String>,
    pub homepage: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(has_many = "super::post::Entity")]
    Post,
}

impl Related<super::post::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Post.def()
    }
}

// N:M: author <-> publisher via author_publisher
impl Related<super::publisher::Entity> for Entity {
    fn to() -> RelationDef {
        super::author_publisher::Relation::Publisher.def()
    }

    fn via() -> Option<RelationDef> {
        Some(super::author_publisher::Relation::Author.def().rev())
    }
}

impl ActiveModelBehavior for ActiveModel {}
