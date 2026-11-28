use sea_orm::entity::prelude::*;

/// A publishing house. An author works with some of them (`author_publisher`, N:M), and a post is
/// published by one (`post.publisher_id`) — which must be one its author works with.
#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, serde::Serialize, serde::Deserialize)]
#[sea_orm(table_name = "publisher")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,
    pub name: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

// N:M: publisher <-> author via author_publisher
impl Related<super::author::Entity> for Entity {
    fn to() -> RelationDef {
        super::author_publisher::Relation::Author.def()
    }

    fn via() -> Option<RelationDef> {
        Some(super::author_publisher::Relation::Publisher.def().rev())
    }
}

impl ActiveModelBehavior for ActiveModel {}
