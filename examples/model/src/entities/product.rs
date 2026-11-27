//! A price list, for the **money** demo: an exact decimal price and an exact quantity.
//!
//! A `NUMERIC` column is a `rust_decimal::Decimal` field (SeaORM's `with-rust_decimal`), and
//! relativelylight carries it as text from the form to the database and back — never through an
//! `f64`, so `0.10` is ten cents, not 0.1000000000000000055 (docs/CRUD.md → Money).

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, serde::Serialize, serde::Deserialize)]
#[sea_orm(table_name = "product")]
pub struct Model {
    #[sea_orm(primary_key)]
    pub id: i32,
    pub name: String,
    /// Money: `NUMERIC(10, 2)`. The column's scale is enforced on write — `1.234` is refused with
    /// "at most 2 decimal places" rather than rounded to `1.23`.
    #[sea_orm(column_type = "Decimal(Some((10, 2)))")]
    pub price: Decimal,
    /// A quantity sold by weight: an unconstrained `NUMERIC`, any number of decimal places.
    pub weight_kg: Option<Decimal>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
