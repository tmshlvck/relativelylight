# Upgrading from 0.5 to 0.6

Not released yet: this lists the upgrade steps for what is under **Unreleased** in
[CHANGELOG.md](../CHANGELOG.md).

## 1. A `NUMERIC` column is an exact decimal

A `ColumnType::Decimal` / `Money` column (`NUMERIC`, `DECIMAL`) is no longer a `LogicalType::Float`.
It is the new `LogicalType::Decimal`, carried as text and bound as a `rust_decimal::Decimal`
([CRUD.md → Money](CRUD.md#money)). On 0.5 such a column could be written only when its field was
an `f64`: a `Decimal` field's write failed. An app that left money fields out of its forms for that
reason can put them back.

**What can break:**

- **A `match` on `LogicalType`** is a compile error: the type gained a variant and is now
  `#[non_exhaustive]`. Add an arm for `Decimal` if you treat it apart, and a wildcard `_` arm.
- **Code that read a decimal column's value as a number** silently gets `None`, because the value
  is now a JSON string (`"12.50"`). This covers `as_f64()` in a `validate` closure, a
  `format_cell` / `format_view` or an `on_read` / `on_write`. Read the text instead:

  ```rust
  use relativelylight::crud::parse_decimal;
  invoice.field("discount").validate = Some(Box::new(|v| {
      match v.as_str().and_then(parse_decimal) {
          Some(d) if d.is_sign_negative() => Err("can't be negative".into()),
          _ => Ok(()),   // NULL passes; a non-number was already refused
      }
  }));
  ```

  `validate_str` works on a decimal column as it is, since the value is a string.
- **An `f64` field on a `Decimal` column** is refused with `invalid value`, not rounded. Make the
  field a `rust_decimal::Decimal` (`sea_orm::prelude::Decimal`). On PostgreSQL such a field could
  not be read anyway.
- **Typed input that used to pass**: `1e3`, `1,5` and a value with more decimal places than the
  column's scale are field errors now. The scale one was rounded by PostgreSQL before. A CSV
  produced by a spreadsheet with a decimal comma needs its numbers written with a point.
