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

## 2. A database refusal is a `Conflict`, and a form shows it

A write the database refuses — a unique, foreign-key or check constraint, or a trigger raising one
of those — is shown in the form now ([CRUD.md → When the database refuses a
write](CRUD.md#when-the-database-refuses-a-write)).

**What can break:**

- **`Error::Conflict` carries a `Conflict`, not a `String`.** A `match` arm `Error::Conflict(msg)`
  is a type error; the database's message is `c.db_message`:

  ```rust
  Err(Error::Conflict(c)) => tracing::info!(constraint = ?c.constraint, "{}", c.db_message),
  ```

  It is boxed (`Error::Conflict(Box<Conflict>)`); its fields read through the box as above. An
  out-of-crate `Accessor` returns one as `Err(Conflict::new(ConflictKind::Unique, message).into())`.
- **`Form::submit`, `Table::submit`, `Admin::submit` and `Picker::submit` no longer return
  `Err(Error::Conflict)`** for a refused create or update. They return `Ok(Outcome::Invalid(state))`,
  which a handler written as the docs show already re-renders with a `422`. A handler that caught
  the `409` to show a page of its own can drop that arm, and give the words with
  `MetaModel::constraint_message` instead.
- **A `CHECK` violation is `Error::Conflict` (`409`)**, where it was `Error::Backend` (`500`).
- **The database's message is not shown in the form**: a trigger whose `RAISE` text was meant for
  people gets the default ("refused by the database") until its constraint has words:

  ```rust
  work_order.constraint_message("work_order_customer_address", "The address must be one of the airline's own.");
  ```

## 3. A label of several columns is their joined text

`label_columns(cols, sep)` with more than one column is now one SQL expression: each column's text,
`COALESCE(CAST(col AS TEXT), '')`, joined by `sep`. That is what [`label_sql`](CRUD.md#row-labels)
would write for it. A one-column `label_column` is unchanged, and so is a `row_label` closure.

**What can change:**

- **The order of a relation sorted by it** (`?sort=author`). It follows the joined text, where it
  followed the first column, then the second. For names (`["first_name", "last_name"], " "`) the
  order is the same, unless the database's collation ignores spaces (PostgreSQL with most non-`C`
  locales), where `Jan Novak` and `Jana Adams` can swap. A row with no target is still last.
- **The text shown for a non-text column.** It is the database's text for the column, not the
  crate's. They agree for text, integers and dates. A boolean, float or UUID column in a label can
  read differently: SQLite casts `true` as `1`.

Nothing changes in the code. If a label of several non-text columns should read differently,
write it as `label_sql` and format each column there:

```rust
// 0.5: label_columns(["code", "active"], " ")  →  "A12 true"
item.label_sql("{self}.code || CASE WHEN {self}.active THEN '' ELSE ' (inactive)' END");
```

## 4. New: labels from other tables, and `Crud::check`

Nothing to change for this one, but it is what 0.6 offers where an app worked around labels before:

- **A label that needs another table**, for example a licence named by its holder, used to be a
  `row_label` closure, which couldn't be sorted or searched, or a column the app kept in sync. It is
  now `label_sql`, and the closure or the synced column can go:

  ```rust
  license.label_sql(
      "{self}.number || coalesce(' (' || (SELECT p.first_name || ' ' || p.last_name \
                                          FROM person p WHERE p.id = {self}.person_id) || ')', '')",
  );
  ```

- **Call `crud.check().await?`** after registering and before `into_engine()`. It runs every label
  once, so a broken `label_sql` (a renamed column) stops the startup with the model's name. Without
  it, the first page reading that label fails with a backend error.
