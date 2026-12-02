# Upgrading from 0.5 to 0.6

Released as **0.6.0** on 2026-12-02. [CHANGELOG.md](../CHANGELOG.md) has the full list of changes.
Upgrading from an older release, go through 0.5 first with the guides in that release's tag
([0.5](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md), [0.4](https://github.com/tmshlvck/relativelylight/blob/v0.4.3/docs/MIGRATION-0.4.md)).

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
  invoice.field("discount").validate(|v| {
      match v.as_str().and_then(parse_decimal) {
          Some(d) if d.is_sign_negative() => Err("can't be negative".into()),
          _ => Ok(()),   // NULL passes; a non-number was already refused
      }
  });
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

## 3. `label_columns` is gone: write the label as `label_sql`

`MetaModel::label_columns(cols, sep)` is removed. A label of several columns is now an SQL
expression ([`label_sql`](CRUD.md#row-labels)), the same one that labels a row from other tables.
`label_column(col)` for one column stays, unchanged. The `row_label` closure is gone too (§5).

**The upgrade** is one line per model, joining the columns with `||` and `{self}` for the table:

```rust
// 0.5
person.label_columns(["first_name", "last_name"], " ");
aircraft.label_columns(["manufacturer", "type"], ": ");
// 0.6
person.label_sql("{self}.first_name || ' ' || {self}.last_name");
aircraft.label_sql("{self}.manufacturer || ': ' || {self}.type");
```

- **A nullable column** makes the whole label NULL (blank) when it is NULL, since `NULL || 'x'` is
  NULL. `label_columns` showed the rest. Wrap it: `coalesce({self}.suffix, '')`, or leave out its
  separator with it: `{self}.street || coalesce(', ' || {self}.city, '')`.
- **A non-text column** joins as the database prints it: a number or a date as `label_columns`
  showed it, on SQLite and PostgreSQL alike. A boolean is `true` on PostgreSQL and `1` on SQLite,
  so spell it out: `CASE WHEN {self}.active THEN '' ELSE ' (inactive)' END`.
- **A column named by a reserved word** is quoted: `{self}."order"` (SQLite refuses `{self}.order`).
  Quoting any column is always safe.
- **The sort order** of a relation pointing here follows the label's text, where it followed the
  first column, then the second. For names the order is the same, unless the database's collation
  ignores spaces (PostgreSQL with most non-`C` locales), where `Jan Novak` and `Jana Adams` can
  swap. A row with no target is still last.
- **A misspelt column** was a panic at registration. In SQL it is found by `crud.check().await?`
  (below) or, without it, by the first page that shows the label.

## 4. A gate is handed a `Caller`, not the headers

`Authz::authorize` takes the request as an `authz::Caller` in place of `&HeaderMap`. One `Caller`
is shared by every gate a render or a write consults, so the caller's session is looked up once per
render and each gate is asked once per operation, where a page used to resolve it for every control,
relation and link ([AUTH.md §6](AUTH.md#6-authz--the-gate)).

**What can break:** a gate of your own. Take a `Caller`, read the headers from it, and resolve the
identity with `identify_caller`, which shares the answer with the other gates:

```rust
// 0.5
async fn authorize(&self, op: Operation, headers: &HeaderMap) -> Decision {
    match self.auth.identify(headers).await { /* … */ }
}
// 0.6
async fn authorize(&self, op: Operation, caller: &Caller<'_>) -> Decision {
    match self.auth.identify_caller(caller).await { /* … */ }
}
```

A test calling a gate directly passes `&Caller::new(&headers)`. `Engine::decide` / `permits` and
every `render_for` / `submit` still take the headers.

## 5. The `row_label` closure is gone

`MetaModel::row_label` (and the `crud::RowLabel` type) is removed: a label is `label_column` or
`label_sql`, both of which the database sorts and searches by ([CRUD.md → Row
labels](CRUD.md#row-labels)). A closure that read one column was probed for it at registration; one
that did more labelled rows that nothing could sort or search.

```rust
// 0.5
author.row_label = Box::new(|r| r["name"].as_str().unwrap_or_default().into());
author.row_label = Box::new(|r| format!("{} <{}>", r["name"], r["email"]));
// 0.6
author.label_column("name");
author.label_sql("{self}.name || ' <' || {self}.email || '>'");
```

A closure that only repeated the default (`name`, else `title`, `username`, `bio`, `label`) can just
go.

## 6. `MetaField` and `MetaRelation`: one way in for each setting

Plain settings (`read_only`, `hidden`, `label`, `options`, `required`, …) stay fields. Everything
else is set through its method, and what introspection read from the entity is read-only
([CRUD.md → `MetaField`](CRUD.md#metafield)):

| 0.5 | 0.6 |
|---|---|
| `f.validate = Some(Box::new(c))` | `f.validate(c)` |
| `f.on_write = Some(Box::new(c))` / `f.on_read = …` | `f.on_write(c)` / `f.on_read(c)` |
| `f.format_cell = Some(…)` / `f.format_view = …` | `f.format_cell(c)` / `f.format_view(c)` |
| `f.validate = Some(validate::field::str_field(p))` / `int_field(p)` | `f.validate_str(p)` / `f.validate_int(p)` |
| `f.on_write = Some(validate::field::str_transform(n))` | `f.on_write_str(n)` |
| `model.validate_row = Some(Box::new(c))` | `model.validate_row(c)` |
| `f.option_labels = vec![…]` | `f.option_labels([…])` |
| `f.display = Some(FieldDisplay::Textarea { rows: 8 })` | `f.textarea(8)` (and `datetime()`, `radio()`, `range(…)`, `email()`, `url()`) |
| `r.links = Some(true)` / `r.create = …` / `r.picker_threshold = …` | `r.picker_view(true)` / `r.picker_create(…)` / `r.picker_threshold(…)` (renamed, see below) |
| reading `f.name`, `f.logical_type`, `f.is_pk`, `f.nullable` | `f.name()`, `f.logical_type()`, `f.is_pk()`, `f.nullable()` |
| reading `r.name`, `r.target`, `r.cardinality` | `r.name()`, `r.target()`, `r.cardinality()` |

The `validate::field` module is gone with it, and so are the hook type aliases (`crud::Validator`,
`WriteTransform`, `ReadTransform`, `RowValidator`), which only named the fields' types.

`MetaField::is_fk` is gone (it was never read; an FK column is `hidden` by default), and so are
`MetaRelation::owns_fk` / `fk_column` from the public surface. Writing any of these facts used to
compile and then break the engine silently.

A relation's picker switches take the names they have on the `Engine` and the `MetaModel`:
`MetaRelation::links(b)` is `picker_view(b)` and `MetaRelation::create(b)` is `picker_create(b)`,
and so are the fields of `Column::Relation`.

## 7. `Admin` lists a `Table`

`Admin::entity(slug)` and `Admin::entity_with(slug, |t| …)` are one method, `Admin::table`, which
takes the `Table` itself, so the panel is configured with `Table`'s own builder and nothing wraps it.
`Admin::entities()` (every registered model) stays.

```rust
// 0.5
Admin::new(&engine).entity_with("post", |t| t.per_page(10)).entity("tag")
// 0.6
Admin::new(&engine).table(Table::new(&engine, "post").per_page(10)).table(Table::new(&engine, "tag"))
```

## 8. `Auth::admin_group` is gone: name the managers

`Auth::admin_group(name)` only set the default of `profile_managers`, and `admin_group_name()`
read it back; nothing else used them (`make_admin` and `reset_admin_access` take their group as an
argument). `profile_managers` now defaults to `["admin"]` itself.

```rust
// 0.5
Auth::new(db, lockout).admin_group("superadmin")
// 0.6
Auth::new(db, lockout).profile_managers(["superadmin"])
```

An app on the default `"admin"` drops the call.

## 9. `Lockout` is configured by its builders; `IpLockout` takes an address

`Lockout`'s fields are private: `accounts(after, secs)`, `addresses(after, secs)` and
`whitelist(nets)` set them, and they were already the documented way.

```rust
// 0.5
let mut lockout = Lockout::default();
lockout.ip_after = 50;
lockout.ip_whitelist = net::parse_nets(&ranges);
// 0.6
let lockout = Lockout::default().addresses(50, 900).whitelist(net::parse_nets(&ranges));
```

`IpLockout::locked` and `IpLockout::record_failure` take an `IpAddr` where they took an
`Option<IpAddr>`: the `RealIp` the middleware resolves is always there. `ips.locked(Some(ip))`
becomes `ips.locked(ip)`. `UsernameLockout::limits` and `IpLockout::limits` are removed.

## 10. Three `auth` helpers are gone

- **`Auth::revoke_other_sessions(user_id, keep)`**: the profile page's "Sign out other sessions"
  (`POST /profile/sessions/revoke`) does it for the caller. An app voiding a user's sessions calls
  `Auth::revoke_sessions(user_id)`.
- **`Auth::session_cookie_name()`**: it existed to find the cookie to pass to
  `revoke_other_sessions`. The setter, `Auth::cookie_name`, stays.
- **`auth::normalize_blank_user_columns(&db)`**, a cleanup from 0.2 that every reader made optional
  (a blank counts as absent). To tidy the columns anyway:

  ```sql
  UPDATE auth_user SET sso_provider = NULL WHERE sso_provider = '';
  UPDATE auth_user SET totp_secret  = NULL WHERE totp_secret  = '';
  UPDATE auth_user SET totp_pending = NULL WHERE totp_pending = '';
  ```

## 11. One password setting: `Auth::password_policy`

`Auth::password_check(f)` is folded into `Auth::password_policy`, which takes a
`PasswordCheck`: a `PasswordPolicy`, `None`, or your own predicate. The two used to write the same
setting, the last call winning.

```rust
// 0.5
auth.password_check(|pw, user| my_rules(pw, user))
// 0.6
auth.password_policy(auth::PasswordCheck::new(|pw, user| my_rules(pw, user)))
```

`password_policy(PasswordPolicy::…)` and `password_policy(None)` are unchanged.

## 12. A delete's rows are only in `WriteEvent::before_rows`

A single-row delete used to carry its row twice, in `before` and as the one element of
`before_rows`, and a bulk delete carried its count in `after` (`{"deleted": N}`). Now a delete has
one shape: its rows in `before_rows`, and `before` / `after` are `None`. `before` is the row before
an update.

**What can break:** an observer that read `ev.before` for a delete reads `ev.before_rows`
(`[row]` for a single one), and one that read `after["deleted"]` reads `before_rows.len()`.

## 13. `net` keeps `parse_nets`; `bearer_token` has one path

`net::canonical`, `net::canonical_net` and `net::in_nets` are the crate's own now: an app's only
use for `net` is `parse_nets`, to build `Lockout::whitelist`. `auth::api_key::bearer_token` is
`auth::bearer_token`, the path the guides always used.

**What can break:** an import of the removed `net` functions (match addresses yourself, or let the
lockout whitelist do it), or of `auth::api_key::bearer_token` (import `auth::bearer_token`).

## 14. `validate::password` is `Auth::check_password`

`validate::password(policy)` turned a `PasswordPolicy` into a field validator. It could not see the
username, refused a blank value unless wrapped in `optional`, and took the policy a second time,
missing a rule given to `Auth` as a `PasswordCheck`. It is gone; an app's own form screens a new
password with the setting `Auth` already holds.

**What can break:** a call to `validate::password`. In a handler, call
`auth.check_password(&password, &username)`; on a `crud` field of your own,
`f.validate_str(move |pw| auth.check_password(pw, ""))` (wrapped as before if blank has a meaning).
The accounts panel needs nothing: `user::meta_model(&auth)` applies it.

## 15. Clearing a formatter is `MetaField::default_format()`

`format_cell` and `format_view` are set through their setters (§6), which install a formatter.
Assigning `None` to the old public fields, to undo one a library model set, is
`default_format()`, which drops both.

**What can break:** `f.format_cell = None; f.format_view = None;` becomes `f.default_format();`, e.g.
`user.field("id").default_format()` on `auth::user::meta_model(&auth)` to show the plain id.

## 16. New: labels from other tables, and `Crud::check`

Nothing to change for this one, but it is what 0.6 offers where an app worked around labels before:

- **A label that needs another table**, for example a licence named by its holder, used to be a
  `row_label` closure, which couldn't be sorted or searched, or a column the app kept in sync. It is
  now `label_sql`, and the synced column can go:

  ```rust
  license.label_sql(
      "{self}.number || coalesce(' (' || (SELECT p.first_name || ' ' || p.last_name \
                                          FROM person p WHERE p.id = {self}.person_id) || ')', '')",
  );
  ```

- **Call `crud.check().await?`** after registering and before `into_engine()`. It runs every label
  once, so a broken `label_sql` (a renamed column) stops the startup with the model's name. Without
  it, the first page reading that label fails with a backend error.
