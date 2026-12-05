# Changelog

All notable changes to `relativelylight`, newest first. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow Cargo's semver for `0.x`
crates, where a **breaking change bumps the minor** (`0.1.x` is treated as one compatible range, so an
app depending on `"0.1"` must not be able to pick up a behaviour break silently).

Work that has landed on `main` but isn't tagged yet lives under **Unreleased**; releasing renames that
heading to the version + date and adds a compare link. Per-entry commit hashes are given where a change
is easy to miss in a diff.

## Unreleased

## [0.7.2] — 2026-12-05

### Fixed

- **A required to-one relation is marked required in forms**
  ([CRUD.md → Required columns](docs/CRUD.md#required-columns)). A to-one that owns a NOT NULL
  foreign key (no default) and is writable was already refused on save when missing, but its form
  input showed no `*` and offered a blank choice that the save then refused. It now gets the `*`,
  and its `<select>` has no blank choice, on create and edit, the same as a required field's
  dropdown. In the picker, the `*` shows and the dialog can change the chosen row but not clear it.
  The form and the save use one rule, published as `Column::Relation { required, .. }`.
  `RelationField::required(true)` now also leaves out the blank choice.

### Changed

- **`crud::Column::Relation` gains `required`**, the rule above, for an app that renders its own
  forms from `Engine::columns`. An app with its own `Accessor` that builds `Column::Relation` adds
  `required: false` (or its own rule); a `match` with `..` is unaffected.

## [0.7.1] — 2026-12-05

### Added

- **A model's default order: `MetaModel::default_sort(col)` / `default_sort_desc(col)`**
  ([CRUD.md → The entity as a whole](docs/CRUD.md#entity-wide-settings)). Declared once, it orders
  every listing of the entity that asks for no sort: a relation's `<select>` and multi-select
  options pointing at it (a narrowed relation's kept rows too), the picker, each `Table` (after the
  URL's `?sort=` and the table's own `sort`), a filter's menu, a CSV export and `Engine::list`. The
  primary key still breaks the last tie. A field or a to-one relation (by its label), as
  `Table::sort` takes; registering the model panics on a column it can't order by, and
  `Crud::check` reports a relation whose target has no label in SQL. It lives on `EntityMeta`
  (`default_sort`), so an `Accessor` of your own can report one. An entity without one lists in
  primary-key order, as before.

## [0.7.0] — 2026-12-05

### Changed (breaking)

- **Turning 2FA off or replacing it takes the second factor, not the password**
  ([AUTH.md §5h](docs/AUTH.md#5h-re-authentication-before-sensitive-changes)). With 2FA on,
  `POST /profile/totp/disable` and a re-enrolment at `POST /profile/totp` accept a code from the
  authenticator app, a passkey or a recovery code (spent). A password, or an SSO account's provider
  confirmation, is refused. Otherwise a password phished along with the session, or filled in by the
  browser, could strip the factor that stands in the intruder's way. Re-enrolment follows the same
  rule so that it can't be used to get around it. A recovery code confirms these two actions and
  nothing else, so a lost authenticator is still handled without a manager. Enrolment checks the new
  authenticator's code before the confirming factor, so a mistyped code no longer spends it. A
  manager disabling someone else's 2FA confirms with any factor of their own, as before.
  **Upgrade:** a script that turns 2FA off by posting `current_password` posts a `totp_code` or a
  `recovery_code` instead ([MIGRATION-0.7.md §1](docs/MIGRATION-0.7.md#1-turning-2fa-off-or-replacing-it-takes-the-second-factor)).

- **`auth::upgrade` is removed.** It brought a database from before 0.5 up to 0.5's `auth`
  schema, and no supported deployment needs it any more. **Upgrade:** a SeaORM migration step that
  calls it stays, under its name (the migrator refuses to run with an applied step missing); replace
  the `upgrade::*` calls with the statements themselves, or drop them if every database is past 0.5
  ([MIGRATION-0.7.md §2](docs/MIGRATION-0.7.md#2-authupgrade-is-removed)).

- **HTTP authentication no longer exempts a request from CSRF**
  ([AUTH.md §7](docs/AUTH.md#7-csrf-double-submit-token)). `Csrf::verify` (and so `csrf::enforce`,
  the crud writes and `Upload::csrf`) exempted any request with an `Authorization` header. A browser
  sends `Basic`, `Digest`, `Negotiate` and `NTLM` credentials by itself, cross-site form posts
  included, so behind a proxy asking for them every write went unchecked. Those schemes now exempt
  nothing; `Bearer` and any other scheme still do. **Upgrade:** a script posting to a CSRF-guarded
  route with only HTTP `Basic` credentials sends the token, or a `Bearer` key
  ([MIGRATION-0.7.md §3](docs/MIGRATION-0.7.md#3-http-authentication-and-csrf)).
- **`Upload::csrf` wants the token before any part**, field or file, and refuses a body that ends
  without one ([FILES.md](docs/FILES.md)). It used to check only before the first file, so a post
  with fields and no file went through unchecked. **Upgrade:** a hand-written upload form renders
  the hidden `_csrf` input first, as `UploadForm` does
  ([MIGRATION-0.7.md §4](docs/MIGRATION-0.7.md#4-an-uploads-token-comes-first)).
- **An imported CSV row naming a key needs the table's edit and the gate's `Update`**
  ([CRUD.md → CSV import/export](docs/CRUD.md#csv-importexport)). An import is authorized as a
  `Create`, yet such a row updates that row: a gate denying `Update`, or `Table::edit(false)`, could
  be got round by importing. The row is now rejected like a bad cell. **Upgrade:** none for a table
  that may edit; on one that may only add rows, an import drops its key column
  ([MIGRATION-0.7.md §5](docs/MIGRATION-0.7.md#5-an-import-that-may-only-create-cant-update)).
- **With `username_claim("email")`, an SSO token whose `email_verified` is `false` is refused**
  ([AUTH-SECURITY.md → SSO](docs/AUTH-SECURITY.md#sso)): the address is the account's key, and an
  unverified one is anyone's to type. A provider that sends no `email_verified` is unaffected.
  **Upgrade:** have the provider verify addresses, or key accounts on a claim users can't set
  ([MIGRATION-0.7.md §6](docs/MIGRATION-0.7.md#6-an-unverified-sso-email-is-refused)).

### Security

- **A password step no longer clears the account's lockout count before the second factor.**
  Re-entering a known password between rounds of guesses reset the count, so the TOTP code could be
  guessed at without limit; the count is cleared when the sign-in completes.
- **Failures are counted atomically** ([AUTH.md §5e](docs/AUTH.md#5e-lockout-the-brute-force-brake)).
  The count was read, incremented and written back, so a burst of parallel guesses counted as one
  (20 concurrent failures recorded 1).
- **A TOTP code is spent atomically**: two requests carrying the same code at once both got in.
- **The manager routes compare the account, not the URL's text**: `/profile/01` or `/profile/+1`
  reached a manager's own account through the manager pages, which ask no current password and let
  2FA be turned off with a password.
- **The client address reads the last `X-Forwarded-For` line**
  ([AUTH.md §4](docs/AUTH.md#4-middleware-the-module-provides)). HAProxy adds a line of its own
  after the caller's, so the caller chose its own address. A proxy setting only `X-Real-IP` must
  strip the caller's `X-Forwarded-For` (now documented).
- **An SSO "confirm it's you" can't be started by another site**: under `Auth::same_site_lax` the
  session cookie comes with another site's link, which could leave a confirmation on a stolen
  session. A navigation whose `Sec-Fetch-Site` isn't this origin is refused. Its `back` page may
  hold no backslash or control character (`/\t/evil.example` reached `//evil.example`).
- **Closing an account ends its sessions** (the `auth_user` row hook, on a write setting
  `is_active = false`), so re-opening it doesn't revive an intruder's session; `reset_admin_access`
  ends them too.
- **The second sign-in step honours the idle clock and refuses a closed account**, and a password
  change keeps the session's passkey class with its method.
- **A refused login always costs one argon2 verification**: an unknown, closed, SSO or passwordless
  account answered faster, telling which accounts take a password.
- **The auth pages are `Cache-Control: no-store`**: some show a secret once (recovery codes, a new API
  key, a TOTP secret being enrolled).

### Changed

- **Password managers are told whose password and code a form takes**
  ([AUTH.md §5](docs/AUTH.md#5-authn--users-sessions-login-passwords)). Each password field on the
  auth pages follows a hidden `autocomplete="username"` input naming the account. This includes the
  confirm-it's-you blocks (`Auth::reauth_fields` too), and the second sign-in step names it as well.
  Before, a password manager could take the nearest text input for the username: on the 2FA setup
  page, that was the code field. A manager resetting someone else's password gets
  `autocomplete="off"`, so the new password isn't offered for saving as the manager's own.
- **The profile pages are reworded**, and 2FA's state is a green **On** or red **Off** badge.
  "Disable 2FA" is now "Turn off 2FA". The confirm-it's-you hints read "To …, confirm your
  identity.", and the password field in them is labelled "Current password".

## [0.6.0] — 2026-12-02

### Changed (breaking)

- **A `NUMERIC` / `DECIMAL` column is exact** ([CRUD.md → Money](docs/CRUD.md#money)). It was read
  as a `Float` and bound as an `f64`, so a `rust_decimal::Decimal` field could not be saved at all,
  through a form, `Admin` or an import. It is now the new `LogicalType::Decimal`. The value is
  carried as text (`"12.50"` in a row, a write body, `FmtCtx::value()`, `on_read` / `on_write`, the
  CSV and the edit form) and bound as a `Decimal`. It never passes through an `f64` on create,
  update, filter, range, sort, search, import or export. What is accepted is an optional sign,
  digits and one decimal point. A decimal comma, a thousands separator and an exponent are
  refused, and so is a value with more decimal places than the column's scale
  (`at most 2 decimal places`) or more digits than its precision. Nothing is rounded. The form's
  input is a text input with `inputmode="decimal"` in place of `type="number"`. `LogicalType` is
  now `#[non_exhaustive]`, and `crud::parse_decimal` reads a decimal the way the crate does.
  `Float` / `Double` columns are unchanged. **Upgrade:** a `match` on `LogicalType` gains a
  wildcard arm, and code that read a decimal column's value as a number (`as_f64()` in a validator,
  a formatter or a codec) reads its text with `parse_decimal`
  ([MIGRATION-0.6.md §1](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#1-a-numeric-column-is-an-exact-decimal)).
- **A database refusal is shown in the form** ([CRUD.md → When the database refuses a
  write](docs/CRUD.md#when-the-database-refuses-a-write)). A write from a `Form`, a `Table`'s
  dialog or the picker's create form that a unique, foreign-key or check constraint refuses (or a
  trigger raising one of those) now comes back as `Outcome::Invalid`, `422`, with the operator's
  input kept. It used to be `Err(Error::Conflict)`, a plain-text `409` page. The message goes under
  the field the database names (PostgreSQL names a column; SQLite doesn't), else in the banner, in
  the app's words (`MetaModel::constraint_message`) or a default; the database's own message is not
  shown. `Error::Conflict` now carries a `Box<Conflict>` (kind, constraint, table, column, field, the
  app's words, the database's message) instead of a `String`, and a `CHECK` violation is a
  `Conflict` (`409`) where it was a `500`. `Engine` itself still returns `Error::Conflict`.
  **Upgrade:** `Error::Conflict(msg)` becomes `Error::Conflict(c)` with `c.db_message`
  ([MIGRATION-0.6.md §2](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#2-a-database-refusal-is-a-conflict-and-a-form-shows-it)).
- **`MetaModel::label_columns` is removed**: a label of several columns is written as
  `label_sql` ([CRUD.md → Row labels](docs/CRUD.md#row-labels)), the same expression that labels a
  row from other tables, so there is one way to declare a label beyond one column.
  `label_column(col)` stays. A relation sorted by such a label orders by its text, not by each
  column in turn (the same order for names, unless a collation ignores the spaces). **Upgrade:**
  `label_columns(["first_name", "last_name"], " ")` becomes
  `label_sql("{self}.first_name || ' ' || {self}.last_name")`; `coalesce` a nullable column
  ([MIGRATION-0.6.md §3](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#3-label_columns-is-gone-write-the-label-as-label_sql)).
- **A gate is asked once per operation and resolves its caller once per render.**
  `Authz::authorize(op, caller: &authz::Caller)` replaces `authorize(op, headers: &HeaderMap)`. A
  render or a write builds one `Caller` and every gate it consults shares it: the built-in presets
  resolve the session through the new `Auth::identify_caller`, which looks it up once per `Caller`
  and `Auth`, and the engine keeps each gate's decision per model and operation. A table page used
  to resolve its caller for each write control, each linked relation and each relation input. The
  next render is a new `Caller`. **Upgrade:** a gate of your own takes `caller: &Caller<'_>`, reads
  `caller.headers()` and calls `auth.identify_caller(caller)` in place of `auth.identify(headers)`
  ([MIGRATION-0.6.md §4](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#4-a-gate-is-handed-a-caller-not-the-headers)).
- **`crud::Mode` and `crud::Done` are `#[non_exhaustive]`**: each has grown with a new dialog or
  report, and will again. **Upgrade:** a `match` on either gains a wildcard arm.
- **`MetaModel::row_label` is removed**, with `crud::RowLabel`: a label is `label_column` or
  `label_sql`, one way that the database also sorts and searches by. The default label is unchanged;
  its column is now chosen when the model is built, where it was found by calling the closure on a
  made-up row. **Upgrade:** a closure reading one column becomes `label_column(col)`, anything else
  `label_sql(…)` ([MIGRATION-0.6.md §5](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#5-the-row_label-closure-is-gone)).
- **`MetaField` and `MetaRelation` take each setting one way.** Plain settings stay fields;
  `validate`, `on_write`, `on_read`, `format_cell`, `format_view`, `option_labels`, the widget
  (`display`) and a relation's `links` / `create` / `picker_threshold` are set only through their
  methods (`validate(f)`, `on_write(f)` and `on_read(f)` are new). The facts introspection read are
  read-only: `name()`, `logical_type()`, `is_pk()`, `nullable()`, and a relation's `name()`,
  `target()`, `cardinality()`. `MetaField::is_fk`, never read, is removed. **Upgrade:** assignments
  become calls, `f.validate = Some(Box::new(c))` → `f.validate(c)`
  ([MIGRATION-0.6.md §6](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#6-metafield-and-metarelation-one-way-in-for-each-setting)).
- **Internal helpers are no longer public:** `crud::coerce`, `crud::slugify`, `crud::default_label`,
  `FieldDisplay::{tag, is_datetime, fits}` and `LogicalType::is_text`. They served the crate's own
  write path and renderer. `crud::parse_decimal` and `crud::parse_date` stay. **Upgrade:** none
  expected; an app that used one copies its few lines.
- **`ImportReport` loses `failed`**, which was always `errors.len()`; `created` and `updated` are
  `u64`, as `BatchApplied` counts them, and `ImportReport` / `ImportError` are `#[non_exhaustive]`.
  The import's write event (`WriteEvent::after`) carries the report without `failed` too.
  **Upgrade:** `report.failed` → `report.errors.len()`.
- **A relation's picker switches are named as the app's are:** `MetaRelation::links` →
  `picker_view`, `MetaRelation::create` → `picker_create`, and the same fields of `Column::Relation`.
  One name finds each setting at every level (`Engine`, `MetaModel`, `MetaRelation`). **Upgrade:**
  rename the calls ([MIGRATION-0.6.md §6](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#6-metafield-and-metarelation-one-way-in-for-each-setting)).
- **`Admin::table(Table)` replaces `Admin::entity` and `Admin::entity_with`**: the panel takes a
  `Table` built and configured as anywhere else. **Upgrade:** `.entity("tag")` →
  `.table(Table::new(&engine, "tag"))`, `.entity_with("post", |t| t.per_page(10))` →
  `.table(Table::new(&engine, "post").per_page(10))`
  ([MIGRATION-0.6.md §7](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#7-admin-lists-a-table)).
- **`Auth::admin_group` and `Auth::admin_group_name` are removed.** They only set the default of
  `profile_managers`, which now defaults to `["admin"]` itself. **Upgrade:**
  `.admin_group("x")` → `.profile_managers(["x"])`; drop it if it was `"admin"`
  ([MIGRATION-0.6.md §8](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#8-authadmin_group-is-gone-name-the-managers)).
- **The helpers that change or read someone's credentials outside the profile pages are no longer
  public:** `recovery::{consume, remaining, clear, normalize, display, SET_SIZE}`,
  `passkey::{count, list, remove_all}` and `api_key::list`. Changing someone's credentials is
  `/profile/{id}`'s alone, and `passkey::remove_all` showed why: it deleted the passkeys without
  signing the account's sessions out, which the manager's page does. `recovery::issue`,
  `api_key::mint` / `revoke` and every `meta_model()` stay. **Upgrade:** none expected; an app
  that used one sends the operator to `/profile/{id}`.
- **`Lockout` is configured only by its builders** (`accounts`, `addresses`, `whitelist`); its
  fields are private. `IpLockout::locked` / `record_failure` take an `IpAddr` instead of an
  `Option<IpAddr>`, and the unused `limits()` of both counters is gone. The two counters now share
  one implementation of their rows. **Upgrade:** `lockout.ip_after = n` →
  `.addresses(n, secs)`, `ips.locked(Some(ip))` → `ips.locked(ip)`
  ([MIGRATION-0.6.md §9](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#9-lockout-is-configured-by-its-builders-iplockout-takes-an-address)).
- **`Auth::revoke_other_sessions`, `Auth::session_cookie_name` and
  `auth::normalize_blank_user_columns` are removed.** The profile page's "Sign out other sessions"
  does the first for the caller, the second only served it, and the third was an optional 0.2
  cleanup. **Upgrade:** `revoke_sessions(user_id)` for an app voiding sessions; three `UPDATE`s
  for the cleanup ([MIGRATION-0.6.md §10](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#10-three-auth-helpers-are-gone)).
- **Validators and normalizers attach to a field one way.** `validate::field` (`str_field`,
  `int_field`, `str_transform`) is removed: `MetaField::validate_str` / `validate_int` were already
  the sugar over the first two, and the new `MetaField::on_write_str(n)` takes a `&str` normalizer.
  `MetaModel::validate_row` is a method like the field hooks, and the hook type aliases
  (`crud::Validator`, `WriteTransform`, `ReadTransform`, `RowValidator`) are no longer public.
  **Upgrade:** `on_write = Some(str_transform(n))` → `on_write_str(n)`,
  `validate_row = Some(Box::new(c))` → `validate_row(c)`
  ([MIGRATION-0.6.md §6](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#6-metafield-and-metarelation-one-way-in-for-each-setting)).
- **`Auth::password_check` is folded into `Auth::password_policy`**, which takes the new
  `auth::PasswordCheck`: a `PasswordPolicy`, `None` (off) or `PasswordCheck::new(f)`. The two
  setters wrote the same setting, the last call winning. **Upgrade:**
  `.password_check(f)` → `.password_policy(PasswordCheck::new(f))`
  ([MIGRATION-0.6.md §11](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#11-one-password-setting-authpassword_policy)).
- **A delete's rows are only in `WriteEvent::before_rows`.** A single-row delete no longer repeats
  its row in `before`, and a bulk delete no longer puts `{"deleted": N}` in `after`; on every
  delete `before` and `after` are `None`, from `crud` and `auth` alike. **Upgrade:** read
  `before_rows` (and `before_rows.len()` for the count)
  ([MIGRATION-0.6.md §12](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#12-a-deletes-rows-are-only-in-writeeventbefore_rows)).
- **`net` exports only `parse_nets`, and `bearer_token` is only `auth::bearer_token`.**
  `net::{canonical, canonical_net, in_nets}` are crate-private, and the second path
  `auth::api_key::bearer_token` is gone. **Upgrade:** import `auth::bearer_token`
  ([MIGRATION-0.6.md §13](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#13-net-keeps-parse_nets-bearer_token-has-one-path)).
- **`validate::password` is removed; `Auth::check_password(password, username)` screens an app's
  own password form** with the policy given to `Auth`, a `PasswordCheck` closure included.
  **Upgrade:** call `auth.check_password` ([MIGRATION-0.6.md §14](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#14-validatepassword-is-authcheck_password)).

### Added

- **A row label computed in the database: `MetaModel::label_sql`** ([CRUD.md → Row
  labels](docs/CRUD.md#row-labels)). An SQL expression, `{self}` standing for the table, that can
  read other tables: a licence labelled `CZ.66.1234 (Jan Novak)` by its holder, a work log item by
  its work order's number. It is read in the same `SELECT` as the rows, with no query of its own, and
  shown in every relation cell, select option, picker row, chip and exported relation pointing at the
  entity. A relation pointing there sorts by it (`?sort=license`) and the search box finds by it
  ("Novak"), and so does the entity's own table and picker. It is never a column and never written.
  `examples/crud` labels posts "Title — Author".
- **`Crud::check()`**: runs every model's label once over no rows, so a broken `label_sql` stops the
  startup with the model's name instead of failing the first page that reads it. Call
  `crud.check().await?` after registering.
- **`Form::choices`: a relation offers only the target rows matching a filter**, per request ([CRUD.md → Choices](docs/CRUD.md#choices)):
  `.choices("customeraddress", [("operator", 7)])`. The filter is the target's `filter[…]`. The
  `<select>` and the multi-select list only the matching rows, and the picker past
  `picker_threshold` opens with the filter (`&filter[operator]=7`), so its list, search and pages
  hold only those. A current value outside the filter stays chosen and marked, so an unchanged
  save keeps it; a posted id outside it is refused under the field ("not one of the choices").
  "+ New" is not offered on a narrowed field.
- **A filter can name a to-many relation**: `filter[tag]=3` lists the posts tagged 3 (through the
  N:M link table), `filter[post]=9` on authors the author of post 9, and `filter[tag]=` the rows
  linked to none. This works in a table's URL, in `Table::filter`, in `ListQuery::eq` / `one_of`
  and in `choices`. `fixed_filter` / `fixed_in` on a to-many is a render-time error: a pin is
  written into each save.
- `MetaModel::constraint_message(constraint, words)`, and `crud::Conflict` / `ConflictKind`.
- The crate depends on `sqlx` with its PostgreSQL support (through SeaORM's `sqlx-dep`), to read
  which constraint and column a refusal names; a SQLite-only app compiles 12 more small crates.
- `examples/crud` has a price list at `/product`, with `NUMERIC(10, 2)` prices and weights. A
  tag's name is unique, and adding one twice reopens the dialog with the refusal. Authors work
  with publishing houses (N:M, `author_publisher`) and a post has one (`post.publisher_id`, in the
  shared example model): `/post/new` creates a post without it and lands on its edit page, which
  offers only the author's houses (`choices("publisher", [("author", …)])`). The table's dialogs
  offer every house; the rule itself is the database's, a composite foreign key
  `(author_id, publisher_id) → author_publisher`, which refuses a wrong pair from any surface.
- **`MetaField::default_format()`** drops a field's `format_cell` and `format_view`, so it shows as
  its type does: how an app undoes a formatter a library model set, such as the credentials link on
  the accounts panel's `id` ([MIGRATION-0.6.md §15](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md#15-clearing-a-formatter-is-metafielddefault_format)).

### Fixed

- **Profile cards keep their place.** The profile and manager pages laid their cards out in CSS
  columns, which rebalance when a card changes height: confirming with a provider or creating an API
  key moved cards from one column to the other. They are a grid filled row by row now, so a card's
  place depends only on the cards before it. Nothing to change in an app, unless its shell lays the
  fragment out again ([AUTH.md §5](docs/AUTH.md#5-authn--users-sessions-login-passwords)).
- **A refused new password no longer spends the confirmation.** `POST /profile` and a manager's
  reset at `/profile/{id}` check the new password (the pair, then the policy) before the
  re-authentication, so a TOTP code, passkey or provider confirmation still works for the corrected
  submit.
- **An SSO confirmation returns to a page that loads.** After a refused submit on `/profile` (an
  API key without confirming first), "Confirm with …" came back to that submit's URL, which answers
  only `POST`: a `405`. `auth`'s pages now name the page to return to in the link (`?back=`), ahead
  of the `Referer`; only a path of this site is followed.
- **`Form::redirect` percent-encodes the saved row's key** into `{id}`, as every other URL the
  crate builds does. A text primary key holding `/`, `?`, `#` or a space produced a wrong URL. The
  `#row-…` anchor a table's write returns to is encoded the same way.
- **The three ways to sign in open a session one way.** An SSO sign-in whose session could not be
  created now reports it to the error observer, as the password and passkey sign-ins do, and a
  passkey sign-in answers it with the ordinary `401` rejection (was `500`), as the password one does.

## [0.5.0] — 2026-11-22

### Changed (breaking)

- **One way to each setting.** The `crud` settings are the `Engine`'s: `Crud::csrf`, `on_write` and
  `picker_path` are gone, and the `Engine::set_csrf` / `set_observer` / `set_picker_path` they
  forwarded to are `engine.csrf(..)` / `on_write(..)` / `picker_path(..)`, chainable, beside the new
  `picker_threshold`, `picker_create` and `picker_view`. The free `auth::prune(&db, &lockout)` is gone (`Auth::prune`
  also sees the idle clock), and so is `ViewState::mode()` (read `state.mode`). **Upgrade:** set the
  settings after `crud.into_engine()`
  ([MIGRATION-0.5.md §17](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#17-one-way-to-each-setting)).
- **Everything in `crud` is imported from `crud::`.** The submodules `seaorm`, `engine`, `ui`, `fmt`
  and `csv_io` are private and their items re-exported flat, so one `use` line sets up an admin
  ([DESIGN.md → crud](docs/DESIGN.md#crud)); `csv_io::export` / `import` are `crud::export_csv` /
  `import_csv`. The items are unchanged. **Upgrade:** replace `crud::seaorm::`, `crud::engine::`
  and `crud::ui::` with `crud::`
  ([MIGRATION-0.5.md §16](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#16-import-everything-from-crud)).
- **Only `sso`, `passkeys` and `files` are features.** The engine, the admin UI, CSV, timezones,
  `auth`, the regex and base64 validators, the CSRF token and the axum plumbing are always compiled:
  an admin of structured data needs all of it, and its users live in the database it shows
  ([DESIGN.md principle 3](docs/DESIGN.md#principles)). The features `crud`, `ui`, `csv`, `tz`,
  `auth`, `axum`, `csrf`, `validate-regex` and `validate-base64` are removed, and there are no
  defaults. **Upgrade:** keep only `"sso"`, `"passkeys"` and `"files"` in `features` and drop
  `default-features = false`
  ([MIGRATION-0.5.md §15](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#15-only-sso-passkeys-and-files-are-features)).
- **A row's page and the row class belong to the model**
  ([CRUD.md → The entity as a whole](docs/CRUD.md#entity-wide-settings)):
  `MetaModel::view_path(template)` replaces `Table::detail_href`, one setting for each table's View
  and a relation link's `href`. `MetaModel::row_class` replaces `Table::row_class`: every table of
  the entity uses it, and the closure takes `&RowCtx` (row and request headers) and returns
  `Option<String>`. An app with its own `Accessor` reports them from the new `Accessor::meta` as an
  `EntityMeta`; `Engine::meta(slug)` reads them. **Upgrade:**
  [MIGRATION-0.5.md §14](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#14-entity-wide-settings-move-to-the-model).
- **Display formatters belong to the field**
  ([CRUD.md → Display formatters](docs/CRUD.md#display-formatters--how-a-field-is-shown)):
  `MetaField::format_cell` / `format_view` replace `Table::format_cell` / `format_view`. Declared
  once, they show on every table of the entity, its View dialog, **and the dialog a relation's link
  opens** (`picker_view`), which no formatter reached before; a picker's list applies none. The
  closure takes one `&FmtCtx` (`value()`, `row()`, and the request's `headers()`, for the viewer's
  zone) instead of `(value, row)`. `esc`, `esc_str` and `truncate` are imported from `crud::`. `auth::user::meta_model` links an account's id to its credentials page itself, with
  `target="_top"`. CRUD.md shows how to link a row to
  the app's own page through its identifier. **Upgrade:**
  [MIGRATION-0.5.md §13](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#13-display-formatters-move-to-the-field-the-picker-threshold-to-the-relation).
- **The picker threshold belongs to the relation**: `MetaRelation::picker_threshold(n)`, with the
  app-wide default `Engine::picker_threshold(n)` (50), replace `Table`, `Form` and
  `RelationField::picker_threshold`, so every form that edits a relation decides the same way.
  `Column::Field` gains `format_cell` / `format_view` and `Column::Relation` `picker_threshold`, for
  an app with its own `Accessor`. **Upgrade:** the same section.
- **The timezone picker sets the zone in the browser** ([TIME.md §3](docs/TIME.md#3-the-picker-and-the-first-visit)):
  `time::picker(&tz)` is a type-to-search list of every zone the server knows, led by UTC and
  "Browser timezone", driven by the new `time::JS`; a first visit takes the browser's own zone.
  There is no handler any more. Gone: `TzPicker` (with `submitted`, `action`, `label`), the zone
  lists (`zones`, `all_zones`, `unknown_zones`, `zones_default`, `zones_all`, `Tz::known`) and the
  exclusions (`EXCLUDED`, `is_excluded`). **Upgrade:** inline `time::JS` in every page, drop your
  timezone route, render with `time::picker(&tz)`
  ([MIGRATION-0.5.md §12](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#12-the-timezone-picker-is-a-script)). The examples
  serve the relation picker at `/_rl/pick`, plumbing under one prefix
  ([APP.md → Your URL namespace](docs/APP.md#your-url-namespace)).
- **SSO accounts re-authenticate through their provider**
  ([AUTH.md §5h](docs/AUTH.md#5h-re-authentication-before-sensitive-changes)) instead of passing
  unchallenged: a round trip to `GET {base}/{key}/reauth` leaves a one-use confirmation on the
  session. `SsoProvider::reauth_max_age(secs)` also requires a recent sign-in. `can_reauthenticate`
  is `true` for SSO accounts. **Upgrade:** add `auth_session.reauth_until`
  ([MIGRATION-0.5.md §3](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#3-new-auth-columns-and-tables)).
- **One column type per kind of time value** ([TIME.md §1](docs/TIME.md#1-storage-model)): an instant
  is integer Unix seconds with `.datetime()`, a calendar date a native `DATE`.
  - Native date-time columns are read-only, and the engine refuses writes to them (which never
    saved anyway).
  - A blank date is `NULL` (or not sent), not `""`.
  - The crate turns on SeaORM's `with-chrono` and `serde`.

  **Upgrade:** [MIGRATION-0.5.md §11](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#11-time-values-one-column-type-per-kind).
- **A standalone `Form` writes only what it is** ([CRUD.md](docs/CRUD.md#form--a-standalone-createedit-form)):
  `Form::new` only creates and `.edit(id)` only updates row `id`, where the posted body used to
  choose. **Upgrade:** submit with the same `Form` you rendered
  ([MIGRATION-0.5.md §10](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#10-a-standalone-form-writes-only-what-it-is)).

- **`Auth::reauthenticate(&who, password, code)` is removed**, in favour of
  `Auth::reauthenticate_with(&who, &ReauthInput)`. That one takes every factor, a passkey included,
  where the old one could not confirm an account with a passkey and no password. **Upgrade:** flatten
  a `ReauthInput` into your form and render its inputs with `Auth::reauth_fields`. Without a form,
  call `reauthenticate_with(&who, &ReauthInput::password_or_code(pw, code))`
  ([MIGRATION-0.5.md](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#6-authreauthenticate-is-replaced-by-reauthenticate_with)).

- **The profile page is a grid of cards**, one column on a phone and two on a wide screen.
  - The library's sections (password, passkeys, two-factor, recovery codes, sessions, API keys) are
    cards, with one message at the top.
  - `Auth::profile_extra`'s hook now returns **cards**: draw them with the new
    `auth::profile_card(title, body)`.
  - **Upgrade:** wrap what your hook returned in `auth::profile_card("Title", &html)`. Give the
    fragment a wide column in `profile_shell` instead of a narrow card
    ([MIGRATION-0.5.md](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#5-the-profile-page-is-a-grid-of-cards)).

- **MSRV 1.89** (was 1.88), for `webauthn-rs` 0.6, the passkeys dependency. **Upgrade:** a 1.89 or
  newer toolchain ([MIGRATION-0.5.md](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#4-msrv-189)).

- **Schema: five new columns and two new tables, needed before the upgraded crate runs**, whatever
  features the app uses.
  - `auth_user` gains `passkey_handle` (the WebAuthn user handle), `password_changed_at` and
    `must_change_password` ("password change required").
  - `auth_session` gains `method` and `passkey_class` (how a session was authenticated).
  - The new tables are `auth_passkey` and `auth_webauthn_challenge`.

  Every read of an account selects the new columns and every write of a password sets two of them,
  so an unmigrated database can neither sign anyone in nor create an account. `auth::migrate`
  creates the tables but never alters one. **Upgrade:** a migration step applying
  `auth::upgrade::{table_create_statements, table_alter_statements, index_create_statements}`
  ([MIGRATION-0.5.md](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#3-new-auth-columns-and-tables)). In an accounts panel,
  hide `passkey_handle` and show `must_change_password` read-only, which `auth::user::meta_model`
  does (below). Each session now records its
  method, and `auth.prune()` deletes expired challenges.
- **A password written for someone asks them to choose their own.** Any write that sets
  `password_hash` without setting `must_change_password` flags the account: an accounts-panel edit,
  an app's own form, a manager's reset. The owner then lands on `/profile` after signing in, with a
  notice. `create_user`, `set_password`, `make_admin` and `reset_admin_access` don't flag. **Upgrade:**
  if an app sets passwords for users itself and doesn't want this, set `must_change_password` to
  `false` in the same write ([MIGRATION-0.5.md](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#7-behaviour-you-will-notice)).
- **`crud::Column::Field` has a new field, `create_only`.** Only an app with its own `Accessor`, or
  code building or exhaustively matching a `Column::Field`, notices. **Upgrade:** add
  `create_only: false` ([MIGRATION-0.5.md](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#9-crudcolumnfield-gains-create_only)).
- **A table no longer lists write-only columns.** A password's cell was always blank; the column now
  leaves the list as it already left the View dialog and CSV. The form still takes it.

- **`Auth`'s page callbacks get the request.** `login_shell`, `profile_shell` and `csrf_rejection`
  now receive the request's `http::request::Parts` (URI, method, headers, extensions), so the pages
  `auth` renders carry the same chrome as the rest of the app: a timezone picker showing the
  caller's zone, a theme cookie, the active nav item. Before, the navbar's zone indicator vanished
  on `/profile`, the very page where the zone is chosen. `Csrf::on_reject` gets the same argument,
  because it shares the hook, and `Csrf::reject` now takes the rejected request's `&Parts`.
  **Upgrade:** add the argument to each closure, e.g. `|form| …` → `|form, req| …`,
  `|frag, who| …` → `|frag, who, req| …`, `|| …` → `|req| …`, and pass `&req` to `csrf.reject()`
  ([MIGRATION-0.5.md](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#1-auths-page-callbacks-get-the-request)).
  `examples/adminpanel` renders its timezone picker on the login and profile pages
  ([TIME.md → The picker](docs/TIME.md#3-the-picker-and-the-first-visit)).

### Added

- **[docs/SECURITY.md](docs/SECURITY.md): what an app must get right**, as one checklist: the real-IP
  layer, CSRF, gates around a direct `Engine` call, escaping in formatters, registering the `auth`
  tables, the app's own credential handling, files. Each line links to the guide that owns the rule;
  APP.md's deployment checklist now points there for its security items.
- **docs.rs documents every feature**: it built only the defaults, which left out `sso`, `passkeys`
  and `files`; each of their items is labelled with its feature.
- **`ApiKeys::name_placeholder`**: the hint in the API-key label field, for what a key is for in your
  app ([AUTH.md §5k](docs/AUTH.md#5k-api-keys)). The default is now neutral, "what will use it, e.g.
  a script", where it was "router at home".
- **The search box searches what the table shows** ([CRUD.md → Search](docs/CRUD.md#search)): text,
  numbers, dates, choices by value or label, `.datetime()` instants when the term names a period
  (`2026-03`, read in the viewer's zone), the row's own label and every relation's labels (to-one,
  to-many, N:M), as one query. Case-insensitive on SQLite and PostgreSQL alike, and literal (`%`,
  `_`). Opt out per field or relation with `searchable = false`. Was: `LIKE` over text columns only.
- **`MetaModel::label_columns(cols, sep)`**: a label made of several columns, joined as shown
  (`["first_name", "last_name"], " "`), which relations pointing here sort and search by.
  `label_column` is its one-column case. `examples/crud` labels authors "Name, Country".
- **Calendar dates can be written** ([TIME.md §1](docs/TIME.md#calendar-dates-a-native-date)): a
  `Date` column gets a date input and is accepted everywhere only as exactly `YYYY-MM-DD`, bound as a
  date. Every write to one used to fail.
- **`examples/auth` signs in with any OpenID Connect provider** (`SSO_OIDC_*`) beside Google, and
  **[docs/SSO_TESTING_KEYCLOAK.md](docs/SSO_TESTING_KEYCLOAK.md)** tries it with Keycloak in a
  container. Its `SSO_BASE_URL` defaults to `http://localhost:3000`.
- **`ChronoUnixTimestamp` is the recommended field type for an instant** (TIME.md §1): a
  `DateTime<Utc>` in Rust, a `BIGINT` of seconds in the database. The examples use it, and
  `examples/crud`'s events gain an `RSVP by` date.
- **Pages cross-fade**: `crud::CSS` turns on cross-document view transitions, off under
  `prefers-reduced-motion` ([CRUD.md](docs/CRUD.md#web-ui-ui)).
- **Sign-ins and 2FA changes are audited**: `Auth::on_write` gets every completed sign-in
  (`{"signed_in": <method>}`) and 2FA turned on or off
  ([AUTH.md §5d](docs/AUTH.md#5d-write-observer--audit-hook)). The SSO callback reads `RealIp` like
  the other login routes.
- **The accounts panel from the library** ([AUTH.md §5j](docs/AUTH.md#the-accounts-panel)).
  `auth::user::meta_model(&auth)`, `auth::group::meta_model()` and
  `auth::lockout::{username_meta_model, ip_meta_model}()` configure `auth`'s tables for a CRUD panel,
  so an app no longer repeats the rules: secrets hidden, the hook-maintained columns
  (`must_change_password`, `password_changed_at`, the timestamps) shown read-only, the username
  checked, groups as an N:M relation. The panel sets an account's **first** password only, screened
  by the policy `Auth` was given; every later change is the manager's reset at `/profile/{id}`,
  which also signs the account out. The account's id links there.
  **Upgrade (recommended):** replace a hand-configured panel
  ([MIGRATION-0.5.md](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#8-the-accounts-panel-comes-from-auths-meta_models)).
- **`MetaField::create_only`**: a column a create writes and an update never does. The edit form
  leaves it out, and an update through the engine that carries it is refused with `422`
  ([CRUD.md](docs/CRUD.md#metafield)).
- **The examples follow one way to do each thing** ([DESIGN.md principle 9](docs/DESIGN.md#principles)):
  their accounts panels are the library's models (`examples/audit` gains one, so account edits show
  in its audit trail), every app with a login has one navbar with the user menu (Profile, Log out),
  links that repeated it are gone, `examples/auth`'s user list shows the password's state, and its
  webhook card answers on the profile like the library's cards.
- **Passkeys** (feature `passkeys`, [AUTH.md §5l](docs/AUTH.md#5l-passkeys-feature-passkeys)), with
  `Auth::passkeys(Passkeys::new(rp_id, origin))`. It adds:
  - "Sign in with a passkey" on `/login`, without a username, followed by the TOTP step when the
    account has TOTP;
  - a passkeys section on `/profile` to add (re-authenticated) and remove passkeys, and to remove
    the password once a passkey exists;
  - with `second_factor(true)`, a passkey after a password, beside TOTP.

  **An app-wide class policy** (`require(Class::Synced | DeviceBound | Attested)`) is checked at
  enrolment, at every use and against open sessions. `Attested` takes the app's CAs
  (`attestation_ca(pem, aaguid, desc)`).

  **Mechanics:**
  - the ceremonies are posted forms driven by one script (`GET /auth/passkey.js`);
  - challenges are single-use database rows;
  - a failed passkey sign-in counts against the address, a failed second factor against the
    account;
  - a manager removes someone's passkeys at `POST /profile/{id}/passkeys/remove`;
  - `passkey::meta_model()` adds the passkeys table to an accounts panel, read-only (an inventory:
    removing is the manager's, re-authenticated);
  - adding and removing a passkey are audited, without the credential.

  The pages link the passkey script by a URL versioned with its content
  (`/auth/passkey.js?v=…`), and it is revalidated on every use (`no-cache` with an `ETag`), so a
  browser never runs an older copy against a newer page.
  "Sign in with a passkey" opens the browser's prompt on the click: the script fetches the challenge
  as JSON from the same route. A browser without JavaScript gets a page with its own button. On
  `/login` the alternatives sit under an "or" divider, and an app's SSO buttons join them.
  `examples/auth` has passkeys on.
- **`WriteEvent::new(source, op, entity, headers, client_ip)`** with `.key()`, `.before()`,
  `.before_rows()`, `.after()` and `.actor()`: an app reports its own writes (an API endpoint taking
  an API key, a hand-written form) to the same audit sink as `crud` and `auth`
  ([CRUD.md → Write observer](docs/CRUD.md#write-observer-audit)). Before, `WriteEvent` was
  `#[non_exhaustive]` with no constructor, so an app couldn't build one. `examples/audit` audits a
  post retitled through `PUT /api/posts/{id}/title` with an API key.
- **The sign-in policy: one minimum assurance level** ([AUTH.md §5m](docs/AUTH.md#5m-the-sign-in-policy-and-password-change-required)).
  - `Auth::min_level(Level::Simple | Mfa | Attested)`, default `Simple`, changes nothing for an
    existing app.
  - Each sign-in method has a level: password `Simple`; password + TOTP, a passkey, SSO `Mfa`; an
    attested passkey `Attested`. `Auth::sso_level` sets SSO's (`Simple` to distrust the IdP).
  - A session below the minimum is restricted: `identify` returns `None`, and its only page is the
    caller's profile, which says which factor to add. Adding it steps the session up.
  - `Identity::level` carries the level for an app that wants more for one action.
  - SSO accounts may now enrol TOTP, and the TOTP step follows the provider's callback when they have.
- **"Password change required"** ([AUTH.md §5m](docs/AUTH.md#5m-the-sign-in-policy-and-password-change-required)).
  - `Identity::password_change` (`SetByAnother` / `Expired`) for a notice in the app's shell.
  - `Auth::password_max_age_days(n)` is an optional maximum age, off by default.
  - `examples/adminpanel` shows a navbar badge, and both example panels show the flag read-only.
- **Re-authentication takes a passkey, and an app's own form can too.**
  - `Auth::reauth_fields(&who, hint)` renders the confirm-it's-you inputs for whichever factors the
    account has. `Auth::reauthenticate_with(&who, &ReauthInput)` checks the post.
  - `ProfileSection::reauth_fields` hands a `profile_extra` section the same block.
  - `Auth::profile_reply(&req, status, Ok(msg) | Err(msg))` answers an app card's form the way the
    library answers its own: the profile page, with one message at the top
    ([AUTH.md §5](docs/AUTH.md#5-authn--users-sessions-login-passwords)).
  - An account with a passkey and no password must now confirm with a factor. It no longer passes
    re-authentication with nothing.
  - SSO accounts still pass.
- **API keys** (`auth::api_key`, [AUTH.md §5k](docs/AUTH.md#5k-api-keys)): bearer keys for an app's
  machine endpoints. A key is its owner: `Auth::identify_key(token, ip)` returns the owner's
  `Identity` with the groups read on that request, plus the key's id, name and prefix, so removing a
  membership or deactivating the account disarms the key at once. `identify` never accepts a key,
  so a key can't open the UI. The app reads the token from the request (`auth::bearer_token` reads
  `Authorization: Bearer`). A rejected key counts against the source address on the same
  `IpLockout` as `/login`, and a locked address is refused before the lookup.
  `Auth::api_keys(ApiKeys::new("app_"))` adds a card to `/profile`: list, mint (re-authenticated,
  raw key shown once, optional expiry) and
  revoke, each audited without the key or its hash. `api_key::meta_model()` registers the table in
  an accounts panel with the hash hidden and the owner read-only. **Schema:** a new table,
  `auth_api_key`, in `table_create_statements`. `auth::migrate` creates it; an app with its own
  migrations gets it from `upgrade::table_create_statements`
  ([MIGRATION-0.5.md](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md#2-optional-api-keys-move-into-auth)). `examples/auth`
  mints keys on `/profile` and accepts them on `/api/whoami`.
- **`Table::range_filter(column)`**: a from/to pair of inputs in the toolbar, `>=` / `<=`, either
  end optional, carried in the URL as `filter[column][from]` / `[to]`. For a `.datetime()` column
  the inputs are dates in the viewer's zone and the "to" day is inclusive; number, `Date` and text
  columns compare as stored. It applies to the listing, the export and "delete all matching"
  ([CRUD.md → Range filters](docs/CRUD.md#range-filters)).
- **`Table::fixed_in(column, values)`**: pin a table to `column IN (…)`, with no control. It holds
  for reads and writes as `fixed_filter` does: a row outside the set is not found, and a create, an
  update or an imported row must carry a value in the set or is refused beside the field. The form
  offers only the set. An empty set means no rows, and no create
  ([CRUD.md → A pinned set](docs/CRUD.md#a-pinned-set)).
- **`Form::initial(field, value)` / `Table::initial(field, value)`**: pre-fill the create form per
  request, where `MetaField::default` is fixed. A stored value (Unix seconds for a `.datetime()`, an
  id for a relation); ignored when editing; naming a field the form doesn't show is a render-time
  error ([CRUD.md → Initial values](docs/CRUD.md#initial-values)).
- **`ListQuery::range` and `ListQuery::one_of`**, the engine's half of the two filters, for an app
  listing through `Engine::list` itself. `ViewState::ranges` holds a URL's ranges as typed.
- **`Tz::day_bounds(date)`**: a calendar date's first and last second in the zone.
- **"+ New" on relation fields: create the missing row without leaving the form**
  (`Engine::picker_create(true)`). It opens the target's create form in a dialog over the form being
  filled in. Saving it chooses the new row, by the id the database gave it: the selected option of a
  `<select>` (the button is below it), or a chip of the picker dialog's selection (the button is in
  that dialog). Dialogs nest (a new airline gets a new
  address), up to four create forms deep. Offered only when the caller may create and list the
  target; the form only ever creates, and is gated and CSRF-checked like every write. The picker
  route answers `POST` too, with the new `Picker::submit`; `MetaModel::picker_create_fields` narrows
  the form, and `MetaModel::picker_create(false)` keeps a target out. Off by default ([CRUD.md → Creating the missing row](docs/CRUD.md#creating-the-missing-row)).
- **Relation labels link to their rows** (`Engine::picker_view(true)`). In a table's cells and View
  dialog, a post's author opens that author in a dialog over the page, with Edit for whoever may
  update it. A saved edit renames every link to the row on the page, and closing the dialog
  returns to exactly where you were. The link is drawn only for who may read the target; the edit
  updates only the row its URL names, gated and CSRF-checked. `MetaModel::view_path`
  gives the link's `href` for a new tab or no script. Same picker route, `?show=` and `?edit=`
  ([CRUD.md → Viewing the linked row](docs/CRUD.md#viewing-the-linked-row)).
- **Per relation: `MetaRelation::links(bool)` and `MetaRelation::create(bool)`.** The two app-wide
  switches are defaults; one relation can turn either on for itself alone
  (`workorder.relation("airline").links(true).create(true)`) or off while the rest have it. The
  target's gate still decides per caller ([CRUD.md → Per relation](docs/CRUD.md#per-relation-one-switch-each)).
  `Column::Relation` gains `links` and `create` (`None`: follow the app).
- **The table's dialogs are real modals, with Esc.** With `crud::JS` on the page, `?new`,
  `?edit=`, `?show=` and `?import=` open as modals: on top, the page behind out of reach, focus in
  the first field, and Esc does what ✕ does. In every dialog with a form, including those over a
  relation, Esc on a changed form keeps it open with a note and a second Esc within 3 s discards.
  Opt out with `data-rl-modal="off"` on an ancestor ([CRUD.md → Dialogs and Esc](docs/CRUD.md#dialogs-and-esc)).
  The docs no longer claim a bare `<dialog open>` closes on Esc; it never did.
- **Option labels: show an enum value by a label, store it as is.** `MetaField::options_from_display::<E>()`
  takes the options and their labels from a string-backed enum (its `Display`, e.g. SeaORM's
  `DeriveDisplay` with `display_value = "In-Progress"`); `MetaField::option_labels([(value, label)])`
  sets them by hand. Labels appear in forms, cells, the View dialog, filter menus and chips; the
  database, URLs, posted forms, CSV and the write check keep the stored value
  ([CRUD.md → Showing an option by a label](docs/CRUD.md#option-labels)). `Column::Field` gains
  `option_labels`.
- `examples/crud`: a post's `review` status reads "In review".
- `examples/crud` and `examples/adminpanel`: relation labels link to their rows.
- `examples/crud`: "+ New" for a profile's user, a post's author and tags, and a tag's posts.
  `examples/adminpanel`: the same, for the admin only, with `user` excepted.
- `examples/crud`: a date range on `/event`, a views range on `/post`, initial values on
  `/post/new`, and `/queue`, a post table pinned to the draft and review statuses.

### Fixed

- **Break-glass left the recovery codes valid.** `auth::reset_admin_access` discarded the TOTP
  enrolment but kept the account's recovery codes and replay guard, so an old code still passed the
  second step after the admin re-enrolled. It now clears both, in the same write.
- **The SSO callback didn't rotate the CSRF token**, unlike every other way in. It does now.
- **`csrf::enforce` refused a valid form with a bare key** (`flag&_csrf=…`): it stopped reading the
  body at the first pair without `=`.
- **The password policy missed a run that started at a turn**: `2123456` passed the "no run of six"
  check. It is refused now.
- **A manager turning someone's 2FA off** is audited with `"by"`, like the other manager actions,
  and every manager event names the account by its id rather than by the URL's spelling of it.
- **Tall View and Import dialogs scroll** inside themselves, as the edit dialog does.
- **The View dialog shows an empty value as the table does** (blank, not "—"), and the picker's
  search waits and submits on Enter like the table's.
- **A text primary key containing a comma** can be viewed and edited (it was split as if composite);
  `"1,2"` against an integer key is a `404` rather than a `400`.
- **The "initial value … isn't shown" error** is one line (it carried a run of spaces).

- **Links carry only what the operator chose**
  ([CRUD.md → The URL is the view](docs/CRUD.md#the-url-is-the-view)): a table's default sort and
  page size and its pinned filters no longer appear in its links, its redirects or the toolbar
  form's hidden inputs (`?sort=title&edit=3` for a table sorted by title by default is now
  `?edit=3`), and the export link drops the page. The toolbar form builds its inputs from the same
  list as every link.
- **`Admin::base`: the table's links no longer repeat the entity.** Addressed by path, a table's
  View, Edit, sort and pager links and a write's redirect carried `entity=` as well
  (`/admin/post?entity=post&show=1`); they are now `/admin/post?show=1`, as `base` documents.

- **The table's toolbar wraps instead of overflowing.** Many filters, ranges and the search ran past
  the table's card and gave the page a horizontal scrollbar; they now wrap onto more rows (below the
  title when they don't fit beside it), and the search box stretches to fill its row.
- **Security: search, filters and sort reach only what a table shows.** The search box matched every
  text column, hidden and write-only ones included, so a reader of a table could spell out a hidden
  value a few characters at a time from which rows came back. In the accounts panel that was any
  user's TOTP secret, which defeats their 2FA, or their password hash. A URL filter could also
  name a write-only column, and a URL sort key a hidden one. Now the search covers the text columns
  the table shows, filters refuse write-only columns, and a sort key the table doesn't offer is
  dropped (it used to be an error) ([CRUD.md](docs/CRUD.md#the-url-is-the-view)).
- **A lockout that ran out counts again.** A key that had been locked once recorded no further
  failures after its lock expired, until `prune` deleted the row or a successful sign-in cleared it,
  so between prunes an account or address that had been locked once had no limit. An expired count
  now starts over ([AUTH.md §5e](docs/AUTH.md#5e-lockout-the-brute-force-brake)).
- **An SSO sign-in lands signed in.** The callback's redirect was cross-site, so the browser didn't
  send the new `SameSite=Strict` session cookie and showed the login page. The callback now leaves by
  a page that navigates itself ([AUTH.md §5b](docs/AUTH.md#5b-sso--openid-connect-feature-sso)).
- **An accounts panel can create an account without a password**, as its help text always said
  (blank = none, for an SSO or passkey-only account). A blank write-only field is never sent, and
  `auth_user.password_hash` is NOT NULL, so the create was refused as "required". The `auth_user`
  row hook now stores no password (an empty hash) when an insert leaves it out, and nothing is
  flagged or stamped.

## [0.4.3] — 2026-11-05

### Added

- **`files::Preview` shows text.** For any `text/*` type, `.text(bytes)` puts the content into a
  scrolling `<pre>`, escaped — in full up to `files::TEXT_PREVIEW_MAX` (5 MiB). For a larger file it
  shows the beginning the app passed and "Showing the first 5.0 MiB of 12.3 MiB; download the whole
  file", or with `&[]` only "12.3 MiB is too large to display here; please download it". Without
  `.text()` nothing changes; `examples/files` uses it
  ([FILES.md → Preview](docs/FILES.md#preview)).
- **`ProfileSection::headers`**: the `Auth::profile_extra` hook now gets the request's headers, so a
  section can read a preference cookie. A `TzPicker` on the profile page can now show the caller's
  current zone instead of UTC
  ([TIME.md → The picker](docs/TIME.md#3-the-picker-and-the-first-visit)).

### Fixed

- **`TzPicker` renders `autocomplete="off"`**, so a browser restoring form state on reload (Firefox)
  can't show a zone other than the one the cookie holds.
- **`Admin`'s side nav stays 210px wide.** Bootstrap's `.nav` sets `flex-wrap: wrap`, so a label
  longer than the nav widened every pill past the sidebar into the table. The list is now
  `flex-nowrap`, and a long label wraps inside its pill.

## [0.4.2] — 2026-11-04

### Added

- **`MetaField::options_from::<E>()`** closes a column over a string-backed `ActiveEnum`'s values, for an
  enum the schema sees as text (`db_type = "String(..)"`, or a `String` model field) — so the list can't
  drift from the Rust enum.

### Changed

- **Docs: on SQLite, `db_type = "Enum"` is the recommended enum shape.** Its variants are introspected on
  every backend, and SQLite stores the `string_value` as plain text, uncast, so a SQLite app gets the
  dropdown and the membership check without declaring `options`. The guide used to say SQLite needed them
  by hand. On Postgres it is a database enum type that must exist and be migrated per new variant; a
  text column with `options_from` is the alternative — the guide has a table per backend.
  `examples/model`'s `post.status` is now a `post::Status` enum, and `examples/crud` / `examples/adminpanel`
  no longer declare its values. An enum's serde names must match its `string_value`s
  ([CRUD.md → Enumerations](docs/CRUD.md#enumerations-a-closed-set-of-values)).

- **Dependencies: askama 0.16 (was 0.13), axum-extra 0.12 (0.10), argon2 0.6 (0.5), totp-rs 6 (5.7),
  sha2 0.11 (0.10), base64 0.23 (0.22); `getrandom` 0.4 replaces `rand_core`.** Nothing to change in an
  app:
  - **askama is a private dependency.** No template type of this crate is public, so your app can use
    any askama version, not necessarily this one. askama is built without its `config` feature, so
    the unmaintained `basic-toml` (RUSTSEC-2026-0374) is no longer in a build that doesn't ask for it.
  - `Csrf::issue` / `ensure` still return the same `cookie` 0.18 `Cookie`, so an app on axum-extra
    0.10 or 0.12 can pass it to its `CookieJar`.
  - Stored password hashes and TOTP secrets keep working; tests pin a hash made by argon2 0.5 and an
    RFC 6238 vector.
- **MSRV is 1.88** (askama 0.16, totp-rs 6), now declared as `rust-version`.
- **Recovery codes are drawn by rejection sampling**, so every character is exactly uniform (it was
  `u32 % 30`, a bias of under 10⁻⁸).

### Fixed

- **The profile page keeps the app's `profile_extra` section after disabling 2FA**, and when
  recovery codes could not be created at enrolment. Both rendered the password form alone.

### Documentation

- `cargo audit` and `rsa` (RUSTSEC-2023-0071) under `sso`: why SSO isn't exposed, and the
  `.cargo/audit.toml` ignore ([AUTH.md §5b](docs/AUTH.md#5b-sso--openid-connect-feature-sso)).

## [0.4.1] — 2026-11-03

**This release breaks, despite the patch number**: the items below need the steps in
[docs/MIGRATION-0.4.md](https://github.com/tmshlvck/relativelylight/blob/v0.4.3/docs/MIGRATION-0.4.md#upgrading-from-040-to-041).

### Breaking

- **`blob` and `blob-ui` are removed in favour of `files`**: the crate no longer stores files; the app
  does. Upgrade: export stored files with 0.4, then follow [docs/MIGRATION-0.4.md](https://github.com/tmshlvck/relativelylight/blob/v0.4.3/docs/MIGRATION-0.4.md#1-blob--files).
- **`observe::WriteEvent::version` is removed.** Only the blob store set it. Upgrade: delete the field
  from your observer.
- **`Table::fixed_filter` holds for the writes, not just the listing.** The form no longer renders
  the pinned column; every create, update and CSV import through the table is written with the
  pinned value, whatever was posted; and a row outside the pin is not found there (`?edit=`,
  `?show=`, update, one-row delete, an import row naming its key). Before, the form offered the
  column empty, so the operator chose the parent — or a different one — despite the docs promising a
  pre-filled create. Upgrade: nothing, unless a pinned table was how operators moved rows between
  parents; give them an unpinned table or `Admin` for that
  ([MIGRATION-0.4.md](https://github.com/tmshlvck/relativelylight/blob/v0.4.3/docs/MIGRATION-0.4.md#3-tablefixed_filter-pins-the-writes)).

### Added

- **`files`** (feature `files`; [docs/FILES.md](docs/FILES.md)), with no database and no `crud`:
  - **`Upload`**, a streaming pull API over a posted form: fields and files in order, the CSRF token
    required before the first file, per-file limits, type and SHA-256 computed on the way.
  - **`Download`** with `to_response` / `to_inline_response` (inline only for safe types).
  - **`UploadForm`** (`multiple`, `camera`, `name_field`, and `photo` — one tap: camera, posted),
    **`Preview`** and **`Thumbnail`**, rendered from plain values.
  - `examples/files` replaces `examples/blob` and `examples/blobthumbnailer`.

- **`Auth::on_error` and `observe::{ErrorEvent, ErrorObserver}`** — a sink for errors the crate keeps
  from the caller. Register one to log them; the crate still writes nothing itself
  ([AUTH.md §5d](docs/AUTH.md#5d-write-observer--audit-hook), `examples/audit`).

### Fixed

- **A database failure at login is reported, not mistaken for a wrong password.** The credential
  lookup swallowed the error, so an outage looked exactly like bad credentials, left no trace, and
  counted a failure against the account and the address. It still answers `401 Invalid username or
  password`, now fires `Auth::on_error`, and counts nothing. A failed session insert after a correct
  password answered `500 session error`; it now gets the same `401`, and is reported the same way.

## [0.4.0] — 2026-10-28

### Breaking

- **SeaORM 2.0 (was 1.1).** Your entities and `DatabaseConnection` pass straight into `MetaModel::new`
  / `Crud::new` / `Auth::new`, so the app must move with the crate: one SeaORM in the build, not two.
  Upgrade: set `sea-orm = { version = "2.0", features = ["macros", "with-json"] }`. 1.x-style
  `DeriveEntityModel` entities compile unchanged (none of the examples' entities changed). Your own
  SeaORM code meets 2.0's breaks; the ones this crate hit, and their fixes:
  - `db.execute(backend.build(&stmt))` → `db.execute(&stmt)`; a hand-built `Statement` →
    `db.execute_raw(stmt)`.
  - `Expr`'s `.eq()` / `.in_subquery()` / … moved to the `sea_query::ExprTrait` trait. **Import it in
    the narrowest scope that needs it**: it's implemented for everything `Into<Expr>`, including
    `serde_json::Value`, so a module-wide import makes `value.is_null()` resolve to the trait's
    by-value method and return an `Expr` instead of a `bool`.
  - `Insert::do_nothing()` is deprecated → `.on_conflict_do_nothing()` (conflict on the primary
    key; also emits MySQL's polyfill) or `.on_conflict_do_nothing_on([cols])`, replacing the explicit
    `.on_conflict(OnConflict::…do_nothing())`. The result is the same `TryInsert`.
  - `TableRef::Table` is `(TableName, Option<alias>)`, the schema/alias variants are gone, and
    `Iden::unquoted()` returns `&str` — only if you build `RelationDef`s or inspect `TableRef`s.
- **`Table::format` is gone: `format_cell` and `format_view` replace it, one per place.** `format`
  rendered both the cells and the View dialog. The two are now independent — neither falls back to the
  other — so a column can be shortened in the listing and shown whole in View. Upgrade:
  `.format(c, f)` → `.format_cell(c, f)`, plus `.format_view(c, f)` where you want it in the dialog
  too (pass the same function to both). The dialog now shows a column without `format_view` by its
  default rendering.
- **Form and CSV read typed values one way; blank cells and blank inputs now agree.** What
  changed, by surface:
  - *Form*: a blank **nullable text** input is sent as `""` (was `null`), so the engine's
    `blank_is_null` decides — it is still stored as `NULL` by default. A blank NOT NULL database enum is now
    omitted (was `""`, which failed the options check).
  - *CSV import*: a blank cell in a **nullable number, bool, enum or JSON** column clears it to
    `NULL` (was: left unchanged), as a blank input does; a JSON cell is parsed (was stored as a
    string); text cells are taken as written (were trimmed).
  Upgrade: nothing, unless a CSV workflow relied on blank cells leaving values alone — fill them in.

### Added

- **`WriteEvent::actor`** — the username on every `auth` event. A self-service password change
  rotates the session before its event fires, so `auth.identify(ev.headers)` found nobody and audit
  logs showed no actor. `None` from `crud` and `blob`: resolve from `headers` as before.
- **`Auth::same_site_lax(true)`** issues the session and CSRF cookies `SameSite=Lax` instead of
  `Strict`, so a link to the app from a mail or chat arrives signed in. Writes still need the CSRF
  token; a cross-site link to `/logout` then signs the user out. `Csrf::same_site_lax` for a
  standalone checker.
- **Per-action switches on `Table`: `create`, `edit`, `delete`, `bulk_delete`, `import`, `export`**
  (all on by default, so `Admin` and existing tables are unchanged). Each removes its control and
  makes `submit` (or `Table::csv`) refuse the operation with `403` before the gate is asked.
  `delete(false)` turns off the bulk deletes too; `bulk_delete(false)` keeps the per-row Delete.
- **`TzPicker::submitted(tz, back)` — the timezone route's whole body.** Returns the `Set-Cookie` value
  and the path to redirect to, following `back` only when it is a local path (`/…`, not `//…`). The
  handler the docs and examples used to show redirected to any posted `back` — an open redirect.
  Upgrade: replace your handler's body with the three lines in `docs/TIME.md` §3.
- **docs/MIGRATION-0.4.md** — the 0.3 → 0.4 upgrade guide. `MIGRATION-0.3.md` and the
  `SORTFILTER.md` design record are removed (both remain at the `v0.3.2` tag).
- **`crud::ui::truncate(n)` — a renderer that shortens a long text in the listing.**
  `.format_cell("body", truncate(60))`: the first `n` characters plus `…`, the whole value in the
  tooltip, escaped; View still shows all of it. See `docs/CRUD.md` → `format_cell`.
- **docs/CRUD.md → "A column's way in and out"** — the storage codec (`on_read`/`on_write`), the typed
  text the form and CSV share, and display (`format_cell`/`format_view`), with which to use when.
- **`Table::detail_href("/post/{id}")` — View opens a page of your own.** Each row's View links to an
  app route (`{id}` replaced, percent-encoded) instead of the built-in dialog, for a row laid out with
  your own template; `?show=` then opens nothing on that table. Per entity in `Admin` via
  `entity_with`. The page's gate is the app's (`Engine::decide(.., Operation::Read, ..)` before
  `Engine::get`). See `docs/CRUD.md` → the read-only row; example: `crud`'s `/post/{id}`.
- **`crud::ui::RelationField` — the relation input, for a form of your own.** The input `Form`,
  `Table` and `Admin` render for a relation — a `<select>` up to `picker_threshold`, the picker
  dialog past it — as a fragment for a hand-written `<form>`: a bulk action, a filter, anything that
  isn't one row of one entity. `RelationField::new(engine, "post", "tag")`, `.selected(ids)`,
  `.render_for(&headers)`; on POST, `.read(&headers, &body)` returns the posted ids, each checked to
  be a row of the target (`Error::Validation` naming the field otherwise), and `.posted(..)` the same
  ids unchecked for re-showing a rejected form. It's the same function and template the crate's forms
  use (`templates/_field.html`), so it can't drift from them. New `examples/relationfield`; see
  `docs/CRUD.md` → RelationField.
- **`crud::ui::Picker` — a relation too large for a `<select>` is edited in a dialog.** Past
  `picker_threshold`, a relation field shows its selection as badges, posted back as hidden inputs, and
  a 🔍 button opening a dialog over the target's own table (search, sort, paging; a radio or a
  checkbox per row). The dialog edits a copy: OK writes it into the field, Cancel leaves the field
  as it was. It covers to-one **and** to-many. To enable it, set `Crud::picker_path("/pick")`, serve
  `Picker::render_for` from one `GET` handler on that path in a bare shell, and include the new
  `crud::ui::JS` in your page shell. See `docs/CRUD.md` → Picker. Without JavaScript the field still
  saves its selection unchanged.

### Changed

- **The docs are reorganised.** `docs/PRD.md` is now [`docs/DESIGN.md`](docs/DESIGN.md) and holds the
  design decisions the guides used to repeat; open work is only in `docs/TODO.md`. AUTH.md and
  BLOBSTORE.md are shorter, BLOBSTORE.md's sections from §6 on are renumbered, and BLOBSTORE.md's API
  listing now matches the code (`relabel`, `ingest`, the `PutMeta` builder).
- **`auth`'s pages render through Askama** (`templates/auth/`), as `crud::ui`'s do, so every value
  they show is escaped by the template rather than by hand. The login error was the one value
  inserted unescaped; only the crate's own messages reached it. The markup is unchanged apart from
  entity spelling (`&#60;` for `&lt;`). The `auth` feature now depends on `askama`. Upgrade: none.
- **Relations are read a page at a time.** A listing used to resolve each relation of each row
  separately — about `N × R` queries for `N` rows and `R` relation columns (601 for a 200-row page of
  posts with an author and tags); it now costs one `IN (…)` query per relation, whatever the page
  size. The bulk delete's `before_rows` and the CSV export get the same. Upgrade: none.
- **`Table::DEFAULT_PER_PAGE_MAX` is 2,000 (was 500)**, now that a page's cost no longer multiplies
  by its relations. The docs said 10,000; they now agree with the constant. Upgrade: lower it with
  `per_page_max` in front of a table whose rows are expensive to render.
- **A long inverse to-many says it was cut.** Past 100 links (an author's posts) the list ends with
  `{"more": n}`, rendered as a "+n more" badge; it used to stop at 100 without saying so. The CSV
  export now carries every link. Upgrade: code reading a to-many from `Engine::get` / `list` skips
  an element without an `id`.
- **Each write control follows its own operation's permission.** `+ New` and Import ask the gate
  about `Create`, Edit about `Update`, the deletes about `Delete`; all of them used to follow
  `Create`. A gate allowing `Update` but not `Create` now shows Edit, and one refusing `Delete`
  no longer draws delete buttons that answer `403`. Upgrade: none.
- **`picker_threshold` defaults to 50 (was 20) and now covers to-many relations.** Past it, either
  relation uses the picker if the app serves one, and otherwise stays a `<select>` / multi-select of
  every row. **The typed-id input a to-one used to fall back to is gone.** Upgrade: nothing breaks;
  set `picker_path` to get the picker.
- **A relation's options answer to the target's gate.** The form lists target rows only if the
  caller may `List` the target; otherwise the field shows its current selection, read-only. Before,
  any caller who could open the form saw every target row's label. Upgrade: none, unless a form's
  users relied on picking from a table they may not read — grant that read.

- **"Delete all N matching" moved into a ⋮ "Table operations" menu**, with Export/Import CSV (the
  toolbar's former "CSV" button, renamed and widened). "Delete selected" stays under the rows. The
  rows' form now has an id, `{dom_id}-rows` (`rl-post-rows`), which the menu's button names. No
  upgrade step, unless your own CSS or tests looked for the old button or the "CSV" summary.

### Fixed

- **`Table::read_only(true)` only hid the controls; a posted write still went through** whenever the
  gate allowed it (`_del=7`, `_op=delete_all`, `_op=import`). It is now refused with `403`, before
  the gate. Upgrade: none, unless something posts to a read-only table — make it writable.
- **`Form::submit` accepted the table's writes too.** A crafted `_op=delete_all` posted to a form
  deleted every row the gate allowed (a form has no view to narrow it), and `_op=import` imported.
  A form now accepts only a create or an update; anything else is `403`. Upgrade: none.
- **Saving a row with a required to-one left blank panicked the request** (SeaORM 2.0's
  `ActiveModel::set` panics on a `NULL` for a NOT NULL column, where 1.x let the database refuse it).
  A blank or missing to-one over a NOT NULL foreign key is now a `required` error beside the field, on
  create and update, and every request value is set with `try_set`, so a mismatch is a field error
  rather than a panic.
- **`auth`, `csrf` and `time` escape HTML with the same function as `crud::ui`**, which also escapes
  `'` (as `&#39;`). Visible only to a test matching rendered text such as "didn't".
- **`MetaField::blank_is_null = false` had no effect through a form.** The form decoder sent `null` for
  any blank nullable input, so the engine never saw the `""` the setting keeps. It now sends `""` and
  the engine decides, as it did for every other caller.
- **`on_read`/`on_write` were documented as a place to redact.** `on_read` fills the edit form too,
  so a masked value was saved back masked. They are now documented as a storage codec — an inverse
  pair — with masking pointed at `format_cell`/`format_view` and secrets at `write_only`.
- **`Table::detail(false)` now closes the dialog, not just the button.** A `?show=<id>` typed into
  the URL used to open the read-only dialog on a table that had declined it (still gated — `Read`
  was checked — but not "off"). It now renders the plain listing and doesn't read the row.
- **Saving a form could silently unlink a to-many relation.** `crud::ui`'s multi-select listed only
  the first `picker_threshold` (default 20) rows of the target, and a posted multi-select *replaces*
  the relation set — so a linked row past the cap rendered unselected, because it wasn't rendered at
  all, and an unchanged save removed the link. A to-many now lists **every** target row. No upgrade
  step, but a very large to-many target now costs one full terse listing per form render.
- **Searching a table with a large filter returned nothing.** Past `picker_threshold` a filter
  control became a typed-id text box; left empty, in the same GET form as the search box, it posted
  `filter[author]=` — which means "rows with *no* author" — with every search. A filter control is
  now always a `<select>` of every value (it is declared by the app, so a menu too long to use is the
  app's to fix: drop it or `fixed_filter` it). `picker_threshold` now governs only a to-one
  relation's input in the form.
- **A relation value naming no row of its target is a field error**, to-one and to-many, before the
  write reaches the backend — instead of a database error or, without foreign-key enforcement
  (SQLite's default), a row pointing at nothing.

## [0.3.2] — 2026-09-28

### Added

- **`blob` — content-addressed file storage with a stable handle and an immutable version chain**
  (feature `blob`, off by default; `docs/BLOBSTORE.md`). Three identities rather than one: `BlobId`
  addresses bytes, `VersionId` records one upload of them, and **`HandleId` is the stable id your own
  tables hold a foreign key to** — unchanged for the life of a document however many versions it
  takes. Uploading the same file twice stores the bytes once and still keeps each upload's own
  filename and attribution, which is the defect a single digest-keyed table cannot avoid.

  `BlobStore`: `create` / `add_version` / `relabel` / `head` / `versions` / `browse` / `read` /
  `delete_handle`, plus `verify`, `check_consistency`, `collect_garbage` and `copy_content_to`.
  `BlobBackend` is the storage seam with `FsBackend` shipped; it is dyn-compatible, so
  `BlobStore<Box<dyn BlobBackend>>` lets an app pick its backend from configuration.

  Uploads and downloads both **stream**: peak memory is one 64 KiB chunk whether the file is a
  one-line note or a 500 MiB scan, so `max_bytes` (default 512 MiB) is a policy limit and nothing
  else. Writes go through `BlobBackend::stage` and commit under the digest that falls out — a blob's
  id *is* the hash of its bytes, so the destination can't be named until the whole upload has been
  read. Reads hash the content through once and re-open it to serve, keeping "no unverified byte
  reaches a caller" exact at constant memory.

  **Depends on neither `crud` nor `auth`** — ownership and per-document access live in the app's own
  link table (BLOBSTORE.md §9), where they get a real foreign key and the per-model gates that
  already exist. Reads fire an audit event, so a download is observable, not just a write.

  **`blob-ui`** (feature `blob-ui`) adds the server-rendered half: `Receiver` streams a posted
  `multipart/form-data` upload from the socket into the store, `UploadForm` posts to it, `Viewer`
  renders a version (always as a URL, never inlining stored bytes) with download / open / thumbnail
  controls, `Browser` is the admin panel — every handle, searchable, drilling into one
  handle's versions —
  `to_response` / `to_inline_response` build the reply, and `Actions` is the gated maintenance pair
  (**Check consistency** / **Collect garbage**, named after the calls they make). Both `Browser` and
  `Actions` render their own heading rather than leaving it to the app, so a surface cannot end up
  labelled one thing while its actions are named another.
  The upload path **closes the CSRF gap on multipart bodies**: it requires the token to arrive before
  the file part, which a streaming parser can enforce and a buffered one cannot.

  **`Portal`** is the component an app page uses for one document — current version, optional
  history, optional "add a version" form — built on `Viewer` so a document looks the same on an app
  page as in the admin panel. **`Routes`** is an optional gated router that serves content and
  builds the URLs that reach it, for surfaces where one gate covers the whole store (the admin
  panel); per-document authorization still means writing the route yourself.

  Two runnable showcases: **`examples/blob`** — attachments on an app's own pages, with §9's
  ownership pattern (a `ticket_document` link table whose `owner_user_id` is a real foreign key onto
  `auth_user` with `ON DELETE RESTRICT`) and downloads routed by ticket and attachment rather than
  by handle — and **`examples/blobthumbnailer`**, a smaller app whose subject is derived content:
  thumbnails generated and stored by the *app*, since the crate ships no thumbnailer (§4.5).

- **`observe::WriteEvent` gains `version: Option<i64>`** — which version row an event concerns, for
  an entity that keeps a chain. `None` from `crud` and `auth`. Additive: the struct is
  `#[non_exhaustive]`, so no sink needs changing.

### Fixed

- **Delete controls no longer sit against the table's scrollbar.** When a `crud::ui` table is wider
  than the viewport, `.table-responsive`'s horizontal scrollbar is drawn *inside* the box and eats
  the table's own bottom margin, so "Delete selected" ended up squashed against it — a gap that
  silently depended on whether the table happened to overflow. The separation now lives on the
  wrapper, outside the scroll box, and is the same either way.

- **Deleting a user now works, and takes their sessions, recovery codes and group memberships with
  it.** `auth_session.user_id` and `auth_totp_recovery.user_id` were plain integers with no foreign
  key at all, so a deleted account left its sessions and its recovery-code hashes behind — rows shaped
  like credentials that nothing owned. `auth_user_group` *did* declare its keys, but without an
  `ON DELETE` action, so they defaulted to `NO ACTION`: deleting a user who belonged to **any** group
  failed with `FOREIGN KEY constraint failed`, surfacing through the admin panel as a `409 Conflict`
  with no way forward but unpicking the memberships by hand.

  All three now declare `on_delete = "Cascade"` (and `auth_user_group` cascades from the group side
  too, so deleting a group drops its memberships and leaves its users). `auth::security_tests.rs`
  pins both directions, including that the *neighbouring* account keeps its session, codes and
  membership — a cascade that took the bystanders would be worse than the leak it fixed.

  This never allowed anything through: `identify` has always refused a session whose user is gone,
  and that assertion is still there. What it fixes is a deletion that couldn't complete, and rows that
  outlived their owner.

  **Upgrading is optional and nothing breaks without it.** `auth::migrate` only ever creates
  *missing* tables, and SeaORM's relations describe joins rather than validating a live schema, so
  an existing deployment that upgrades the crate and changes nothing keeps working — pinned by
  `the_crate_still_works_against_a_database_that_has_not_been_migrated`. What it does not get is the
  fix: the old deletion behaviour persists until the constraints are added. On PostgreSQL/MySQL that
  is a few `ALTER TABLE`s; on SQLite it is a table rebuild, because SQLite's `ALTER TABLE` cannot
  add or alter a constraint at all. [docs/AUTH.md → Upgrading an existing
  database](docs/AUTH.md) has both, and the orphan cleanup the rebuild needs first.

- **A `Uuid` column could not be filtered or selected by key.** `crud`'s `str_to_db` bound a UUID as
  a *string*, which compares against a `Uuid` column as a different type and matches nothing — so
  `filter[relation]=<uuid>` returned an empty listing and a `pk_in` selection (what "delete selected"
  acts on) selected no rows. Both failed in the safe direction, which is why neither was noticed:
  nothing shipped had a UUID key until `blob_handle`. Pinned by `blob/tests.rs::uuid_keys`.

- **`MetaModel::field` / `relation` now say which model, and what it does have.** The panic was
  `no field 'purged_at'` — true, but not which of the registered models, and not what to write
  instead. It is now `blob_version: no column 'purged_at'. It has: id, handle_id, seq, …`. The usual
  way to reach it is a column renamed or removed out from under an app's setup code, which is exactly
  how it was hit.

## [0.3.1] — 2026-09-27

A **patch** release that carries one small breaking change, deliberately. `Engine::delete_where`
changes its return type, which for a `0.x` crate would normally bump the minor — but the only known
consumer of the admin UI is the app this was found in, and the change exists to fix a defect in
a contract that could not be honoured as written. Judgement call, recorded here rather than hidden.

### Fixed

- **A bulk delete now tells the write observer what it removed.** `WriteEvent` gains
  **`before_rows: &[Value]`** — every row a delete took, finished as a listing would render them:
  one element for the per-row Delete, `N` for "Delete selected" and "Delete all matching", and empty
  for anything that is not a delete. One shape for all three paths.

  The gap was real and had bitten: a bulk delete is one set-based `DELETE … WHERE`, so it fires no
  per-row SeaORM hook, and the event it *did* fire carried `before: None`, `key: None` and a count in
  `after`. An app maintaining derived state from these rows — a search index, a cache, a **parent
  record to re-render** — was told "something was deleted from `record`" and nothing more, and by the
  time it was asked, the rows were gone. The only workaround was for the app to read the rows itself
  before handing the body to `submit`, which meant duplicating this crate's query construction
  (`pk_in`, `all`, the view's filters) outside the transaction that does the delete — mirroring
  internals nothing pins, and racing any insert in between. The engine now reads them, once, in the
  one place that can.

  `crud/ui_tests.rs` pins it for all three delete controls, including that a create carries no rows.

### Breaking

- **`Engine::delete_where` and `Accessor::delete_many` return `Vec<Value>` instead of `u64`** — the
  rows removed, rather than how many. `.len()` is the old value, so a caller that wanted the count
  adds four characters. An `Accessor` implemented outside this crate must return the rows it
  deleted; returning `Vec::new()` compiles and keeps the previous (silent) behaviour, which is the
  wrong default but an honest escape hatch.

  The reads happen **before** the delete and outside its transaction — the same order
  `Accessor::delete` has always used for a single row, for the same reason (`finish` resolves
  relations through the pool, and doing that while a write transaction holds a connection deadlocks
  a single-connection pool). Cost is what listing the same rows costs, `N × R` queries for `R`
  relation columns. A "delete all matching" of a very large table therefore materialises those rows;
  `ListQuery::all` already had that property for listing.

- `WriteEvent` gained a field. It is `#[non_exhaustive]` and observers only *read* it, so this is
  **not** a break for a sink — but a test double or any other in-crate construction of it needs the
  new field.

## [0.3.0] — 2026-09-21

The web UI is **re-homed in Rust**: `crud::ui` renders plain server-side HTML, and the JSON/metadata
API it used to talk to is gone with it. See [docs/MIGRATION-0.3.md](https://github.com/tmshlvck/relativelylight/blob/v0.3.2/docs/MIGRATION-0.3.md) for the
upgrade path and, in its appendix, the reasoning.

Measured, rather than estimated: the crate's non-test source is **281 lines shorter**, and that
understates the change — **1,446 lines of Alpine-bearing templates and JavaScript** and **477 lines of
OpenAPI generation** were deleted outright, replaced by Rust and templates the compiler checks. The
test suite grew by **516 lines** (escaping, form decoding and read-gating are this crate's problem
now). One build dependency dropped (`utoipa`), two runtime dependencies dropped from every page
(Alpine, Bootstrap's JS bundle), one optional dependency added (`jiff`, for the IANA timezone
database). A rendered 9-entity admin page goes from **9,441 lines / 521 KB to ~500 lines / 25 KB**,
because a request renders one table instead of nine.

### Breaking

- **The JSON API, the metadata API and the OpenAPI document are removed.** `Crud::into_router`,
  `Engine::router`, `Engine::meta_all`, `Engine::meta_one`, `Engine::entity_url`, `Engine::base_path`,
  `Engine::csrf_cookie_name`, the whole `crud::openapi` module and the `openapi` feature no longer
  exist. That wire existed to feed the JavaScript this release deletes; its shape (`{id, label}`
  relation embedding, `?view=terse`, `_meta`'s column objects) was never a documented contract.

  **Upgrade:** an app that only rendered the admin UI merges the two handlers in the new
  [§ Web UI](docs/CRUD.md#web-ui-ui) instead of merging a router. An app that *published* those
  endpoints to its own clients now owns them: build the handlers and call `Engine::list` / `get` /
  `create` / `update` / `delete` / `columns`, which are typed and unchanged in meaning. That is a
  deliberate transfer — an app's public API is a product decision this crate shouldn't be making.

- **`Auth::profile_extra`'s hook takes a `ProfileSection`, not an `Identity`.** The section it renders
  is normally a *form* — API tokens, preferences — and a form needs the request's CSRF token, which
  the app can't mint because it never sees the request. So the hook is now handed both.

  **Upgrade:** `|who| async move { … who.username … }` becomes `|s| async move { … s.who.username
  … }`, and a form in the section gets `csrf::Csrf::hidden_input(&s.csrf)` — without which its POST
  was being refused. `ProfileSection` is `#[non_exhaustive]`; read its fields, don't construct it.

- **`Crud::new(db, base_path)` → `Crud::new(db)`.** There is no mount prefix any more: every link the
  UI renders is query-only and relative (`?page=2`), so it works on whatever path the app serves it
  from and the library never needs to know that path. Delete the second argument.

- **`Table`/`Form`/`Admin`: `render()` and `render_for(&headers)` → `render_for(&headers, &state)`,
  and they are now `async`.** Rendering reads rows, so it awaits; and the view (page, sort, filters,
  search, which row is being edited) arrives as a `ViewState` parsed from the request URL.

  ```rust
  // before
  let html = Admin::new(&engine).entity("post").render_for(&headers).await?;
  // after
  let state = ViewState::from_uri(&uri);                     // or ::default() for page 1, unsorted
  let html = Admin::new(&engine).entity("post").render_for(&headers, &state).await?;
  ```

  The `render()` variant (no headers, no gating) is gone: with no API behind the UI, `render_for` is
  the read enforcement point, and a render that couldn't consult the gate would be a way around it.

- **Writes need a route.** Each component gains `submit(&headers, ip, &body, &state)` — where
  `body` is the **raw request bytes** (`axum::body::Bytes`), since a CSV upload is a file — which the
  app calls from a `post` handler on the *same* path as the `get`; it returns `Outcome::Done(relative_url)`
  to redirect to, or `Outcome::Invalid(state)` to re-render with the validation messages and the typed
  values in place. Worked shape in [docs/CRUD.md](docs/CRUD.md#web-ui-ui) and all three examples.

- **`Table::format(column, js: &str)` → `Table::format(column, impl Fn(&Value, &Value) -> String)`.**
  A Rust closure returning HTML, called during render:

  ```rust
  // before
  .format("title", r#"(v, row) => `<a href="/post/${row.id}">${v}</a>`"#)
  // after
  .format("title", |v, row| format!(r#"<a href="/post/{}">{}</a>"#, esc(&row["id"]), esc(v)))
  ```

  Escaping is now the library's job to make easy (`crud::ui::esc`) rather than the app's to remember —
  the old line in `examples/adminpanel` interpolated database content into HTML unescaped, which this
  change closes by construction.

- **`Form::on_saved(js)` is removed.** It ran JS after a `fetch`; there is no `fetch`. `redirect()` and
  `saved_message()` cover what it was used for.

- **`time`: `time::JS` is removed and the module moves behind a new `tz` feature** (implied by `ui`).
  The selected zone now rides in a cookie and **the server formats**: `Tz::from_headers(&headers)`,
  `Tz::format`, `Tz::parse`, and `TzPicker::render(&tz, back)` posting to a four-line route of yours.
  The consequence worth having: **a CSV export now matches what is on screen**, which it could not when
  the zone was known only to the browser. `docs/TIME.md` is rewritten around this; `window.RL_TZ`, the
  Alpine `$store.tz` and `window.RLTime` are gone.

- **`time::ZONES` is replaced by configurable lists.** The offered zones are now
  `TzPicker::new()` (the default: UTC + Europe + the United States, from `zones_default()`),
  `.all_zones()` (everything the host's tz database knows, `zones_all()`), or `.zones(list)` — the
  usual case, a `Vec<String>` read from YAML/JSON/a settings table at startup. Building blocks:
  `ZONES_EUROPE`, `ZONES_US`, `EXCLUDED`, `is_excluded`, `Tz::known`.

  **The crate's own lists exclude the Russian Federation and Belarus** — the 28 zones IANA's
  `zone1970.tab` assigns to `RU` or `BY`, `Europe/Simferopol` included (that table lists it as
  `RU,UA`). This governs what the crate ships; `zones(…)` still takes an app's list as given, and
  `is_excluded` applies the same policy to it in one line.

  A configured name the host's database doesn't know is **dropped rather than offered** and reported
  by `TzPicker::unknown_zones()`, so a typo is a startup log line instead of an `<option>` that
  quietly means UTC.

- **`crud::csv_io::export` / `import` take `&[Column]` and a `&Tz`** instead of re-deriving columns from
  metadata JSON. The `csv` feature now implies `tz`.

- **`ui` implies the `axum` feature** (it parses request URLs and decodes posted bodies).

- Smaller: `LogicalType`, `Cardinality` and `FieldDisplay` lost their `Serialize` impls and
  `FieldDisplay::params` (all of it existed to cross the wire); `Column`, `Page` and `RowItem` gained
  `Debug`/`Clone`; `Engine::list` returns `Page` rather than `Value`, and `Engine::delete_where`
  returns `u64`; `Engine::new()` takes no arguments; `Accessor` is documented as a type-erasure seam
  rather than a stability promise.

### Added

- **Two new documents.** [`docs/MIGRATION-0.3.md`](https://github.com/tmshlvck/relativelylight/blob/v0.3.2/docs/MIGRATION-0.3.md) is the 0.2.x → 0.3.0 upgrade guide —
  every changed symbol, a compile-error cheat sheet, a full before/after, and what to do if you were
  publishing the JSON API. [`docs/APP.md`](docs/APP.md) is the cookbook the library was missing:
  page shell and nav bar, the login page, the admin's two handlers, dashboards, hand-written forms,
  multi-step workflows, and a pre-deployment checklist.
- **A `/dashboard` page in `examples/crud`** — counts read straight off `Engine::list` and a
  read-only `Table` embedded as a panel, demonstrating that a custom page and the admin read one
  model.
- **`crud::ui::ViewState`** — the URL *is* the view. `page`, `per_page`, `q`, `filter[name]`,
  `sort=a,b:desc`, plus `entity`, `new`, `edit` and `format=csv`. Every filtered, sorted, paginated
  table (and every open dialog) is therefore a linkable URL, where the previous design kept the same
  state in Alpine fields, `localStorage` and a URL fragment at once.
- **`TzPicker` always offers the caller's current zone and UTC**, prepending them if a configured
  list omits them. Without that, a `<select>` with no selected option shows its first entry, and the
  next submit would move the user to it.
- **A native `<dialog open>` create/edit form**, rendered server-side in the same response as the list
  — so a validation failure re-renders the dialog with the messages beside the fields and the
  operator's input still in them, rather than mapping a `422` body onto inputs in JavaScript.
- **`crud::ui::CSS`** — the ~40 lines Bootstrap 5 doesn't cover (mostly the dialog). Inline it once.
- **`crud::ui::esc`** — escape a JSON scalar for HTML, for `format` closures.
- **A read-only row view.** Every table offers a **View** action opening `?show=<pk>` — a dialog
  listing every published column, including the ones no form shows (a generated id, a hook-stamped
  `created_at`, the whole of a long text column). It renders through the same code as the cells, so
  labels, badges, timezones and `format` closures all apply; write-only columns are left out. It is
  also the only row view a caller who may not write gets at all. `Table::detail(false)` removes it.
- **Page sizes beside the pager**, as links — `Table::per_page_choices([…])` (default
  `[10, 30, 100, 250]`; empty hides them), and
  **`Table::per_page_max(n)`** — the largest page a table will fetch however large a `?per_page=`
  asks for, defaulting to `Table::DEFAULT_PER_PAGE_MAX` (**500**). `?per_page=100000000` was
  otherwise a cheap way to make a server read a whole table into memory and render it — and a page
  of `N` rows with `R` relation columns costs on the order of `N × R` queries, so the honest ceiling
  is far below what memory alone would allow. The clamp normalises the view state, so links carry
  the clamped number instead of propagating the greedy one, and an `Admin`'s nav links drop the page
  size the way they already drop the page, the search and the sort — it belonged to the table it was
  chosen on, whose ceiling isn't the next table's. Raise the cap per table with `per_page_max(n)`
  where the rows have no relations.
- **Narrow feature builds are warning-free.** Helpers shared between features (`urlform`,
  `multipart`, `Engine::csrf_ok`/`observe`) are gated to the features that actually call them, so a
  build with only `auth` — or only `crud` — no longer emits `never used` warnings from a library the
  app didn't write. CLAUDE.md's pre-release matrix now greps for warnings, not just errors.
- **`Admin::base("/admin")`** — address each model by **path** (`/admin/post`, `/admin/tag`) rather
  than by `?entity=post` on one page. Only the side panel's links change: everything inside a table
  is relative, so it resolves against whichever path the panel is served from, and a write still
  redirects to the list it came from. Still one route and one pair of handlers — the path parameter
  says which model. `examples/adminpanel` uses it, and `examples/crud`'s per-entity pages moved from
  `/ui/{slug}` to `/{slug}` (the `/ui` prefix was there to stay clear of the JSON API, which is
  gone).
- **An `Admin`'s shared filter now travels only where it applies.** A nav link carries it to a table
  that has the column and not to one that doesn't, and a filter that reaches a table whose entity
  can't honour it is ignored rather than passed to the backend — which previously refused the whole
  listing, so switching tables under a shared filter broke the panel. Every filter actually in
  force is chipped, declared by the table or not.
- **The search box submits itself**: two seconds after typing stops, or at once on Enter, taking
  focus back with the caret at the end so the reload it caused doesn't interrupt typing. The
  **Apply** button now exists only inside `<noscript>`, where it is the only way to submit a form
  whose other controls are text inputs.
- **The CSV import dialog names its two ways in** — "File import" and "Direct text import", each
  with its own button, separated by an "or" rule — so it reads as the either/or it is.
- **`csrf::enforce` reads the token out of a `multipart/form-data` body**, so a route that accepts
  an upload can sit behind the layer like any other — previously it rejected them, which made
  guarding a route with file uploads impossible. The body is held only up to **`Csrf::max_upload`**
  (16 MiB by default, configurable): the token lives in the body, so finding it means holding the
  body, and an unbounded read would let a request choose how much memory the process uses. Closes
  the one deliberate gap `docs/TODO.md` had carried since the feature shipped.
- **`Table::columns([…])`** — choose and order the columns the *table* shows, independently of the
  dialog's form (`fields`/`omit`) and of CSV. The usual case: a model with twenty columns and a
  console that needs five across the screen.
- **`Table::row_class(closure)`** — a CSS class per row, from the row: `table-danger` for overdue,
  muted for archived. Like `format`, a Rust closure rather than a string of another language.
- **`Table::fields` / `Table::omit`**, which `Form` already had: the dialog's form can now show a
  subset, in an order, with the same render-time refusal when a create couldn't be satisfied.
- **CSV in a toolbar menu, with a real import dialog.** Export and Import sit in a `<details>`
  dropdown (a disclosure, so no JavaScript is needed to open it), and "Import CSV…" opens
  `?import=1` — a dialog with two independent actions: **upload a file** or **paste the rows**.
  The upload is genuine `multipart/form-data` straight to the server: no script reads the file, so
  encoding, size and odd bytes are handled where they can be handled. A UTF-8 BOM is stripped and a
  file that isn't UTF-8 is refused by name rather than imported as mojibake. A refused import
  reopens the dialog with its per-row report *and* the rows back in the box.
- **A buffered `multipart/form-data` reader** (`multipart.rs`, `pub(crate)`, no new dependency): it
  reads the shape browsers post and refuses anything else — no boundary, a nameless part, a
  truncated body, an encoding it would have to decode. `submit` takes the `_csrf` token from a part,
  so uploads are CSRF-checked like every other write. (The `csrf::enforce` **layer** still doesn't
  parse multipart — don't put the UI's write route behind it if you allow uploads; see docs/TODO.md.)
- **`Outcome`-bearing writes report themselves once**, as a Bootstrap alert above the table: a
  delete redirects with `?done=deleted:17`, an import with `?done=imported:120,3`, and the next
  render turns that into "17 records deleted." / "120 records added and 3 updated from CSV." before
  dropping it. `crud::ui::Done` is the type. A create or an update reports nothing — the redirect
  already lands on the row it changed.
- **A validation message naming a column the form doesn't render is promoted to the dialog's
  banner** (`views: not allowed`) instead of vanishing. Field messages still render under their own
  input; `validate_row`'s cross-field messages still head the dialog.
- **`filter[<name>]=*` means "no filter"** — the value the toolbar's "all" submits. A `<select>`
  always submits something and the empty value was already taken (`filter[author]=` matches rows
  with *no* author), so "all" had been asking for the orphans. `*` is reserved for this.
- **A filter whose target is too large to list gets a text input, not a truncated menu**, and says
  how many values exist; a chip resolves a relation filter to its **label** (`Author: Ada Lovelace`)
  instead of showing the raw id.
- **Reads are gated.** `render_for` consults the model's gate for `List` (and `Read` when a dialog is
  open) and answers `401`/`403` — previously the API was the read enforcement point and the UI only
  hid buttons. `crud/gate_tests.rs` covers it.

### Changed

- **`examples/time` is removed; its content moved into `examples/crud`.** With the timezone policy
  reduced from ~120 lines of JavaScript to "which `Tz` your handler passes", the example's subject
  was four lines `examples/adminpanel` already showed. What was worth keeping — the rows straddling
  both 2026 DST transitions — is now the `event` table in `examples/model`, registered by
  `crud-example` and reachable at **`/event`**, with the picker in that example's navbar. Run
  `cargo run -p crud-example` where you ran `cargo run -p time-example`.
- **`WriteEvent::source` for the crud engine is now `"autocrud"`** (was `"crud"`). Cosmetic: the value
  is written into an app's audit table and read by people, and a bare `crud` names nothing in
  particular in an app that has CRUD screens of its own — `autocrud` is this crate's auto-generated
  one. A sink that just persists `ev.source` needs no change beyond expecting the new spelling
  alongside the old in rows already stored (nothing rewrites them).
- The `«` / `»` pager controls are always rendered, stepping by a tenth of the table (so they are
  plain previous/next on a short one) rather than appearing only past ten pages.
- Multi-key sorting is an explicit `+` affordance on each header instead of shift-clicking it.
- **`Auth::profile_extra` is demonstrated and documented** — it shipped in 0.2.1 and appeared in no
  example and no guide, which for the one hook an app uses to put *its own* sections (API tokens,
  preferences) on the profile page made it effectively undiscoverable. [AUTH.md §5](docs/AUTH.md) now
  covers it, and `examples/auth` renders its API-token rotate form there instead of on `/secret`,
  which is where a real app would keep it.
- **`examples/access_log` is now `examples/audit`** (`cargo run -p audit-example`), and it covers the
  *second* record an app keeps for itself. The request log is unchanged — the same two variants over
  `RealIp` — and beside it is a `WriteObserver` registered on **both** `Crud::on_write` and
  `Auth::on_write`, printing one line per committed write with the actor, the address and a per-field
  diff of `before`/`after`. The `observe` module had no runnable example at all until now, which was
  a gap in the one seam an app is most likely to need on day one. The example also makes two
  practical facts visible: a sink is `async` and runs *inside* the request, and resolving the actor
  means calling `Auth::identify` from a sink built before `Auth` was (a `OnceLock` closes the loop).
  Every page in it — its own, and the library's login and profile pages via `login_shell` /
  `profile_shell` — now goes through one Bootstrap-loading wrapper. Its predecessor styled nothing,
  which was harmless while the example's only output was the terminal and actively misleading once
  there were forms to use: `auth` renders a rejected password change as
  `<div class="alert alert-danger">`, and with no stylesheet loaded that is plain black text in the
  middle of the form. The message was always there; nobody could see it.
- **`examples/auth` gains an accounts panel** at `/admin` — `auth`'s own `auth_user` / `auth_group` /
  lockout tables registered as ordinary models behind `GroupReadWrite`, rendered by `crud::ui::Admin`.
  The library ships no registration page on purpose, so *somebody* has to make the second account, and
  nothing showed how. Includes the `user.relate(&group)` declaration that makes group membership
  editable — without it a panel can create an account it cannot give any permissions to, which is
  what `examples/adminpanel` did. The example now enables the `ui` feature; that `auth` builds and
  runs without `crud` is asserted by CLAUDE.md's feature matrix rather than by an example.
- **New: [AUTH.md §5j](docs/AUTH.md), "Where accounts come from".** The four routes an account can
  come into being by (operator, SSO auto-registration, boot seeder, break-glass), why there is no
  registration page, how to write one anyway, and the four load-bearing lines of an accounts panel.
  The policy was implicit in the API before; now it is written down.
- **The documents moved out of the project root.** `TODO.md` → [`docs/TODO.md`](docs/TODO.md),
  `SORTFILTER.md` → [`docs/SORTFILTER.md`](https://github.com/tmshlvck/relativelylight/blob/v0.3.2/docs/SORTFILTER.md), and `MPA_MIGRATION.md` →
  [`docs/MIGRATION-0.3.md`](https://github.com/tmshlvck/relativelylight/blob/v0.3.2/docs/MIGRATION-0.3.md), which absorbed the `MPA.md` plan as its appendix
  — the reasoning for the rewrite, the recorded decisions, and the seven places the result differs
  from what was planned. The root now holds `README.md`, `CHANGELOG.md`, `CLAUDE.md`/`AGENTS.md` and
  the licence. Nothing in the crate's API is affected; external links to the old paths are not.
- **`crud::ui` is ten modules instead of one 1,800-line file** — `table.rs`, `form.rs`, `admin.rs`,
  the shared write path (`write.rs`), the render-time refusals (`checks.rs`) beside the existing
  `state`/`render`/`widgets`/`decode`. Pure code motion: no behaviour, no public item, and no test
  changed.
- **`crud::ui::Fmt` and `crud::ui::RowClass` are `pub(crate)`.** Both are internal aliases for the
  boxed closure shapes `Table::format` and `Table::row_class` store; the builders take `impl Fn(…)`,
  so no public signature ever named them. (Neither existed in 0.2.1 — they arrived with the rewrite
  in this release and are being kept private from the start rather than exported by accident.)

## [0.2.1] — 2026-08-06

Sorting and filtering, in both the API and the admin UI — driven by what a records-management console
needs: order the table by the *zone* column, and work inside one zone at a time.

### Added

- **`filter[<name>]=<value>`** — exact-match filtering on the list and bulk-delete routes. `<name>` is
  a column **or a to-one relation** (`filter[author]=7` matches `author_id = 7`, so a caller stays in
  the vocabulary the metadata publishes); an empty value matches rows that have none (`IS NULL`).
  `search[<col>]=<term>` is the explicit spelling of the existing substring search. Brackets can't occur
  in a column or relation name, so the namespace can't collide with one — and OpenAPI describes both as
  `deepObject` parameters, so Swagger UI renders real inputs for them.
- **Sorting by a relation's label.** `?sort=author` left-joins the target and orders by the column its
  label comes from, so the order matches what the cells show rather than the foreign key behind them.
  Requires the target to know that column: **`MetaModel::label_column(col)`** declares it, and at
  registration an existing `row_label` closure is *probed* once, so the common one-column closure keeps
  working unchanged. A label that isn't a single column, a to-many, or an N:M reports
  `sortable: false` and 400s an attempt, rather than ordering by a guess.
- **`sortable`** on every published column in the metadata, so a UI knows which headers to activate.
- **Admin UI: sortable headers** (asc → desc → off, shift-click for a secondary key) and
  **`Table::sort` / `sort_desc`** for the initial order. A `.sort()` naming a column the API won't
  order by is a render-time error, not a header that fails on first click.
- **Admin UI: filters.** `Table::filter(name)` adds a control to the toolbar, left of the search box
  (dropdown, enum options, Yes/No, or a live search box for a large relation target);
  `Table::fixed_filter(name, value)` pins one with no control, showing it as a chip instead. The choice
  reaches the listing, the **CSV export** and **"delete all matching"** alike, and pre-selects the value
  when creating a row.
- **`Admin::filter(name)`** — one filter applied to every listed table that has that column, its control
  rendered in each of those tables' toolbars (only one table is visible at a time, so there is one
  control on screen) and changes propagated to the rest. Remembered in `localStorage` and mirrored to
  the URL fragment so a filtered admin can be linked to; the target list is fetched once per page.
  Tables without the column ignore it. This is what makes an admin of many same-shaped tables usable.

### Fixed

- **Paginating an unsorted or tied listing could repeat and skip rows.** There was no fallback
  `ORDER BY`, so the order *within* a tie was the database's choice and needn't be the same for the
  page-1 and page-2 queries. The primary key is now appended as a final sort key, making every ordering
  total. `NULL`s now sort last on every backend (SQLite put them first on `ASC`, PostgreSQL last).
- **`?<col>=<value>` on a non-text column now answers 400** instead of a wrong answer or a crash. It
  became `<col> LIKE '%value%'`, which on SQLite matched too much (`?zone_id=3` also matching 13, 30 and
  103) and on PostgreSQL was a type error (a 500). Use `filter[<col>]` for an exact match. Text columns
  are unchanged.
- Repeated query parameters no longer drop all but the last: the list handlers took a `HashMap`, so
  `?search[a]=x&search[b]=y` silently applied only one condition.

## [0.2.0] — 2026-08-01

This cycle turns security defaults *on*, which is a behaviour break for anything already using `auth`:
CSRF on the auth forms, a database-backed login lockout, re-authentication before a sensitive change,
sessions bounded on two clocks, TOTP recovery codes and a replay guard, a password policy, and one
**mandatory** middleware (`resolve_real_ip`) so everything that names a client names the same one.

### Breaking

- **`FieldDisplay` gained variants and lost `Eq`.** It's the home of the new
  [widget overrides](docs/CRUD.md#widget-overrides--picking-the-form-input-per-field), so it now carries
  parameters (`Textarea { rows }`, `Range { min, max, step }`) — and `Range`'s `f64`s mean `Eq` can no
  longer be derived (`PartialEq` remains). It was already `#[non_exhaustive]`, so a `match` on it already
  needed a `_` arm. The **wire format is unchanged** for existing users: `display` is still the plain
  lowercase tag (`"datetime"`), with parameters in a new sibling `widget` object.
- **`.datetime()` on a non-integer column is now refused at render time** rather than producing a picker
  that reads the value as `NaN`. It has always required an `Int` of Unix seconds (that's what the picker
  writes back); this only says so out loud, naming the field. If a model has it on a text/`DateTime`
  column, that form was already broken.
- **`auth`'s own forms now require a CSRF token.** `POST /login`, `/login/totp`, and every `/profile*`
  write verify a double-submit token before anything else and answer `403` without it. The rendered
  fragments carry it, so a browser is unaffected — a **script that posts to `/login`** must now read the
  `rl_csrf` cookie and echo it in the `_csrf` field or the `X-CSRF-Token` header. (`9b97e02`)
- **`Auth::new` takes a second argument**: `Auth::new(db, Lockout { .. })`. The brute-force brake is
  mandatory and no longer a builder call — `Lockout::default()` is 10 failed logins per account and 100
  per source address, both for 15 minutes, with the socket peer untrusted. `login_limit`,
  `login_limit_per_ip`, `attempt_limit_per_ip`, `no_login_limit`, `clear_login_attempts` and
  `attempts()` are **gone**; the replacements are the config struct and
  `Auth::{username_lockout, ip_lockout}`. Tests or tooling that hammer `/login` set `username_after: 0`.
- **The counters live in the database**, in two new tables (`auth_username_lockout`, `auth_ip_lockout`,
  both in `table_create_statements`) instead of a process-local map. They survive restarts, are shared
  by every replica, and — the point — an operator **unlocks by deleting a row** in the ordinary admin
  panel, gated and audited like any other write, instead of restarting the service. An app with its own
  migrations needs a step for the two tables.
- **Only the unauthenticated checks are braked now.** `POST /login` and `POST /login/totp` count against
  the account and the address; the **profile password check and 2FA enrolment no longer count at all** —
  the caller there is authenticated, which is a session-theft problem, and counting it let a stolen
  session lock the real user out of logging in.
- **Nothing is scheduled by the crate.** Expired sessions and expired lockout rows are cleared by
  `auth::prune(&db, &lockout)`, which the **app** must call (startup + its own periodic loop). Previously
  the in-memory counters swept themselves; sessions were never cleaned at all.
- **`Lockout` is `Clone`, not `Copy`** (it carries the whitelist), and `auth::prune` takes it by
  reference — `clone()` it if you both construct `Auth` and keep a copy for a prune loop.
- **`auth::set_password` is a reset, not an upsert.** An unknown username is now an `Err` instead of
  creating an account, and it no longer sets `is_active = true`, so a password reset can't silently
  re-open a disabled account. Use `create_user` to create, or the new `reset_admin_access` for
  break-glass recovery. (`a4f14a7`)
- **An empty string submitted for a nullable column is stored as `NULL`**, not `""` (text / uuid / date
  / datetime; `NOT NULL` columns keep `""`). Opt out per field with `blank_is_null = false`. (`8419948`)
- **One middleware is now required: `middleware::resolve_real_ip`.** It resolves the caller's address once,
  at the outermost layer, into a `RealIp` request extension; `auth`'s login routes and the `crud` write
  handlers read it and answer `500` (naming the missing layer) without it. Add it, outermost, and serve with
  connection info:
  ```rust
  use axum::middleware::{from_fn, from_fn_with_state};
  use relativelylight::middleware::{resolve_real_ip, TrustProxy};

  let app = app
      .layer(from_fn(my_access_log))                                     // inner: your own, if any
      .layer(from_fn_with_state(TrustProxy(cfg.trust_proxy), resolve_real_ip)); // OUTERMOST
  axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await?;
  ```
  `Router::layer` wraps, so the **last** layer added runs **first**.
- **`Lockout::trust_proxy` is gone** — the flag moved to `TrustProxy` on the middleware, where a
  request-level concern belongs. Delete the field from your `Lockout { .. }` and pass it to the layer.
- **`Auth::client_ip(closure)` is gone**, with no replacement hook — and none is needed. A topology stranger
  than one proxy (a CDN, `CF-Connecting-IP`) is served by writing your own middleware that inserts the same
  `RealIp` extension; every consumer then reads it without knowing anything changed. That's four lines
  instead of a config surface, and it works for consumers `Auth` never knew about.
- **`net::client_ip` moved to `middleware::client_ip`** — resolution is the middleware's job, so the policy
  lives with it. `net` keeps the address *vocabulary* both it and the lockout need (`canonical`,
  `canonical_net`, `parse_nets`, `in_nets`).
- **`observe::WriteEvent::peer` → `client_ip: IpAddr`** — already resolved, so an audit row records the same
  address the lockout counted and your request log printed, instead of each observer re-deriving one from
  `headers` and a proxy policy it had to know about.
- **Strongly recommended for your own code**: delete whatever you use to resolve a client address and read
  `RealIp` instead — extract it in a handler, take it in your own request-log middleware, or read
  `WriteEvent::client_ip` in an observer. Every example in this repo did exactly that, and it fixed real
  bugs in them: they logged the socket peer while the lockout counted the forwarded hop, so a log line and
  the event it described named different clients.
- **A new table, `auth_totp_recovery`** (§5i), in `table_create_statements` — an app with its own
  migrations needs a step for it. Don't register the entity in an admin panel: every row is a hash of a
  credential. Codes are issued *with* an enrolment, so an account that enrolled under an earlier version
  has **none** until it generates a set from `/profile` — where the section says so plainly. Nothing
  backfills them, deliberately: a set appearing mid-login would be a worse surprise than an honest
  "None left", and `recovery::issue` is there for an app that wants to do it itself.
- **Two new columns on existing auth tables.** `auth_session.last_seen_at` (the idle clock) and
  `auth_user.totp_last_step` (the TOTP replay guard). `auth::migrate` only ever *creates* missing tables,
  so an existing database needs the `ALTER TABLE`s itself:
  ```sql
  ALTER TABLE auth_session ADD COLUMN last_seen_at BIGINT NOT NULL DEFAULT 0;
  ALTER TABLE auth_user    ADD COLUMN totp_last_step BIGINT NULL;
  ```
  With `DEFAULT 0` every existing session reads as idle-expired and everyone signs in once more — the
  safe direction. Backfill `last_seen_at` to "now" instead if you'd rather not. If you register
  `auth_user` in an admin panel, mark the new column `hidden` (see `examples/adminpanel`).
- **Sessions now expire when idle**, after 8 hours by default, *inside* the unchanged 7-day absolute
  lifetime. `Auth::session_ttl_secs` keeps its exact meaning (the absolute deadline, and the cookie's
  `Max-Age`); the new clock is `Auth::session_idle_secs`, and `session_idle_secs(0)` restores the old
  behaviour exactly. Both are enforced by `Auth::identify`.
- **Completing the TOTP second factor changes the session id.** `POST /login/totp` now issues a new
  session and deletes the half-authenticated one instead of promoting it in place. A browser follows the
  `Set-Cookie` and notices nothing; a **script that holds the cookie value across the 2FA step** must
  re-read it from the response.
- **Changing a password signs out that user's other sessions**, and a manager's reset at
  `POST /profile/{id}` signs out *all* of the target's. Previously a stolen cookie survived the password
  change meant to evict it. A script that keeps a session across its own password change must re-read
  the cookie (`POST /profile` returns a replacement).
- **A TOTP code can only be used once** (RFC 6238 §5.2). Codes were valid for their whole ±1-step window,
  about 90 seconds, however many times they were presented. A replayed code is now refused exactly like a
  wrong one — and, deliberately, is *reported* like one, so a captured code isn't confirmed as genuine.
  Test suites that reuse one code for two logins in the same 30-second step will need a fresh code.
- **Four routes now require re-authentication** — a `current_password` **or** a `totp_code` in the same
  request: `POST /profile/totp/disable`, `POST /profile/totp` (enrolment), and the manager's
  `POST /profile/{id}` and `POST /profile/{id}/totp/disable` (which take the **manager's own** factor, not
  the target's). Without one they answer `403` and change nothing. The rendered forms carry the inputs, so
  a browser is unaffected; **a script posting to any of those must add the field**. `POST /profile` already
  required the current password. `POST /profile/sessions/revoke` deliberately does not — it only removes
  access, and someone evicting an intruder shouldn't be slowed down. An account with **no local factor**
  (any SSO login) passes unchallenged, since there is nothing to ask it for and refusing would lock SSO
  administrators out of the manager pages permanently — see AUTH.md §5h for that limit and why re-auth via
  the IdP is the real fix. A TOTP code used to re-authenticate is **spent**, so it can't then be used to
  log in.
- **`POST /profile` and `POST /profile/{id}` now enforce a password policy**, at
  `PasswordPolicy::recommended()`: at least 12 characters, not a common value, no six-character run, and
  not containing the account's own username. A password your users could set before may be refused now.
  `Auth::password_policy(None)` restores the old behaviour exactly; `PasswordPolicy::nist_minimum()` is
  the gentler middle (8 characters, still screened). Note that the **admin UI / JSON API is not covered
  automatically** — that's a `crud` field validator you wire per model (AUTH.md §5g), and leaving it
  unwired leaves an operator-facing way around the rule. Tests and seeders that set short passwords
  through `create_user` / `set_password` are unaffected: the policy governs typed input, not code.
- **`crud::ColumnMeta` is renamed `crud::Column`.** The type describes one entry in an entity's published
  shape, and the wire has always called those `columns` (`_meta` emits
  `"columns": [{ "kind": "field" | "relation", … }]`), so the Rust name now matches the payload a reader
  cross-references. "Meta" was actively misleading: it suggested kinship with `MetaField`/`MetaModel`, which
  are the config you *write*, where this is the description the engine *publishes*. Only an `Accessor`
  implementation or a caller of `Engine::columns` touches it, and neither exists outside this crate today.
- **`Column::Field` gained `required`, and the engine enforces it.** Introspected as NOT NULL + no default
  declared on the entity + not the primary key. A **create** that omits such a field, and any write that
  sends an explicit `null` for one, is now `422 {"fields":{"x":"required"}}`. Previously the write reached
  the database, which rejected it, which surfaced as a **`500` carrying the database's own error text** —
  wrong status, nothing for a form to highlight, and the schema leaked to the caller. Absent on **update**
  is still fine (that means "leave it alone"), and `""` still satisfies a NOT NULL text column, since
  `required` means *present*, not non-empty.
  Two escapes where introspection can't know better: `field("x").required = false` for a database-side
  default the entity doesn't declare, and `read_only`/`hidden`, which exempt a field automatically because
  a caller then can't supply it. **That last one is the upgrade risk**: an entity whose `NOT NULL`
  `created_at` is filled by an `ActiveModelBehavior::before_save` hook must be marked `read_only`, or
  creates through the API/admin form will start failing. Both examples already do.
- **CSV import is all-or-nothing.** Previously best-effort: a file that failed on line 40 left the first 39
  rows applied, and you had to work out which. Now one backend transaction covers the file, validation runs
  across every row *before* it opens (so four bad cells come back as four errors in one pass, each naming its
  line and column), and a database-level failure mid-apply rolls back everything before it. The
  `ImportReport` shape is unchanged; what changed is that `created`/`updated` are `0` whenever `failed > 0`.
- **`Accessor` gained `write_batch`**, with a default implementation, so this is additive for anyone
  implementing the seam — but the default is **not atomic** (it applies rows one at a time and stops at the
  first failure), because a transaction lives below the seam and only a backend can open one. Override it if
  yours can; the SeaORM backend does. `Error` gained `BatchRejected(Vec<(usize, Error)>)` — free, now that
  `Error` is `#[non_exhaustive]` — and `Error::one_line()` flattens a validation failure into
  `field: message; field: message` for per-row reports, replacing a private helper in the CSV module.
- **`Column::Field` gained `options`, and enum columns are now a closed set.** Introspected from
  `ColumnType::Enum`, so a Postgres/MySQL enum needs no per-model code: the variants become a `<select>` in
  the admin form, an `enum` in the OpenAPI schema, and a membership check on write
  (`422 {"fields":{"status":"must be one of: …"}}`). Previously such a column was a free-text input that
  accepted **any** string — which the database then rejected with a `500` on a real enum column, or silently
  stored as a typo where the "enum" was text. Declare it by hand for the common SQLite shape, where a
  `DeriveActiveEnum` with `db_type = "String"` leaves nothing to introspect:
  `model.field("status").options = vec!["draft".into(), …]` — which works on any column, so it is also how
  you close a set the database doesn't model as an enum.
- **The public data types are `#[non_exhaustive]`**, so that *this* is the last release in which adding a
  field or a variant to them is a breaking change. Affected: `Lockout`, `Identity`, `MetaField`,
  `MetaRelation`, `ListQuery`, `ValidationErrors`, `Page`, `RowItem`, `PasswordPolicy`, `WriteEvent`, and
  the `Error`, `ColumnMeta`, `LogicalType` and `FieldDisplay` enums. What that means for you:
  - a **struct literal** from outside the crate no longer compiles. Build from `Default` (or the
    constructor) and assign, or use a builder: `Lockout::default().accounts(5, 300).addresses(15, 300)` —
    the two new fluent setters — replaces `Lockout { .. }`. `Identity::new`, `Page::new` and
    `RowItem::new` are new for the same reason; `ValidationErrors::new` already existed.
  - a **`match`** on `Error`, `ColumnMeta`, `LogicalType` or `FieldDisplay` needs a `_` arm.
  Deliberately *not* marked: `RealIp` and `TrustProxy` (an app constructs those — a custom
  address-resolving middleware inserts a `RealIp`, which is the documented escape hatch), `SsoButton` (an
  app builds its own button list before `Sso` exists), the SeaORM entity `Model`s (the derive needs them
  exhaustive; `ActiveModel` is the write path anyway), and `Operation`/`Decision`, which are closed sets by
  design — forcing a wildcard arm on a three-variant `Decision` would cost every gate author something for
  no expected gain.
  One limit worth knowing: `#[non_exhaustive]` on `ColumnMeta` covers new **variants**, not new **fields**
  in `ColumnMeta::Field`. Marking a *variant* non-exhaustive would stop an out-of-crate `Accessor` from
  constructing one at all, which is that trait's whole job — so the planned `required` / enum `options`
  additions are still a source break for an external backend or an exhaustive match. Making that free
  needs each variant's payload moved into its own non-exhaustive struct, which is worth doing the day a
  second backend exists.
- **Source-level:** `MetaField` gained public fields (`nullable`, `blank_is_null`) and
  `crud::Column::Field` (then `ColumnMeta`) gained `nullable` — struct-literal construction and exhaustive matches need
  updating, which matters if you implement the `Accessor` seam yourself. `crud::Error` gained a `Csrf`
  variant. `session::Model` and `user::Model` each gained a public field (above), so struct-literal
  construction of those needs updating too.

### Added

- **Per-field widget overrides** — pick the form input where the column type alone can't know better:
  `MetaField::textarea(rows)`, `.radio()`, `.range(min, max, step)`, `.email()`, `.url()`, joining the
  existing `.datetime()`. **Only the form input changes**; cells keep rendering the plain value (`datetime`
  aside), because a table row is no place for a slider. See
  [CRUD.md → Widget overrides](docs/CRUD.md#widget-overrides--picking-the-form-input-per-field);
  demonstrated in `examples/crud` (post `body` → textarea, `views` → slider, `status` → radio group;
  author `email`/`homepage` → email/url inputs).

  These needed **no new field** on `MetaField` or `Column::Field`: `display: Option<FieldDisplay>` was
  already the presentation override, so the widgets are variants of *that* — which is why the `Accessor`
  seam is untouched (an enum variant is free where a struct field would have been a break).

  **A widget that can't render its column is a render-time error naming the field** — a `.radio()` with no
  `options`, a `.range()` on text, a `.textarea()` on a number, a `.datetime()` on a non-integer column —
  rather than a form quietly showing a different input than the model asked for. Both `Form` and `Table`
  check it. `email`/`url` are conveniences, not controls: pair them with `validate::email` / `validate::url`,
  which is what runs for a caller hitting the JSON API directly.
- **`crud::ui::Form`** (feature `ui`) — a **standalone create/edit form** for one entity, for the app's
  own pages rather than the admin panel: a signup form, a "new ticket" screen, a settings page. It reads
  the same published metadata as the admin, so the widgets, required markers, enum dropdowns, relation
  pickers, datetime handling and inline `422` errors come with it. Builders: `edit(id)` (edit instead of
  create), `fields([…])` / `omit([…])` (subset **and order** — a user-facing form is not an admin form),
  `title` / `description` / `heading`, `submit_label` / `saved_message` / `cancel(href)`,
  `redirect(url)` (with `{id}` substituted from the saved row), `on_saved(js)`, `picker_threshold`,
  `dom_id`. `render_for(&headers)` is gate-aware — `Err(Unauthorized)` → `401`, `Err(Forbidden)` → `403`
  — so a caller who couldn't submit isn't shown a form. See
  [CRUD.md → `Form`](docs/CRUD.md#form--a-standalone-createedit-form); worked example in `examples/crud`
  at `/post/new` and `/post/{id}/edit`.

  `Form` **refuses to render a form that couldn't work**, naming the column: an unknown field name, a
  `read_only` one, or a *create* that omits a column the engine requires. Note a column `default` does
  **not** excuse a required field from being rendered — `MetaField::default` is a *create-form* default,
  so it pre-fills the input (and drops the `*`) but is never applied server-side, meaning an unrendered
  field simply isn't sent.

  `Form` and `Table`'s modal are now **one implementation** behind two shared templates (widgets in
  `_form_fields.html`, behaviour in `_form_core.html`), so a fix or a new widget lands in both. No change
  to `Table`'s or `Admin`'s API or output.
- **`Engine::decide(slug, op, &headers) -> authz::Decision`** — the gate's actual decision, where
  `Engine::permits` collapses it to a bool. For code that needs to tell "log in" from "not for you";
  `permits` is now a thin wrapper over it and behaves identically.
- **`csrf` module** (feature `csrf`, implied by `auth`) — the double-submit token from AUTH.md §7:
  `Csrf::{issue, ensure, token, verify, clear_cookie, hidden_input}`, `Auth::csrf()`,
  `Auth::csrf_cookie_name()`, and `Crud::csrf(..)` / `Engine::set_csrf(..)` to require
  `X-CSRF-Token` on API writes (off by default; `Authorization`-bearing requests are always exempt).
  `crud::ui`'s tables add the header to their write `fetch` calls automatically.
- **`auth::lockout`** (AUTH.md §5e) — the brake, as two DB-backed counters with deliberately separate
  types: `UsernameLockout` (by account name) and `IpLockout` (by source address), configured by the
  `Lockout` struct on `Auth::new`. `locked` / `record_failure` / `clear` / `prune`, all async. A failure
  upserts a row unless the key is already locked (so a lock can't be held open); a key is locked while
  `failures >= after` and `last_failure_at + duration > now`.
- **`Auth::username_lockout()` / `Auth::ip_lockout()`** — the same counters, for the credential checks an
  app makes *itself* (API tokens, HTTP Basic on a machine endpoint). One account has one budget across
  every surface, and one row delete frees all of them. Worked example: `examples/auth`'s
  `GET /api/whoami`.
- **`Auth::prune()`** — one housekeeping call for dead sessions (**both** clocks) *and* expired lockout
  rows, scheduled by the app (both examples run it hourly). The free `auth::prune(&db, lockout)` still
  works but sees only the absolute session deadline, since it has no `Auth` to read `session_idle_secs`
  from; prefer the method.
- **`relativelylight::middleware`** — `resolve_real_ip` (above), the `RealIp` extractor and `TrustProxy`.
  That is the whole module: **this crate does not log.** It writes nothing to stdout or stderr anywhere,
  so a request log is the app's, built on the `RealIp` this layer resolves. An `access_log` middleware
  existed earlier in this cycle and was removed before the tag — it never shipped, so nothing to migrate.
  Reasoning: the thing is a dozen lines, the dozen differ per app (a `tracing` event or a line on stderr;
  the query string or just the path; a **level** you can turn down on a chatty endpoint — the one thing a
  hardcoded `eprintln!` can never give you), and shipping one shape would have put a logging dependency in
  a library to decide none of it. `resolve_real_ip` stays because it is the opposite case: mandatory,
  security-relevant (right-most `X-Forwarded-For`), and coupled to `auth`, which fails without it.
  **`examples/access_log`** is the replacement — runnable, in two variants, including one that names the
  signed-in user, which a library layer structurally cannot do.
- **`csrf::enforce` — the CSRF check as a layer**, so an app's own unsafe routes don't each call
  `Csrf::verify`: `.layer(from_fn_with_state(auth.csrf(), relativelylight::csrf::enforce))`. Safe methods and
  `Authorization`-bearing requests pass; otherwise it takes the `X-CSRF-Token` header, or — for
  `application/x-www-form-urlencoded` bodies under 64 KiB — the `_csrf` field, buffering the body and handing
  it to the handler intact so a plain MPA `<form>` post needs nothing from the handler. Multipart bodies are
  deliberately not parsed (an upload shouldn't be buffered to find a token); send the header there.
- **`Auth::csrf_rejection(closure)` / `Csrf::on_reject(closure)`** — render the CSRF `403` in your own shell
  instead of the built-in bare page. One closure covers the library's forms *and* `csrf::enforce`, because it
  travels on the `csrf()` handle; it does not apply to the `crud` JSON API, which is answering a machine.
  `Csrf` keeps its `Debug` (hand-written now, since a closure can't be derived through).
- **`auth::recovery` — TOTP recovery codes.** Ten single-use codes, issued **with** the 2FA enrolment and
  shown once, submitted in a `recovery_code` field at `POST /login/totp` when the authenticator isn't
  available (no new login route; a recovery login lands on `/profile`, since re-enrolling is what that user
  needs next). Regenerate at `POST /profile/totp/recovery`, which is re-authenticated and invalidates the
  previous set; the profile page reports how many are unused and says so loudly at ≤ 3. Turning 2FA off
  deletes them. `recovery::{issue, consume, remaining, clear}` if your own code needs them.
  Hashed with **SHA-256 rather than argon2**, deliberately: the codes are machine-generated with ~49 bits
  of entropy, so a slow hash buys nothing against enumeration while costing the defender up to ten argon2
  verifications (~190 MiB, most of a second) per attempt on the *unauthenticated* login path — a single
  hash makes it one indexed lookup instead. The hash is domain-separated by user id. A recovery code
  deliberately does **not** satisfy re-authentication (§5h): it gets you in, it doesn't license removing the
  factor it bypassed.
- **`Auth::reauthenticate(&who, password, totp_code)` / `Auth::can_reauthenticate(&who)`** — the
  confirm-it's-you check the module applies to its own sensitive routes, exposed so an app can gate **its**
  destructive actions the same way (delete an account, rotate a token, export a dataset). Returns a message
  fit to render; a fresh code is preferred over a password (it proves presence, where a password may have
  been autofilled) and is spent when accepted. `can_reauthenticate` is `false` for an account with no local
  factor, for a UI hint. `examples/auth` gates `POST /api-token/rotate` on it — the pattern to copy,
  including returning the refusal before anything is written. AUTH.md §5h.
- **`validate::PasswordPolicy` + `validate::password(policy)`** — password strength as a reusable
  predicate: **length-first with composition rules off**, per NIST SP 800-63B (requiring
  `upper + digit + special` gets you `Password1!`, so it costs usability and buys nothing a cracking
  ruleset doesn't already cover). Presets `nist_minimum()` (≥ 8), `recommended()` (≥ 12, the `Default`)
  and `legacy_composition()` (≥ 12 plus the character classes, for audits that insist), plus
  `from_level(1|2|3)` to map a config integer. Every preset also bounds the **maximum** length (the value
  reaches argon2, so an unbounded input is a CPU bill), rejects control characters, screens a built-in
  list of common values (matched whole after folding, tail-stripping and undoubling, so `Password1!` and
  `passwordpassword` are caught) plus your own `blocklist` words as substrings, and rejects one repeated
  character or any run of six consecutive characters. Spaces, punctuation and emoji are all allowed;
  nothing is truncated.
- **`Auth::password_policy(..)` / `Auth::password_check(..)`** — the policy applied to `POST /profile`
  **and** a manager's `POST /profile/{id}`, with the account's **username** as a context word (a
  cross-field check no single-field validator can do). **On by default** at `recommended()`; opt out with
  `password_policy(None)`, another preset, or your own closure. It governs *typed input only* —
  `create_user`/`set_password`/`make_admin`/`reset_admin_access` are unaffected, so a seeder or
  break-glass CLI still sets whatever the operator says. The admin UI / JSON API is a **separate** wiring
  (`field("password_hash").validate_str(validate::optional(Box::new(validate::password(policy))))`); skip
  either surface and it becomes the way around the other. `examples/adminpanel` drives both from one
  `PASSWORD_LEVEL` env value, `0` switching them off together. See AUTH.md §5g.
- **`Auth::session_idle_secs(secs)`** — the idle session clock (default 8 hours, `0` to disable), backed
  by `auth_session.last_seen_at` and refreshed lazily (at most once a minute per session, so resolving an
  identity stays a read on almost every request). AUTH.md §5f.
- **`Auth::revoke_sessions(user_id)` / `Auth::revoke_other_sessions(user_id, keep)`** — sign a user out
  everywhere, or everywhere but here. Call them when *your* code decides a user's sessions are void (an
  account you disabled, a group sync that removed access, an operator's force-logout button).
- **"Sign out other sessions" on `/profile`** (`POST /profile/sessions/revoke`) — the self-service form of
  the above, CSRF-checked like every other unsafe auth route. If your app already routes that path,
  rename it: axum panics on an overlap when `auth.routes()` is merged.
- **`relativelylight::net`** — client-address resolution, the real-ip work AUTH.md §4
  promised: `net::client_ip(trust_proxy, headers, peer)` picks the socket peer or the **right-most**
  `X-Forwarded-For` hop (falling back to `X-Real-IP`) and collapses IPv4-mapped addresses, so one client is one key
  across your logs, audit rows and limits. `Lockout::trust_proxy` feeds it for the login routes, and
  `Auth::client_ip(closure)` overrides it for stranger chains (several hops, a CDN header). The module
  also carries the CIDR helpers that go with an address — `parse_nets`, `in_nets`, `canonical_net` —
  which match across both families and the IPv4-mapped form.
- **`Lockout::ip_whitelist`** — CIDRs that are never counted and never locked out (an office range, a
  monitoring probe, a NAT a fleet shares), on every surface at once. No username equivalent, on
  purpose: an account that can never lock is an account that can be guessed at forever.
- **`auth::reset_admin_access`** — break-glass admin recovery for a `--set-admin-pw`-style flag: sets
  the password, re-activates the account, clears TOTP, ensures admin-group membership, and refuses SSO
  accounts.
- **Blank-tolerant accessors on `user::Model`** — `sso_key`, `is_sso`, `totp_key`, `has_totp`,
  `pending_totp_key`, plus `auth::normalize_blank_user_columns(&db)` to tidy rows already stored with
  `""`.
- **Nullability in the metadata** — introspected from `ColumnDef::is_null()`, exposed as
  `"nullable": true` in the entity metadata and as an OpenAPI 3.1 type union
  (`"type": ["string","null"]`), and used by the admin form to send `null` for an empty nullable input
  and to mark NOT-NULL-without-default columns with a `*`.
- **The admin create/edit modal is a real `<form>`** — <kbd>Enter</kbd> saves, and a browser's password
  manager gets one clean save prompt instead of re-offering the previously created account's password.
- **A `--set-admin-pw` break-glass flag in `examples/adminpanel`** too, so both auth-using examples
  demonstrate the same discipline: one `ADMIN_GROUP` constant drives the gate, `Auth::admin_group`, the
  boot-time seeder *and* the recovery path (they must never drift apart — an "admin" outside the group
  the gate checks can't administer anything).
- **An SSO callback test suite** (`auth/sso_tests.rs`, feature `sso`) — the shipped OIDC client driven
  against a **fake identity provider** on a loopback port (real discovery over HTTP, real RSA signatures),
  so the callback's rejection paths run in CI: no transaction cookie, forged/truncated/missing `state`, a
  transaction cashed in at another provider, and ID tokens signed by an untrusted key or carrying the wrong
  audience, wrong issuer, an expired `exp`, or another nonce — plus disabled, local, and wrongly-bound
  accounts. A live IdP can't produce those cases; that's why the fake one exists. See AUTH.md §10a.
- **Negative-path test suites** (`auth/security_tests.rs`, `crud/gate_tests.rs`) — the shipped routers
  driven over in-memory SQLite, asserting the rejections: bad credentials, unusable sessions, wrong
  TOTP codes, non-manager profile writes, every gate preset's decision, and that a denied request never
  reaches the backend. See AUTH.md §10a for what they cover and what they deliberately don't.

### Fixed

- **The crate didn't compile with `auth` but without `axum`** — which is what `examples/auth` asks for
  (`default-features = false, features = ["auth", "sso"]`), so that example had stopped building. `auth`
  and `csrf` depended on `dep:axum` (the dependency) rather than `axum` (the crate feature), leaving
  `middleware::RealIp` and parts of `csrf` compiled out from under code that uses them unconditionally.
  Both features now enable `axum` properly. Note `cargo build --all-features` cannot catch this class of
  break, since it turns every feature on; the combinations are now listed in `CLAUDE.md`.
- **The examples lost their database after 30 minutes** — `no such table: post`, on reads as well as
  writes. An in-memory SQLite database lives *inside* its connection, and a pool recycles connections
  (SeaORM defaults to a 30-minute `max_lifetime` and a 10-minute `idle_timeout`), so the database went
  with the connection that held it. Worse, a *second* pool connection would have opened its own empty
  database, so whichever request landed on it saw no tables. The examples now pin the pool to one
  permanent connection (`max_connections(1)`, `min_connections(1)`, effectively infinite lifetimes). Only
  `examples/` was affected — the library never opens a connection of its own — but it's worth knowing if
  you point an app at `sqlite::memory:`.
- **`examples/time` could not create a record at all.** It reused the shared `post` table with `body` and
  the `author` FK hidden, and a hidden column is never written — so every save hit `NOT NULL constraint
  failed: post.body`. It now has its own three-column `event` table, seeded with instants **either side of
  a DST transition** (so `Europe/Prague` shows `GMT+1` in January and `GMT+2` in June from the same
  integers), and renders the datetime widget in both a `Table` modal and a standalone `Form`.
- **All four examples now bind port 3000** (`time-example` used to use 3001); run one at a time.
- **A `422` naming a column the form doesn't render was silently swallowed** — the save failed with
  nothing on screen, because a field error can only be shown next to a field. Those are now promoted to
  the form's error banner as `column: message`. Affects `crud::ui::Form` and `Table`'s modal (shared
  code), and shows up whenever a validator rejects something the form doesn't display.
- **An account created in the admin panel could never log in.** A blank `sso_provider` (what an empty
  text input writes) counted as an SSO account, so password login was refused and the profile page
  offered nothing to change. (`98f4964`)
- **A blank `totp_secret` locked an account out permanently** — it demanded a login code no
  authenticator can produce, and burned the attempt-limit budget trying. (`c9d8957`)
- **A manager password reset silently re-enabled a disabled account** (`set_password` set
  `is_active = true`). (`a4f14a7`)
- **An empty second-factor submission spent an attempt.** `POST /login/totp` with no code and no recovery
  code presents no credential, so it is not a failed check — counting it let a stray double-submit, or a
  forged post that happened to carry a token, burn the real user's lockout budget.
- **SSO ignored `is_active`.** A **disabled** account could complete an OIDC login: it never authenticated
  (`identify` re-checks the flag) but the callback still reconciled the account's groups, stamped
  `last_login_at`, and minted a session row — so "disable this account" meant one thing on the password
  door and another on the SSO door, and the audit trail recorded a login that never happened.
- **Provider discovery was fetched on every request**, twice per sign-in. It is now cached per provider for
  an hour (signing keys included). Besides the two round-trips, this made a sign-in fail whenever the
  provider's discovery endpoint was briefly slow, and — since `/sso/{key}/login` needs no authentication —
  let anyone turn a request loop into a flood of outbound traffic aimed at your provider.
- **A database error during SSO account lookup was returned verbatim** to an unauthenticated caller,
  putting SQL and schema detail in an HTTP response body. It is now a generic message.
- **A rejected SSO callback left its transaction cookie in place** for the rest of its ten minutes; every
  exit now clears it.
- **The SSO username claim is matched case-insensitively.** A provider that changed the case of what it
  emits would otherwise miss the existing account and, with auto-registration on, create a second one —
  two rows and two group sets for one person. Local password login still matches exactly.
- **Two concurrent first logins for the same new SSO user** raced on the unique index and produced a 500;
  the loser now re-reads the row the winner wrote.
- **A manager's password reset is refused for an SSO account**, the way the self-service page already
  refused itself, and `GET /profile/{id}` shows a notice instead of a reset form. It was never a bypass
  (`verify_credentials` refuses any `sso_provider` account) but it stored a hash that could never
  authenticate and read, in the audit trail, like a real credential.
- **Chrome re-offered the last-created account's password** on every subsequent save in the admin
  modal, because the secret stayed in a hidden input. (`98f4964`)

### Security

- **`net::client_ip` reads the right-most `X-Forwarded-For` entry, not the left-most.** A proxy appends
  the address it observed to whatever the caller sent (nginx `$proxy_add_x_forwarded_for`, HAProxy
  `option forwardfor`, Caddy), so the left-most entry is caller-controlled: reading it let anyone choose
  their own address and thereby pass an IP admission list, sit inside a lockout whitelist, dodge a
  lockout by rotating the value, or file audit rows under someone else's address. Deployments whose
  proxy *replaces* the header are unaffected (one entry, same answer). If you have two trusted hops, the
  right-most is the inner proxy — override the resolution with `Auth::client_ip` there. A trusted-proxy
  CIDR list was considered and rejected; `trust_proxy: bool` is the permanent shape (AUTH.md §4).

- **Session fixation at the second factor is closed.** `POST /login/totp` used to elevate the same session
  id from half- to fully-authenticated. An attacker who knew the password could obtain a pending session,
  plant its cookie in the victim's browser (cookie-tossing from a sibling host, or an XSS — `Secure` and
  `SameSite` don't prevent either), send them to `/login/totp`, and inherit a full session as soon as the
  victim entered their own code. The id is now rotated and the old row deleted.

- **A password change now evicts the sessions it was meant to evict**, and a TOTP code can no longer be
  replayed within its ~90-second validity window. Both are documented in AUTH.md §5f / §5a — including
  what the replay guard does *not* buy: real-time phishing proxies relay a code once, so they are
  unaffected, and only a phishing-resistant factor (WebAuthn) addresses them.

- CSRF protection and the login lockout close the two gaps AUTH.md had listed as open. Documented
  limits: per-source-IP counting on *our* login routes only happens once the app supplies a
  `client_ip` resolver, because the library refuses to guess an address it can't trust — behind a reverse
  proxy the socket peer is the proxy, and a shared bucket could lock out every user. An app with its own
  credential surfaces shares these counters rather than running a second limiter, so an account can't be
  given two budgets. Durable lockouts also make griefing durable (a restart no longer clears one), which
  is why the lock is short and the admin panel can delete the row.
- Still open (see [docs/TODO.md](docs/TODO.md)): re-authentication before disabling 2FA or changing a password,
  TOTP recovery codes and a replay guard, session-id rotation on privilege change, and invalidating a
  user's other sessions after a password change.

### Upgrading

1. If you want CSRF on the JSON API (recommended for a cookie-authenticated admin), add
   `crud.csrf(auth.csrf());` — the admin UI then sends the header on its own.
2. If anything scripts `POST /login`, teach it the token, or exempt it with an `Authorization` header.
3. Replace `set_password` calls that were creating accounts with `create_user`, and point a
   `--set-admin-pw`-style flag at `reset_admin_access`.
4. Run `auth::normalize_blank_user_columns(&db)` once to null out blank `sso_provider` /
   `totp_secret` / `totp_pending` values written by earlier versions.
5. If a test or job makes many failed logins, call `.no_login_limit()` on that `Auth` or raise
   `.login_limit(..)`.
6. Pass a `Lockout` to `Auth::new`, drop any `login_limit*` / `no_login_limit` builder calls, and add a
   migration step for `auth_username_lockout` + `auth_ip_lockout`.
7. Schedule `auth::prune(&db, lockout)` — nothing else cleans expired sessions or lockout rows.
8. If your app authenticates callers itself, route those checks through `auth.username_lockout()` /
   `auth.ip_lockout()` (AUTH.md §5e) and delete any limiter of your own. Register the two entities in
   your admin panel so operators can unlock; there is no longer a `clear_login_attempts` call.

## [0.1.2] — 2026-07-23

Adds `relativelylight::validate` (reusable typed field validators + normalizers, shared by the CRUD
write path and hand-written APIs) and username / group-name validation in `auth`.

## [0.1.1] — 2026-07-22

Renames the authorization presets to a consistent `<ReadAudience>Read<WriteAudience>Write` scheme
(`ValidUsers` → `UserReadWrite`, `UsersReadGroupWrite` → `UserReadGroupWrite`, `AdminOnly` →
`GroupReadWrite`) and adds the missing corner, `PublicReadGroupWrite`.

## 0.1.0

First published release: the `crud` engine + SeaORM backend, the Bootstrap/Alpine admin UI, OpenAPI and
CSV adapters, and the `auth` module (sessions, login, TOTP 2FA, OIDC SSO, per-model gates).

[0.7.2]: https://github.com/tmshlvck/relativelylight/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/tmshlvck/relativelylight/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/tmshlvck/relativelylight/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/tmshlvck/relativelylight/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/tmshlvck/relativelylight/compare/v0.4.3...v0.5.0
[0.4.3]: https://github.com/tmshlvck/relativelylight/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/tmshlvck/relativelylight/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/tmshlvck/relativelylight/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/tmshlvck/relativelylight/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/tmshlvck/relativelylight/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/tmshlvck/relativelylight/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/tmshlvck/relativelylight/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/tmshlvck/relativelylight/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/tmshlvck/relativelylight/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/tmshlvck/relativelylight/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/tmshlvck/relativelylight/compare/v0.1.0...v0.1.1
