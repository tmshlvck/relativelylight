# Upgrading from 0.6 to 0.7

Released as **0.7.0** on 2026-12-05. [CHANGELOG.md](../CHANGELOG.md) has the full list of changes.
Upgrading from an older release, go through 0.6 first with the guides in that release's tag
([0.6](https://github.com/tmshlvck/relativelylight/blob/v0.6.0/docs/MIGRATION-0.6.md),
[0.5](https://github.com/tmshlvck/relativelylight/blob/v0.5.0/docs/MIGRATION-0.5.md)).

## 1. Turning 2FA off or replacing it takes the second factor

With 2FA on, `POST /profile/totp/disable` and a re-enrolment at `POST /profile/totp` no longer accept
the password ([AUTH.md §5h](AUTH.md#5h-re-authentication-before-sensitive-changes)). They take a code
from the authenticator app, a passkey, or a recovery code. The library's pages already offer just
these. No code changes in the crate's API.

**What can break:**

- **A script or test that turns a user's 2FA off by posting `current_password`** now gets `403`.
  Post a `totp_code`, or a `recovery_code`: the `recovery_code` form field is new on both routes.
- **Support instructions** that tell a user who lost their phone to "sign in with a recovery code,
  then re-enrol with your password". They now use a second recovery code to re-enrol, or to turn
  2FA off. A user with no codes left still needs a manager (`POST /profile/{id}/totp/disable`,
  confirmed with the manager's own factor as before).

## 2. `auth::upgrade` is removed

It created 0.5's new `auth` tables, columns and index in a database from before 0.5. An app that
calls it from a `sea-orm-migration` step no longer compiles.

**Keep the step, and its name**: the migrator refuses to run when an applied step is missing. Then
either:

- **drop the calls**, leaving `up` empty (`Ok(())`), if every database the app runs is already past
  0.5 — the usual case; or
- **inline the statements**, if a pre-0.5 database may still be upgraded straight to 0.7:

```rust
use relativelylight::auth::{api_key, passkey};
use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::Schema;

// inside MigrationTrait::up(&self, m: &SchemaManager)
let schema = Schema::new(m.get_database_backend());
for mut t in [
    schema.create_table_from_entity(api_key::entity::Entity),
    schema.create_table_from_entity(passkey::entity::Entity),
    schema.create_table_from_entity(passkey::challenge::Entity),
] {
    m.create_table(t.if_not_exists().to_owned()).await?;
}
// One column per ALTER TABLE: SQLite takes no more.
for (table, mut col) in [
    ("auth_user", ColumnDef::new(Alias::new("passkey_handle")).string().null().to_owned()),
    ("auth_user", ColumnDef::new(Alias::new("password_changed_at")).big_integer().null().to_owned()),
    ("auth_user", ColumnDef::new(Alias::new("must_change_password")).boolean().not_null().default(false).to_owned()),
    ("auth_session", ColumnDef::new(Alias::new("method")).string().not_null().default("").to_owned()),
    ("auth_session", ColumnDef::new(Alias::new("passkey_class")).string().null().to_owned()),
    ("auth_session", ColumnDef::new(Alias::new("reauth_until")).big_integer().null().to_owned()),
] {
    m.alter_table(Table::alter().table(Alias::new(table)).add_column(&mut col).to_owned()).await?;
}
// SQLite can't add a UNIQUE column, so the handle's uniqueness is an index.
m.create_index(
    Index::create().name("idx-auth_user-passkey_handle").table(Alias::new("auth_user"))
        .col(Alias::new("passkey_handle")).unique().to_owned(),
).await?;
```

These are the statements `auth::upgrade` returned, unchanged.

## 3. HTTP authentication and CSRF

`Basic`, `Digest`, `Negotiate` and `NTLM` credentials in `Authorization` no longer exempt a request
from the CSRF check ([AUTH.md §7](AUTH.md#7-csrf-double-submit-token)): a browser sends them by
itself, to cross-site posts too. `Bearer` and other schemes still exempt it.

**What can break:** a script posting to a guarded route (`csrf::enforce`, a crud write, an upload)
with only HTTP `Basic` credentials, typically through a proxy that asks for them, now gets `403`.
Send the `X-CSRF-Token` header with the token from the cookie, or authenticate with a `Bearer` key.

## 4. An upload's token comes first

`Upload::csrf` refuses a field that arrives before the `_csrf` token, and a body that ends without
one ([FILES.md](FILES.md)). `UploadForm` already renders the token first.

**What can break:** a hand-written multipart form that puts `_csrf` after its other fields. Move the
hidden input to the top of the form.

## 5. An import that may only create can't update

On a table built with `.edit(false)`, or under a gate that refuses `Update`, a CSV row carrying the
primary key is rejected ([CRUD.md → CSV import/export](CRUD.md#csv-importexport)).

**What can break:** an operator re-importing an export (which carries the keys) into such a table.
Drop the key column to add the rows as new ones.

## 6. An unverified SSO email is refused

With `SsoProvider::username_claim("email")`, a token whose `email_verified` is `false` is refused
([AUTH-SECURITY.md → SSO](AUTH-SECURITY.md#sso)). **What can break:** sign-in for users of a provider
that doesn't verify addresses (Keycloak with "verify email" off). Turn verification on, or key
accounts on a claim users can't set.
