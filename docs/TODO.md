# TODO

Open work, highest impact first, and the only place for it. `- [ ]` is work to do; a plain `-` is a
**decision** (rejected or bounded on purpose), kept so it isn't re-derived. Shipped work goes to
[CHANGELOG.md](../CHANGELOG.md); the design is [DESIGN.md](DESIGN.md).

## crud

- [ ] **An app's own search** per entity: full-text (a `tsvector`) or an external index, beside the
  built-in substring search (CRUD.md → Search). Additive: a `MetaModel` hook returning a condition
  (or, for an index, matching keys).
- [ ] **More filter operators** (`filter[ttl][gt]=300`, `[is_null]`). `[from]`/`[to]` ranges, the
  `fixed_in` set pin and filtering by a to-many relation have shipped; the URL grammar nests for the rest. Wait for a real need.
- [ ] **Choices that follow another field** — a relation's filter taking its value from another
  field of the form, re-narrowed live when it changes (`Form::choices` is fixed per render;
  DESIGN.md → crud says how it would extend). Wait for a form that can't fix the other field
  first, as CLIMB does by asking for the airline.
- [ ] **`RelationField::choices`**, the same narrowing for an app's own form, if one needs it.
- **"+ New" on a narrowed relation stays hidden** until an app needs a new row to join the filter
  from the dialog (a hook saying how, e.g. linking the address to the airline).
- **`Table` stays one type** — no split into `List`/`Search`/… pieces; the per-action switches
  cover turning a control off.
- **No browser tests in CI**; `ui_tests.rs` covers the server half of the picker.
- **No timezone abbreviations per cell.** The zone is named once per page.
- **No type-changing codec until needed.** Cents shown as `12.34` is a formatter plus a validated
  input.
- **Native date-time columns stay read-only** (TIME.md §1): an instant is integer seconds. Making
  them writable means first deciding what a `datetime-local` value means for a zoned column; revisit
  only for a real need.
- **No time-of-day input** until a case needs one; a native `Time` column is read-only meanwhile.
- **No charts.** Tooltips need a client runtime and SVG can't measure text; use Chart.js on a page of
  your own.

## auth

- [ ] **0.7: remove `auth::upgrade`.** It upgrades a database from before 0.5, and no app runs one
  any more. Removing it is breaking only at compile time: an app's SeaORM migration step that calls
  it (teleddns's `m0010_relativelylight_0_5`) stays in the app for good, since the migrator refuses
  to run with an applied step missing. MIGRATION-0.7 step: keep the step and its name, and replace
  the `upgrade::*` calls with the statements themselves, or drop them if every database the app runs
  is past 0.5. Update teleddns's m0010 when it moves to 0.7.
- [ ] **SSO leftovers:** refresh tokens, `userinfo`, RP-initiated logout. At each release, a
  real-IdP smoke test: [SSO_TESTING_KEYCLOAK.md](SSO_TESTING_KEYCLOAK.md)'s checklist, and Google by
  hand (it re-prompts differently, AUTH.md §5b).
- [ ] **Passkeys: later.**
  - browser autofill of passkeys on the login page;
  - a username-first sign-in, for security keys with no free slot for a discoverable credential;
  - device names from FIDO metadata;
  - an AAGUID allowlist at any class: today `attestation_ca(pem, aaguid, …)` pins models only under
    `Class::Attested`, so a synced or device-bound passkey can't be limited to (or barred from)
    particular authenticator models.
- [ ] **Notifications** (discuss and design first, no implementation yet). Should `auth`, and the
  crate in general, have a way to hand the app pending messages for a user? The app would render
  them, e.g. a bell in the navbar. The first uses: the password-change notice
  (`Identity::password_change`) and the restricted session's "add a factor" notice, which today
  only `/profile` shows. Open: per request or stored, who clears one, and whether it is an `auth`
  thing or a crate-wide one.
- [ ] **Self-service password recovery** (later), probably together with an optional
  self-registration (today's decision is no sign-up page, §5j: both need a verified e-mail or
  similar). It resets passkeys too, but not TOTP: the user needs recovery codes or an administrator
  for that.
- **`auth`'s paths are fixed** (AUTH.md §1 lists them); an app keeps its own pages off them. If an
  app ever needs `/profile` for something else, a `profile_path` builder is the way: its 15 routes
  and some 20 links in the templates would read it.
- **The profile stays one page of cards.** If the cards ever outgrow it, server-rendered tabs (a
  `?tab=` on every form's answer) are the next step; not before.
- **No scopes on API keys.** A key is its owner (AUTH.md §5k); narrower access is an account of its
  own in a narrower group. Revisit only for a third-party OAuth client, which is a different design.
- **Expired API keys are not pruned.** They stay listed as expired, as evidence, until someone
  deletes them.
- **No username whitelist for lockout.** An account that can't be locked out can be guessed at forever.
- **No recovery-code backfill.** Codes are issued with enrolment; `recovery::issue` exists for an app.
- **The SSO transaction cookie stays unsigned.** Anyone can get a validly signed one from
  `/sso/{key}/login`; the real fix would be server-side state.

## Deferred: changes to a published interface

Each reshapes a contract rather than adding to it, so each waits for a concrete requirement and a
minor bump.

- **Row-level authorization.** Must arrive as new `Authz` methods with default impls; `Decision`
  stays fieldless. The bet so far is that a table per kind answers it; that holds for documents and
  hasn't met rows that differ in visibility within one kind.
- **Composite primary keys.** `Accessor::pk() -> String`, the URL shape and `RowItem.id` assume one
  column. A `row_key` hook could be additive if the need is narrower.
- **A second `Accessor` backend or a second frontend.** Each seam (`Accessor`,
  `Vec<Column>` + `Page`) has one implementation; a second would very likely change it.
- Adding to `MetaField` is free (`#[non_exhaustive]`); adding to `Column::Field` breaks an exhaustive
  `match`, so batch those.
