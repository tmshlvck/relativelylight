# Spec: a row label computed in the database (`label_sql`)

Status: on branch `label-sql`, for review. This is a working document: once the branch is accepted,
its decisions move to `DESIGN.md` and this file is deleted (one home per fact).

## Problem

A row labelled by its own columns is ambiguous wherever another table picks it or shows it. A
licence labelled `CZ.66.1234` should read `CZ.66.1234 (Jan Novak)` in a type-rating's relation cell,
its `<select>`, the picker and a chip. `row_label` can't do it: it is a sync closure over the row's
own JSON, and the database never sees it, so it can't be sorted or searched.

## Decision

The label becomes **one SQL expression**, evaluated by the database in the same `SELECT` that reads
the rows. There are no generic computed columns and no database views in the crate.

```rust
license.label_sql(
    "{self}.number || coalesce(' (' || (SELECT p.first_name || ' ' || p.last_name \
                                        FROM person p WHERE p.id = {self}.person_id) || ')', '')",
);
```

- **`{self}`** is replaced with this table's name, quoted for SQL (`"license"`). When a relation
  sorts by the label it is replaced with the alias of the joined table instead, so a table that
  points at itself (`person.manager_id → person`) works too. Inside its own subqueries the
  expression uses aliases of its own (`person p`).
- **The result is text.** It is read as `CAST(expr AS TEXT)`. A NULL label shows as an empty string,
  so write `coalesce(...)` around the optional parts, as above.
- **It is not a column.** It is not in the table, the View, the form or CSV import, and it is never
  written. It is the row's label and nothing more.
- **It runs on SQLite and PostgreSQL**, the two backends the crate is tested on. The SQL is the
  app's, so it must run on the app's backend (`||` and `coalesce` are fine on both).
- **Setting it replaces `row_label`** with a closure that reads the computed text. Assigning
  `row_label` afterwards changes the text shown, not what sorts and searches. That is the same
  contract `label_column` has.

## Where the label is used

Everywhere a row of this entity is shown or chosen from another one, plus its own picker:

| Surface | How |
|---|---|
| Relation cells (to-one, inverse, N:M), View, linked-row dialog | `{id, label}` links, from the target's rows |
| `<select>` options, filter dropdowns, picker list, chips | the target's `list` (terse) |
| CSV export of a relation | the links |
| `?sort=<relation>` on a table pointing here | `ORDER BY` the expression over a `LEFT JOIN` |
| The search box of a table pointing here ("Novak") | `LOWER(label) LIKE` in the relation-label subquery |
| The search box of this entity's own table and picker | the row's own label is one of the `OR` branches |

## How it is read: same SELECT, no extra query

SeaORM doesn't know the expression: it is not in `E::Model`. The read path adds it to the query and
reads it back beside the typed model:

```rust
E::find().filter(cond).column_as(Expr::cust("CAST(<expr> AS TEXT)"), "rl_label")
    .into_model::<Labelled<E::Model>>()
```

`Labelled<M>` implements `FromQueryResult`: `M::from_query_result` reads the model's own columns by
name and ignores the extra one, then `try_get("rl_label")` reads the text. The row's JSON keeps
exactly the form serde gives the `Model`, which every codec, formatter and CSV path depends on. The
text is kept in the raw row under a key no column can have, and the label closure reads it from there.

The two read paths that produce labels go through it: `list` (a table page, a picker page, a select's
options) and `list_in` (the target rows behind a page's relation links). For a page, or a 500-option
select, that is **the same number of queries as today**. The cost is in the database: the expression
runs for the rows returned, and for every row a search scans.

**N:M links** used to be read with SeaORM's `find_with_related`, which returns the target's plain
`Model` without the label. They now read the junction's `(source, target)` pairs, then the targets
through the target's own `list_in`. That is one query more per N:M relation per page, still no N+1,
and the custom `NmResolver` machinery goes away.

## One way beyond one column: `label_columns` is removed

`label_sql` is a superset of `label_columns(cols, sep)`: `["first_name", "last_name"], " "` is
`"{self}.first_name || ' ' || {self}.last_name"`. Keeping both would be two ways to declare a
label of several columns, each with its own sort and its own text, against DESIGN.md principle 9.
So `label_columns` goes (a breaking change for 0.6, with a migration step), and what is left is:

- **`label_column(col)`**, one column: `{self}."col"`. It is the cheap case worth a method of its
  own, since it panics at startup on a misspelt column, and sorts by the typed column (numbers as
  numbers). A `row_label` the probe finds reads one column gives the same label.
- **`label_sql(sql)`**, everything else.

The label is then one expression everywhere, which removes:

- `Label { cols, sep }`, its Rust join (`Label::of`) and its SQL builder, in favour of
  `Label { sql, bare }`;
- the per-column sort loop;
- the special case that searched a multi-column label (any label that isn't a bare column is
  searched now).

**Behaviour changes** for an app that used `label_columns` (to the changelog and migration guide):

- **Sorting** a relation by the label orders by its text, not by the columns one at a time. For
  `first_name, last_name` the order is the same unless a collation that ignores spaces makes a
  difference.
- **A nullable column** makes the whole `||` NULL; the app writes `coalesce` where `label_columns`
  showed the rest.
- **Rows with no target** still sort last, ordered on the join explicitly (a joined label of a
  missing row need not be NULL).
- **A misspelt column** is found by `Crud::check`, not by a panic at registration.

## Checked at startup: `Crud::check`

Postgres checks an expression only when it runs, and registration is sync. So there is a new async
step:

```rust
crud.check().await?;   // after registering, before into_engine()
```

It runs `SELECT CAST(<label> AS TEXT) FROM <table> LIMIT 0` for every registered model that has a
label, and fails with `Error::Backend` naming the model (`license: its label does not run: …`). An
app that skips it finds a broken label on the first page that reads it, as a backend error.

## Gates

A computed label shows another table's data: a caller who may read licences but not people sees the
holder's name. Relation labels already behave this way, and the docs say so (CRUD.md) rather than add
a check.

## CSV

Export shows the computed label in relation cells. Import writes relations by id, so there is nothing
to match the computed label against.

## Tests

In `crud/label_sql_tests.rs`, over in-memory SQLite:

- licence → person: `CZ.66.1234 (Jan Novak)`, and `CZ.66.9999` with no empty brackets for a licence
  with no holder, in a type rating's relation cell, its select options (terse list), the picker list
  and a chip (`pk_in` list);
- type ratings sorted by `licence`, and found by searching "Novak";
- a licence's own picker finds it by "Novak" (its own label);
- never on a form, never written: the create/update path ignores an `rl_label` key in the body;
- two tables away (sign-off → work log → work order) with no nesting declarations;
- N:M: a target labelled by `label_sql` shows its label in the source's link array;
- a self-referential relation sorts by its label (the join alias);
- a broken expression fails `Crud::check` with the model's name;
- query count: a page with relation cells and a 500-option select run the same number of
  statements as without a computed label;
- the reader's side (cells, sorts, searches, N:M, the self-join, `Crud::check`) on PostgreSQL as
  well, when `RL_TEST_POSTGRES_URL` is set, in a database of its own.

The existing label tests (`search_tests.rs`, `list_tests.rs`) keep passing, the multi-column labels
in `search_tests.rs` written as `label_sql`.

## Docs

- `CRUD.md`: `label_column` and `label_sql` (table of settings, the labels section), the gates note,
  `Crud::check`.
- `README.md`: one line in the CRUD feature list.
- `CHANGELOG.md` (`## Unreleased`): the feature, `Crud::check`, and `label_columns` removed.
- `MIGRATION-0.6.md`: `label_columns` to `label_sql`, and "call `crud.check().await?`".
- `examples/crud`: authors labelled `Name, Country` and posts `Title — Author` (`label_sql`), seen on a tag's posts, and
  `crud.check()`.
