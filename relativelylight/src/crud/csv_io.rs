//! CSV import/export for the admin UI ([`export_csv`](crate::crud::export_csv) /
//! [`import_csv`](crate::crud::import_csv), re-exported at `crud::`).
//!
//! CSV is the one exchange format the UI can't render, so it lives here as a thin layer over the
//! backend-agnostic [`Engine`]: export reads via [`Engine::list`], import writes via
//! [`Engine::write_batch`] — so every row goes through the same coerce/validate/hook pipeline as a
//! form does. It reads the same typed `&[Column]` the renderer does, which is what keeps a file's
//! columns and a screen's columns the same set.
//!
//! **A file matches the screen.** The caller's [`Tz`] is applied to datetime columns, so an exported
//! timestamp reads the way the cell above it did, and re-importing that file means what it says. That
//! was impossible while the export was an API endpoint with no idea what zone the browser had chosen.
//!
//! Shape (round-trippable — export then re-import):
//! - Header row = column names (write-only fields omitted).
//! - Field → the scalar value; a `datetime` field → `YYYY-MM-DD HH:MM` in the caller's zone.
//!   To-one relation → the target **id** (blank if none). To-many → ids joined with `|` (`1|3`).
//! - On import, a row carrying a primary-key value **updates** that row; a blank/absent PK
//!   **creates** one. Read-only columns (the PK aside, inverse relations) are ignored.

use crate::crud::{Cardinality, Column, Engine, Error, ListQuery, Result, text};
use crate::time::Tz;
use serde::Serialize;
use serde_json::{Map, Value};

/// Summary of an import run. All-or-nothing: either every row applied, or `errors` says why none did
/// (and `created` / `updated` are 0).
#[derive(Debug, Default, Serialize)]
#[non_exhaustive]
pub struct ImportReport {
    pub created: u64,
    pub updated: u64,
    pub errors: Vec<ImportError>,
}

#[derive(Debug, Serialize)]
#[non_exhaustive]
pub struct ImportError {
    /// 1-based line in the CSV (the header is line 1, so data rows start at 2).
    pub row: usize,
    pub message: String,
}

impl ImportReport {
    /// Record that data row `i` (0-based) failed: the header is line 1, so it is line `i + 2`.
    fn fail(&mut self, i: usize, message: String) {
        self.errors.push(ImportError { row: i + 2, message });
    }

    fn has_failed(&self) -> bool {
        !self.errors.is_empty()
    }
}

fn be<E: std::fmt::Display>(e: E) -> Error {
    Error::Backend(e.to_string())
}

/// The columns a file carries: everything except write-only ones, which have nothing to export and
/// would import a secret in clear text.
fn exported(cols: &[Column]) -> Vec<&Column> {
    cols.iter().filter(|c| !matches!(c, Column::Field { write_only: true, .. })).collect()
}

/// Export every row matching `q` (search / filters / sort apply; pagination is lifted) as CSV text.
pub async fn export_csv(
    engine: &Engine,
    slug: &str,
    cols: &[Column],
    q: &ListQuery,
    tz: &Tz,
) -> Result<String> {
    let cols = exported(cols);
    let mut wtr = csv::Writer::from_writer(vec![]);
    wtr.write_record(cols.iter().map(|c| c.name())).map_err(be)?;

    let mut all = q.clone();
    all.all = true; // the full (filtered) set, unpaginated
    for item in engine.list(slug, &all, false).await?.data {
        let row = item.row.unwrap_or(Value::Null);
        let record: Vec<String> = cols.iter().map(|c| cell(&row, c, tz)).collect();
        wtr.write_record(&record).map_err(be)?;
    }
    String::from_utf8(wtr.into_inner().map_err(be)?).map_err(be)
}

/// One CSV cell, from an assembled row (relations arrive as `{id, label}`).
fn cell(row: &Value, col: &Column, tz: &Tz) -> String {
    let raw = row.get(col.name());
    match col {
        Column::Relation { cardinality: Cardinality::ToMany, .. } => raw
            .and_then(Value::as_array)
            .map(|items| items.iter().map(|i| text::text(i.get("id"))).collect::<Vec<_>>().join("|"))
            .unwrap_or_default(),
        Column::Relation { .. } => text::text(raw.and_then(|r| r.get("id"))),
        _ if col.is_datetime() => raw.and_then(Value::as_i64).map(|s| tz.format(s)).unwrap_or_default(),
        _ => text::text(raw),
    }
}

/// Import CSV text: create/update one row per record, as **one unit**.
///
/// One backend transaction for the whole file ([`Engine::write_batch`]), so a file that fails on line
/// 40 leaves the first 39 rows unapplied rather than half-importing a spreadsheet. Validation runs
/// across every row before the transaction opens, so a file with four bad cells reports all four in
/// one pass instead of one per re-upload.
pub async fn import_csv(
    engine: &Engine,
    slug: &str,
    cols: &[Column],
    text: &str,
    tz: &Tz,
) -> Result<ImportReport> {
    import_pinned(engine, slug, cols, text, tz, &text::Pins::default(), true).await
}

/// [`import_csv`] through a pinned view (`Table::fixed_filter`, `Table::fixed_in`): every row is written
/// with the single-value pins, whatever its own cells say; a row whose set-pinned column holds a
/// value outside its set is rejected; and a row naming a primary key outside the view is rejected
/// rather than updated — an import can't reach further than the table it was posted from. Without
/// `may_update` (the table offers no edit, or the gate refuses `Update`), a row naming a primary key is
/// rejected: an import that may only create can't be a way to overwrite rows.
pub(crate) async fn import_pinned(
    engine: &Engine,
    slug: &str,
    cols: &[Column],
    text: &str,
    tz: &Tz,
    pins: &text::Pins,
    may_update: bool,
) -> Result<ImportReport> {
    let pk = engine.pk(slug)?;
    let mut rdr = csv::ReaderBuilder::new().flexible(true).from_reader(text.as_bytes());
    let headers = rdr.headers().map_err(be)?.clone();
    let mut report = ImportReport::default();

    // Parse every record first: the import is all-or-nothing, so there is nothing to half-apply while
    // collecting these.
    let mut rows: Vec<(Option<String>, Value)> = Vec::new();
    for (i, record) in rdr.records().enumerate() {
        match record {
            Ok(record) => rows.push(body(&headers, &record, cols, &pk, tz)),
            Err(e) => report.fail(i, e.to_string()),
        }
    }
    if report.has_failed() {
        return Ok(report); // unparseable CSV: say so, write nothing
    }
    for (i, (key, body)) in rows.iter_mut().enumerate() {
        if let Some(key) = key.as_ref().filter(|_| !may_update) {
            report.fail(i, format!("row {key}: this table can't update rows, only add them"));
            continue;
        }
        pins.apply(body, cols, tz);
        // A row without a key is a create, and must carry a value in each set.
        for (name, message) in pins.refusals(body, cols, key.is_none()) {
            report.fail(i, format!("{name}: {message}"));
        }
    }
    if report.has_failed() {
        return Ok(report);
    }
    let keys: Vec<String> = rows.iter().filter_map(|(key, _)| key.clone()).collect();
    let outside = engine.outside(slug, pins, &keys).await?;
    for (i, (key, _)) in rows.iter().enumerate() {
        if let Some(key) = key.as_ref().filter(|k| outside.contains(k)) {
            report.fail(i, format!("no row {key} in this view"));
        }
    }
    if report.has_failed() {
        return Ok(report);
    }

    match engine.write_batch(slug, rows).await {
        Ok(applied) => {
            report.created = applied.created;
            report.updated = applied.updated;
        }
        Err(Error::BatchRejected(bad)) => {
            for (i, e) in bad {
                report.fail(i, e.one_line());
            }
        }
        Err(e) => return Err(e),
    }
    Ok(report)
}

/// One CSV record → a write body, plus the primary key if the file carried one.
fn body(
    headers: &csv::StringRecord,
    record: &csv::StringRecord,
    cols: &[Column],
    pk: &str,
    tz: &Tz,
) -> (Option<String>, Value) {
    let mut out = Map::new();
    let mut key = None;
    for (header, raw) in headers.iter().zip(record.iter()) {
        if header == pk {
            if !raw.is_empty() {
                key = Some(raw.to_string());
            }
            continue; // the PK itself is never written into the body
        }
        let Some(col) = crate::crud::engine::find(cols, header) else { continue };
        match col {
            Column::Relation { read_only: true, .. } | Column::Field { read_only: true, .. } => {}
            Column::Relation { cardinality: Cardinality::ToMany, .. } => {
                let ids = raw.split('|').filter(|s| !s.trim().is_empty()).map(text::id_value).collect();
                out.insert(header.to_string(), Value::Array(ids));
            }
            Column::Relation { .. } => {
                out.insert(header.to_string(), text::to_one(raw));
            }
            // The same reading of a typed value as a form's: an empty cell means what an empty
            // input does.
            Column::Field { .. } => {
                if let Some(v) = text::field_value(col, raw, tz) {
                    out.insert(header.to_string(), v);
                }
            }
        }
    }
    (key, Value::Object(out))
}
