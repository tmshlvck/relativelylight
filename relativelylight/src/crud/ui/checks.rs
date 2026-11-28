//! The render-time refusals, shared by every surface. A control that silently did nothing is the
//! bug found in production rather than in review, so a misconfiguration is an error naming the
//! column instead.

use super::render;
use super::state::ViewState;
use super::widgets::{self, FieldV};
use crate::crud::engine::find;
use crate::crud::{Column, Error, Result};

/// What goes in a form's banner: the cross-field messages, plus any field message naming a column
/// this form doesn't show — which would otherwise be a rejection with nothing marked.
pub(crate) fn banner(state: &ViewState, fields: &[FieldV]) -> Vec<String> {
    let rendered: Vec<String> = fields.iter().map(|f| f.name.clone()).collect();
    let mut out = state.row_errors().to_vec();
    out.extend(state.orphan_errors(&rendered));
    out
}

pub(crate) fn renders(only: &[String], omit: &[String], name: &str) -> bool {
    let included = only.is_empty() || only.iter().any(|n| n == name);
    included && !omit.iter().any(|n| n == name)
}

/// Whether `name` is something this entity's listing can be filtered by: any published field, or
/// any relation — a to-one by its foreign key, a to-many (N:M, or the other side of a to-one) by
/// the rows it links (`filter[tag]=3`: the posts tagged 3).
pub(crate) fn is_filterable(cols: &[Column], name: &str) -> bool {
    cols.iter().any(|c| match c {
        // Not a write-only column (a password hash): an exact match on it confirms a guess.
        Column::Field { name: n, write_only, .. } => n == name && !write_only,
        Column::Relation { name: n, .. } => n == name,
    })
}

/// Whether `name` can be **pinned** (`Table::fixed_filter`, `fixed_in`): a field, or a to-one
/// relation that owns its foreign key. A pin is written into every save, and a value written into
/// a to-many would replace its whole set of links.
pub(crate) fn is_pinnable(cols: &[Column], name: &str) -> bool {
    is_filterable(cols, name)
        && !cols.iter().any(|c| matches!(c, Column::Relation { name: n, fk_column: None, .. } if n == name))
}

/// Refuse a default sort the backend would reject, naming the column — a table that silently ignored
/// `.sort("zone")` would look like it worked.
pub(crate) fn check_sort(slug: &str, cols: &[Column], sort: &[(String, bool)]) -> Result<()> {
    for (want, _) in sort {
        match find(cols, want) {
            Some(c) if render::sortable(c) => {}
            Some(_) => {
                return Err(Error::BadRequest(format!(
                    "crud({slug}): column '{want}' is not sortable"
                )))
            }
            None => {
                return Err(Error::BadRequest(format!(
                    "crud({slug}): cannot sort by '{want}': no such column or relation"
                )))
            }
        }
    }
    Ok(())
}

/// Refuse a widget that can't render its column, naming the field — a `Radio` with no `options`, a
/// `Range` on text, a `Textarea` on a number. The alternative is a form quietly showing a different
/// input than the model asked for, which is the sort of thing noticed in production and not in review.
pub(crate) fn check_widgets(slug: &str, cols: &[Column]) -> Result<()> {
    for c in cols {
        if let Column::Field { name, logical_type, options, display: Some(d), .. } = c {
            if let Err(why) = d.fits(*logical_type, !options.is_empty()) {
                return Err(Error::BadRequest(format!("crud({slug}): field '{name}': {why}")));
            }
        }
    }
    Ok(())
}

/// Check a configured field list against the model *before* rendering, so a typo or an unsatisfiable
/// create fails here — naming the column — instead of rendering a form whose save can only ever fail.
pub(crate) fn check_fields(
    slug: &str,
    cols: &[Column],
    only: &[String],
    omit: &[String],
    pinned: &[String],
    creating: bool,
) -> Result<()> {
    let known: Vec<&str> = cols.iter().map(Column::name).collect();
    let read_only: Vec<&str> = cols
        .iter()
        .filter(|c| !widgets::writable(c))
        .map(Column::name)
        .collect();

    for name in only.iter().chain(omit.iter()) {
        if read_only.contains(&name.as_str()) {
            return Err(Error::BadRequest(format!(
                "crud({slug}): column '{name}' is read-only, so a form can't write it"
            )));
        }
        if !known.contains(&name.as_str()) {
            return Err(Error::BadRequest(format!(
                "crud({slug}): no column '{name}' — known columns: {}",
                known.join(", ")
            )));
        }
    }

    // A create must be able to satisfy every required column; an edit needn't, since the row already
    // has values for the fields this form doesn't show. A pinned column (`Table::fixed_filter`) is
    // satisfied without being shown: the write path supplies it.
    if creating {
        let missing: Vec<&str> = cols
            .iter()
            .filter(|c| matches!(c, Column::Field { required: true, read_only: false, .. }))
            .map(Column::name)
            .filter(|name| !renders(only, omit, name) && !pinned.iter().any(|p| p == name))
            .collect();
        if !missing.is_empty() {
            return Err(Error::BadRequest(format!(
                "crud({slug}): creating needs {}, which this form doesn't show — add {} to \
                 .fields(), or edit an existing row. A column `default` doesn't help: it pre-fills \
                 the input, so the field still has to be rendered for the value to be sent",
                missing.join(", "),
                if missing.len() == 1 { "it" } else { "them" }
            )));
        }
    }
    Ok(())
}

/// Refuse an initial value the form can't show, naming the field — it is a pre-fill, never written
/// server-side, so one for a column the form doesn't render would do nothing at all.
pub(crate) fn check_initial(
    slug: &str,
    cols: &[Column],
    initial: &[(String, serde_json::Value)],
    rendered: &dyn Fn(&str) -> bool,
) -> Result<()> {
    for (name, _) in initial {
        match find(cols, name) {
            Some(c) if widgets::writable(c) && rendered(name) => {}
            Some(_) => {
                return Err(Error::BadRequest(format!(
                    "crud({slug}): initial value for '{name}', which this form doesn't show — \
                     an initial value only pre-fills an input, so the field has to be rendered"
                )))
            }
            None => {
                return Err(Error::BadRequest(format!(
                    "crud({slug}): initial value for '{name}': no such column or relation"
                )))
            }
        }
    }
    Ok(())
}

/// Refuse a [`choices`](super::Form::choices) the form can't honour, naming it: a name that is no
/// relation, one the form doesn't render (a narrowing of an input that isn't there does nothing),
/// no filter at all, or a filter its target can't apply (which would refuse the whole listing at
/// render time anyway, less clearly).
pub(crate) fn check_choices(
    engine: &crate::crud::Engine,
    slug: &str,
    cols: &[Column],
    choices: &[(String, Vec<(String, String)>)],
    rendered: &dyn Fn(&str) -> bool,
) -> Result<()> {
    for (name, filters) in choices {
        let refuse = |why: &str| Err(Error::BadRequest(format!("crud({slug}): choices for '{name}': {why}")));
        match find(cols, name) {
            Some(c @ Column::Relation { .. }) if widgets::writable(c) && rendered(name) => {}
            Some(Column::Relation { .. }) => {
                return refuse("this form doesn't show it, so there is no input to narrow")
            }
            Some(Column::Field { .. }) => {
                return refuse("it is a field, not a relation — a field's closed set is `MetaField::options`")
            }
            None => return refuse("no such relation"),
        }
        if filters.is_empty() {
            return refuse("no filter: say which of its rows to offer");
        }
        let Some(Column::Relation { target, .. }) = find(cols, name) else { continue };
        let target_cols = engine.columns(target)?;
        if let Some((bad, _)) = filters.iter().find(|(f, _)| !is_filterable(&target_cols, f)) {
            return refuse(&format!("{target} can't be filtered by '{bad}': no such column or relation"));
        }
    }
    Ok(())
}

/// How a [`range_filter`](super::Table::range_filter) column is entered and read.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) enum RangeKind {
    /// A `.datetime()` column: dates picked in the viewer's zone, bounds in Unix seconds, the
    /// "to" day inclusive.
    Day,
    /// A native `Date` column: dates compared as stored.
    Date,
    Int,
    Float,
    Decimal,
    Text,
}

impl RangeKind {
    /// The `<input type>` for its bounds.
    pub(crate) fn input(self) -> &'static str {
        match self {
            RangeKind::Day | RangeKind::Date => "date",
            RangeKind::Int | RangeKind::Float | RangeKind::Decimal => "number",
            RangeKind::Text => "text",
        }
    }
}

/// What a range filter on `name` is, or the error naming why it can't be one: an unknown column,
/// a relation (ids in a row have no order anyone means), or a type with no ordering to give.
pub(crate) fn range_kind(slug: &str, cols: &[Column], name: &str) -> Result<RangeKind> {
    use crate::crud::LogicalType as T;
    let refuse = |why: &str| {
        Error::BadRequest(format!("crud({slug}): cannot range-filter by '{name}': {why}"))
    };
    match find(cols, name) {
        Some(c @ Column::Field { logical_type: T::Int, .. }) if c.is_datetime() => {
            Ok(RangeKind::Day)
        }
        Some(Column::Field { logical_type, .. }) => match logical_type {
            T::Int => Ok(RangeKind::Int),
            T::Float => Ok(RangeKind::Float),
            T::Decimal => Ok(RangeKind::Decimal),
            T::Text => Ok(RangeKind::Text),
            T::Date => Ok(RangeKind::Date),
            other => Err(refuse(&format!(
                "a {other:?} column has no range control (an integer `.datetime()`, a number, a \
                 date or text has)"
            ))),
        },
        Some(Column::Relation { .. }) => Err(refuse("it is a relation")),
        None => Err(refuse("no such column")),
    }
}

/// The CSV header the import placeholder shows — the columns an import would read.
pub(crate) fn csv_header(cols: &[Column]) -> String {
    cols.iter()
        .filter(|c| !matches!(c, Column::Field { write_only: true, .. }))
        .map(Column::name)
        .collect::<Vec<_>>()
        .join(",")
}

pub(crate) fn render_err(e: askama::Error) -> Error {
    Error::Backend(e.to_string())
}
