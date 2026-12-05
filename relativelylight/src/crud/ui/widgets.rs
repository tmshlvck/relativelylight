//! One `match` from [`Column`] to a form input, and **the value** in it: the operator's own rejected
//! input if there was one, else the row being edited, else the form's initial value, else the
//! column's create-default, else nothing.

use super::render::{option_label, relation_ids, text};
use super::state::ViewState;
use crate::authz::{Caller, Operation};
use crate::crud::{Cardinality, Column, Engine, FieldDisplay, ListQuery, LogicalType, Page, Result};
use crate::time::Tz;
use serde_json::Value;

pub(crate) struct FieldV {
    pub name: String,
    pub label: String,
    pub required: bool,
    pub help: String,
    pub error: String,
    pub widget: Widget,
    /// Where this relation field's **"+"** opens a create form for a new target row — the picker
    /// path with `?pick=<slug>.<relation>&new=1`. Empty: no "+" (see [`create_src`]).
    pub create: String,
}

#[derive(Clone)]
pub(crate) struct Opt {
    pub value: String,
    pub label: String,
    pub selected: bool,
}

pub(crate) enum Widget {
    /// `type` is `text` / `email` / `url` / `password`, from the column's display override.
    Text { value: String, kind: &'static str, placeholder: String },
    Textarea { value: String, rows: u16 },
    Number { value: String, step: &'static str },
    /// An exact decimal: a text input with the numeric keyboard, so nothing steps it by 1 or reads
    /// it as a float on the way (`docs/CRUD.md` → Money).
    Decimal { value: String },
    Range { value: String, min: f64, max: f64, step: f64 },
    Switch { on: bool },
    Select { options: Vec<Opt>, blank: bool },
    Radio { options: Vec<Opt> },
    /// Integer Unix seconds, edited as wall-clock time in `zone`.
    DateTime { value: String, zone: String },
    /// A to-many relation: every target row as a multi-select.
    Multi { options: Vec<Opt> },
    /// A relation whose target is too large to list: the selection, read-only, posted back by one
    /// hidden input per id — and, when the app serves a [`Picker`](super::Picker), a button opening
    /// it in a dialog at `src`. `crud::JS` does the editing; without it the selection still
    /// saves unchanged. `note` says why there is no list (empty when there's nothing to say).
    Picked { chosen: Vec<Opt>, many: bool, src: String, note: String },
}

impl Widget {
    /// A plain `<input type="{kind}">` holding `value`, with no placeholder.
    fn text(value: String, kind: &'static str) -> Widget {
        Widget::Text { value, kind, placeholder: String::new() }
    }
}

/// What a relation input needs beyond its column: whose field it is (the picker's `?pick=` names
/// it), and who is asking — the **target's** gate
/// decides whether its rows are listed at all, since a form for one table is no licence to read
/// another.
pub(crate) struct Relations<'r> {
    pub slug: &'r str,
    pub caller: &'r Caller<'r>,
}

impl<'r> Relations<'r> {
    pub fn new(slug: &'r str, caller: &'r Caller<'r>) -> Self {
        Self { slug, caller }
    }

    async fn permits(&self, engine: &Engine, target: &str, op: Operation) -> bool {
        engine.permits_for(target, op, self.caller).await
    }
}

/// What one form, for one request, adds to the columns: initial values for a create
/// (`Form::initial`, `Table::initial`), the sets a pinned view's writes must stay in
/// (`Table::fixed_in`), which narrow those columns' inputs to the set, and the target rows a
/// relation offers (`Form::choices`): the target's rows matching filters.
#[derive(Default)]
pub(crate) struct Presets<'p> {
    pub initial: &'p [(String, Value)],
    pub sets: &'p [(String, Vec<String>)],
    pub choices: &'p [(String, Vec<(String, String)>)],
}

impl Presets<'_> {
    fn initial_of(&self, name: &str) -> Option<&Value> {
        self.initial.iter().find(|(n, _)| n == name).map(|(_, v)| v)
    }
    fn set_of(&self, name: &str) -> Option<&[String]> {
        self.sets.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_slice())
    }
    fn choices_of(&self, name: &str) -> Option<&[(String, String)]> {
        self.choices.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_slice())
    }
}

/// How a chosen row outside a relation's [choices](Presets::choices) is shown: still selected, so
/// saving the form keeps it, and marked, so the operator sees it is no longer one to pick.
pub(crate) const OUTSIDE_CHOICES: &str = "not one of the choices";

/// Build the form's fields for one entity.
///
/// `row` is the record being edited (`None` when creating). `rendered` decides which columns the form
/// shows — the same predicate the decoder uses, so a column that isn't rendered is also not accepted
/// from a posted body.
#[allow(clippy::too_many_arguments)] // one form's context, passed straight through
pub(crate) async fn fields(
    engine: &Engine,
    cols: &[Column],
    rendered: &(dyn Fn(&str) -> bool + Send + Sync),
    row: Option<&Value>,
    state: &ViewState,
    tz: &Tz,
    rel: &Relations<'_>,
    presets: &Presets<'_>,
) -> Result<Vec<FieldV>> {
    let mut out = Vec::new();
    for col in cols.iter().filter(|c| writable(c) && rendered(c.name())) {
        // Set when the row is created; an edit has no say in it (`MetaField::create_only`).
        if row.is_some() && matches!(col, Column::Field { create_only: true, .. }) {
            continue;
        }
        let name = col.name().to_string();
        let (widget, create) = match presets.set_of(&name) {
            // A pinned set is a choice among rows the view already names; a new row isn't one.
            Some(set) => (within(engine, col, row, state, tz, rel, presets, set).await?, String::new()),
            // Likewise a relation narrowed to the app's choices: "+ New" would make a row outside
            // them, which the save would then refuse.
            None if presets.choices_of(&name).is_some() => {
                (widget(engine, col, row, state, tz, rel, presets).await?, String::new())
            }
            None => {
                let create = match col {
                    Column::Relation { target, picker_create, .. } => {
                        create_src(engine, rel, &name, target, *picker_create).await
                    }
                    Column::Field { .. } => String::new(),
                };
                (widget(engine, col, row, state, tz, rel, presets).await?, create)
            }
        };
        out.push(FieldV {
            widget,
            create,
            label: super::render::label_of(col),
            required: matches!(col, Column::Field { required: true, .. } | Column::Relation { required: true, .. }),
            help: help_of(col),
            error: state.field_error(&name).unwrap_or_default().to_string(),
            name,
        });
    }
    Ok(out)
}

pub(crate) fn writable(col: &Column) -> bool {
    match col {
        Column::Field { read_only, .. } | Column::Relation { read_only, .. } => !read_only,
    }
}

fn help_of(col: &Column) -> String {
    match col {
        Column::Field { description, .. } | Column::Relation { description, .. } => {
            description.clone().unwrap_or_default()
        }
    }
}

/// The input for a column pinned to a set (`Table::fixed_in`): a choice among the set and nothing
/// else — a value outside it would only be refused. No blank option, since blank isn't in the set.
/// A relation's choices are the target rows the set names, with their labels when the caller may
/// list the target, else the ids.
#[allow(clippy::too_many_arguments)]
async fn within(
    engine: &Engine,
    col: &Column,
    row: Option<&Value>,
    state: &ViewState,
    tz: &Tz,
    rel: &Relations<'_>,
    presets: &Presets<'_>,
    set: &[String],
) -> Result<Widget> {
    let name = col.name();
    let options = match col {
        Column::Field { display: Some(FieldDisplay::Radio), options, .. } => {
            let value = field_value(col, row, state, tz, presets);
            let allowed: Vec<String> = options.iter().filter(|o| set.contains(o)).cloned().collect();
            return Ok(Widget::Radio { options: choices(col, &allowed, &value) });
        }
        Column::Field { .. } => {
            let value = field_value(col, row, state, tz, presets);
            choices(col, set, &value)
        }
        Column::Relation { target, .. } => {
            let chosen = relation_values(name, row, state, presets);
            let listable = rel.permits(engine, target, Operation::List).await;
            labelled(engine, target, set, listable)
                .await?
                .into_iter()
                .map(|(value, label)| Opt { selected: chosen.contains(&value), label, value })
                .collect()
        }
    };
    Ok(Widget::Select { options, blank: false })
}

async fn widget(
    engine: &Engine,
    col: &Column,
    row: Option<&Value>,
    state: &ViewState,
    tz: &Tz,
    rel: &Relations<'_>,
    presets: &Presets<'_>,
) -> Result<Widget> {
    let name = col.name();
    match col {
        Column::Field { logical_type, options, display, nullable, required, write_only, .. } => {
            let value = field_value(col, row, state, tz, presets);
            Ok(match (display, logical_type) {
                (Some(FieldDisplay::Textarea { rows }), _) => {
                    Widget::Textarea { value, rows: *rows }
                }
                (Some(FieldDisplay::DateTime), _) => {
                    Widget::DateTime { value, zone: tz.name().to_string() }
                }
                (Some(FieldDisplay::Range { min, max, step }), _) => Widget::Range {
                    value: if value.is_empty() { min.to_string() } else { value },
                    min: *min,
                    max: *max,
                    step: *step,
                },
                (Some(FieldDisplay::Radio), _) => Widget::Radio {
                    options: choices(col, options, &value),
                },
                (Some(FieldDisplay::Email), _) => Widget::text(value, "email"),
                (Some(FieldDisplay::Url), _) => Widget::text(value, "url"),
                // A closed set of values → a dropdown: the choices are discoverable and a typo is
                // impossible. The blank option appears only where the column accepts one.
                _ if !options.is_empty() => Widget::Select {
                    options: choices(col, options, &value),
                    blank: *nullable || !*required,
                },
                (_, LogicalType::Bool) => Widget::Switch { on: value == "true" },
                (_, LogicalType::Int) => Widget::Number { value, step: "1" },
                (_, LogicalType::Float) => Widget::Number { value, step: "any" },
                (_, LogicalType::Decimal) => Widget::Decimal { value },
                // A calendar date: the browser's date picker, which posts `YYYY-MM-DD` — the one
                // form the engine accepts. No zone: a date is the same day for every viewer.
                (_, LogicalType::Date) => Widget::text(value, "date"),
                // A write-only column (a password) is never rendered with a value — there is nothing
                // to show, and on edit an empty input means "keep the current one".
                _ if *write_only => Widget::Text {
                    value: String::new(),
                    kind: "password",
                    placeholder: if row.is_some() { "unchanged".into() } else { String::new() },
                },
                _ => Widget::text(value, "text"),
            })
        }
        Column::Relation { target, cardinality, picker_threshold, required, .. } => {
            // Rejected input is ids only; the edited row embeds `{id, label}`, so its labels are free.
            // (A create has no row to embed labels; its initial ids are looked up instead.)
            let linked = match (state.posted(name), row) {
                (None, Some(_)) => Some(linked_options(name, row)),
                _ => None,
            };
            let many = *cardinality == Cardinality::ToMany;
            let ids = relation_values(name, row, state, presets);
            let choices = presets.choices_of(name);
            relation(engine, rel, name, target, *picker_threshold, many, *required, ids, linked, choices)
                .await
        }
    }
}

/// A relation's input — a `<select>` while the target is small, else the selection with a button
/// opening the [`Picker`](super::Picker). The **one** place that decision is made: [`fields`] calls it
/// for `Form`/`Table`/`Admin`, and [`RelationField`](super::RelationField) for an app's own form.
///
/// `relation` is the relation's name on `rel.slug` (what the picker's `?pick=` names), `threshold`
/// its own `picker_threshold`; `required` leaves the `<select>`'s blank choice out (the picker's
/// is left out by the field's `*`, which `_field.html` passes on); `ids` the current selection, and `linked` the same selection with
/// labels when they're already in hand. `choices`, when the form narrowed the relation, are
/// filters on the target (`filter[name]=value`, ANDed): only the rows matching them are offered —
/// in the `<select>` by the same query, in the picker by the same filters in its URL — and a chosen
/// row outside them stays chosen, marked ([`OUTSIDE_CHOICES`]), rather than silently dropped by the
/// next save.
#[allow(clippy::too_many_arguments)] // one relation's facts, passed straight through
pub(crate) async fn relation(
    engine: &Engine,
    rel: &Relations<'_>,
    relation: &str,
    target: &str,
    threshold: Option<u64>,
    many: bool,
    required: bool,
    ids: Vec<String>,
    linked: Option<Vec<Opt>>,
    choices: Option<&[(String, String)]>,
) -> Result<Widget> {
    let threshold = engine.threshold_for(threshold);
    let listable = rel.permits(engine, target, Operation::List).await;
    let filters: Vec<(String, String)> = choices.unwrap_or_default().to_vec();
    // The chosen ids the filters leave out (none when the relation isn't narrowed).
    let out: Vec<String> = match choices {
        Some(_) => {
            let pins = crate::crud::text::Pins { eq: filters.clone(), sets: Vec::new() };
            engine.outside(target, &pins, &ids).await?
        }
        None => Vec::new(),
    };
    let outside = |id: &str| out.iter().any(|o| o == id);
    let query = |all: bool| match all {
        // Every row: a posted multi-select *replaces* the relation set, so a linked row the
        // list left out would be unlinked by saving. (`per_page: 0` is the backend's
        // default page, not "no limit".)
        true => ListQuery { all: true, eq: filters.clone(), ..Default::default() },
        false => ListQuery { per_page: threshold.max(1), eq: filters.clone(), ..Default::default() },
    };
    // The rows a `<select>` lists, plus the chosen ones outside the choices — appended, selected
    // and marked, so an unchanged save posts them back.
    let listed = |page: &Page, kept: Vec<Opt>| -> Vec<Opt> {
        let mut options = row_options(page, |v| ids.iter().any(|id| id == v));
        options.extend(kept);
        options
    };
    let kept = match out.is_empty() {
        false => {
            let linked = linked.as_ref().map(|l| l.iter().filter(|o| outside(&o.value)).cloned().collect());
            let mut kept = mark(chosen_options(engine, target, &out, linked, listable).await?);
            // In the target's order, as the options above them are (and only for a caller who
            // may list it: an order says how the rows compare).
            if listable {
                let order = listing_order(engine, target, &out).await?;
                kept.sort_by_key(|o| order.iter().position(|id| *id == o.value).unwrap_or(usize::MAX));
            }
            kept
        }
        true => Vec::new(),
    };
    let select = |options: Vec<Opt>| match many {
        true => Widget::Multi { options },
        // As a plain field's dropdown: a blank only where one would be accepted. An edited row
        // already has a value, so a required one never needs it either.
        false => Widget::Select { options, blank: !required },
    };
    // One capped listing answers "is it small?" — `total` counts past the cap.
    let probe = if listable { Some(engine.list(target, &query(false), true).await?) } else { None };
    let picker = engine.picker_route();
    match (&probe, picker) {
        (Some(page), _) if page.total <= threshold => Ok(select(listed(page, kept))),
        // No picker to open: the whole list, however long. A page that errored once its
        // table grew past a number would be worse than a long menu.
        (Some(_), None) => {
            Ok(select(listed(&engine.list(target, &query(true), true).await?, kept)))
        }
        (Some(page), Some(path)) => {
            let mut chosen = chosen_options(engine, target, &ids, linked, true).await?;
            for o in chosen.iter_mut().filter(|o| outside(&o.value)) {
                o.label = marked(&o.label);
            }
            let mut src = super::picker::pick_href(path, rel.slug, relation, None);
            // The picker is the target's table, which reads `filter[…]` from its URL as any table
            // does, and keeps them through its paging and search.
            let pairs: Vec<(String, String)> =
                filters.iter().map(|(name, value)| (format!("filter[{name}]"), value.clone())).collect();
            if !pairs.is_empty() {
                src.push_str(&format!("&{}", crate::urlform::query(&pairs)));
            }
            Ok(Widget::Picked {
                chosen,
                many,
                src,
                note: format!("{} {target} rows — too many to list here.", page.total),
            })
        }
        // The caller may not list the target: what this row already links to (the row's
        // own read shows those labels anyway), and no way to browse for more.
        (None, _) => Ok(Widget::Picked {
            chosen: chosen_options(engine, target, &ids, linked, false).await?,
            many,
            src: String::new(),
            note: String::new(),
        }),
    }
}

/// Where a relation field's "+" opens, or empty for none. Offered only when the relation turned it
/// on (`MetaRelation::picker_create`, `explicit`) or else the app did (`Engine::picker_create`), and the
/// caller may both **create** the target and **list** it — the page that reports the new row
/// shows its label, which is a read. Each nested form asks again for
/// its own relations, so how deep the dialogs go is the gates' answer (and the script's cap).
pub(crate) async fn create_src(
    engine: &Engine,
    rel: &Relations<'_>,
    relation: &str,
    target: &str,
    explicit: Option<bool>,
) -> String {
    let Some(path) = engine.picker_create_path(target, explicit) else { return String::new() };
    let allowed = rel.permits(engine, target, Operation::Create).await
        && rel.permits(engine, target, Operation::List).await;
    if !allowed {
        return String::new();
    }
    super::picker::pick_href(path, rel.slug, relation, Some(("new", "1")))
}

/// `label`, marked as a chosen row outside the relation's choices.
fn marked(label: &str) -> String {
    format!("{label} ({OUTSIDE_CHOICES})")
}

/// Options for chosen rows outside the choices: selected, and marked.
fn mark(options: Vec<Opt>) -> Vec<Opt> {
    options.into_iter().map(|o| Opt { label: marked(&o.label), selected: true, value: o.value }).collect()
}

/// The `{id, label}` pairs an edited row embeds for a relation.
fn linked_options(name: &str, row: Option<&Value>) -> Vec<Opt> {
    let items: Vec<&Value> = match row.and_then(|r| r.get(name)) {
        Some(Value::Array(items)) => items.iter().collect(),
        Some(Value::Null) | None => Vec::new(),
        Some(one) => vec![one],
    };
    items
        .into_iter()
        .map(|it| Opt {
            value: text(it.get("id")),
            label: text(it.get("label")),
            selected: true,
        })
        .collect()
}

/// The current selection of a relation the form doesn't list, with labels: `linked` when the caller
/// already has them (the row being edited), else looked up for `ids` (a rejected save, or an app's
/// own form). Not looked up when the caller may not list the target (`listable` false): the ids
/// someone posted are no reason to tell them what those rows are called, so they show as ids.
/// `ids` as the target lists them, in its order ([`Engine::list`] with no sort: the entity's
/// default, else the primary key); an id that names no row is left out.
async fn listing_order(engine: &Engine, target: &str, ids: &[String]) -> Result<Vec<String>> {
    let q = ListQuery { pk_in: ids.to_vec(), all: true, ..Default::default() };
    Ok(match engine.list(target, &q, true).await {
        Ok(page) => page.data.iter().map(|it| super::render::text(Some(&it.id))).collect(),
        // `BadRequest`: an id that can't even be a key of the target.
        Err(crate::crud::Error::BadRequest(_)) => Vec::new(),
        Err(e) => return Err(e),
    })
}

async fn chosen_options(
    engine: &Engine,
    target: &str,
    ids: &[String],
    linked: Option<Vec<Opt>>,
    listable: bool,
) -> Result<Vec<Opt>> {
    if let Some(linked) = linked {
        return Ok(linked);
    }
    // An id that names no row (or can't be a key of the target): the write check reports it beside
    // the field; here it just shows as typed.
    Ok(labelled(engine, target, ids, listable)
        .await?
        .into_iter()
        .map(|(value, label)| Opt { value, label, selected: true })
        .collect())
}

/// `(id, label)` for each of `ids`: the target row's label when the caller may list the target
/// (`listable`), else — and for an id that names no row — the id itself.
async fn labelled(
    engine: &Engine,
    target: &str,
    ids: &[String],
    listable: bool,
) -> Result<Vec<(String, String)>> {
    let found = match listable {
        true => super::render::lookup(engine, target, ids).await?,
        false => ids.iter().map(|id| (id.clone(), None)).collect(),
    };
    Ok(found
        .into_iter()
        .map(|(id, label)| {
            let label = label.unwrap_or_else(|| id.clone());
            (id, label)
        })
        .collect())
}

/// A listing's rows as options, each chosen when `selected` says so.
pub(crate) fn row_options(page: &Page, selected: impl Fn(&str) -> bool) -> Vec<Opt> {
    page.data
        .iter()
        .map(|it| {
            let value = text(Some(&it.id));
            Opt { selected: selected(&value), label: it.label.clone(), value }
        })
        .collect()
}

/// A closed option set of `col`'s, with the current value marked and each shown by its label.
pub(crate) fn choices(col: &Column, options: &[String], value: &str) -> Vec<Opt> {
    options
        .iter()
        .map(|o| Opt {
            value: o.clone(),
            label: option_label(col, o).to_string(),
            selected: o == value,
        })
        .collect()
}

/// The value for a scalar input: rejected input → the edited row → the form's initial value → the
/// column's create-default → empty.
fn field_value(col: &Column, row: Option<&Value>, state: &ViewState, tz: &Tz, presets: &Presets<'_>) -> String {
    let name = col.name();
    if let Some(posted) = state.posted(name) {
        return posted.first().cloned().unwrap_or_default();
    }
    // A `.datetime()` column's Unix seconds become the picker's wall-clock text in `tz`.
    let shown = |v: Option<&Value>| match col.is_datetime() {
        true => v.and_then(Value::as_i64).map(|secs| tz.format_input(secs)).unwrap_or_default(),
        false => text(v),
    };
    if let Some(row) = row {
        return shown(row.get(name));
    }
    // Creating: the form's initial value, then `MetaField::default`. Both pre-fill the *input*
    // (neither is applied server-side), which is why a required column still has to be rendered
    // for its value to be sent.
    if let Some(v) = presets.initial_of(name) {
        return shown(Some(v));
    }
    match col {
        Column::Field { default: Some(d), .. } => shown(Some(d)),
        _ => String::new(),
    }
}

/// The ids currently chosen for a relation — from rejected input, from the row, or (creating) from
/// the form's initial value: one id, or an array of them for a to-many.
fn relation_values(name: &str, row: Option<&Value>, state: &ViewState, presets: &Presets<'_>) -> Vec<String> {
    if let Some(posted) = state.posted(name) {
        return posted.iter().filter(|v| !v.is_empty()).cloned().collect();
    }
    match row {
        Some(row) => relation_ids(row.get(name), true),
        None => relation_ids(presets.initial_of(name), false),
    }
}
