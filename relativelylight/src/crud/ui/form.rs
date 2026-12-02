//! [`Form`] — the same create/edit form [`Table`](super::Table) shows in its dialog, standalone,
//! for an app's own pages.

use super::decode::Posted;
use super::state::ViewState;
use super::widgets::{self, FieldV, Widget};
use super::{
    apply, authorize, banner, check_choices, check_fields, check_initial, check_widgets, csrf_token, render_err,
    renders, Outcome, Surface, Writes,
};
use crate::authz::{Caller, Operation};
use crate::crud::{Engine, Error, ListQuery, Result};
use crate::time::Tz;
use askama::Template;
use http::HeaderMap;
use serde_json::Value;
use std::net::IpAddr;

#[derive(Template)]
#[template(path = "form.html")]
struct FormTmpl {
    dom_id: String,
    /// Re-rendering a refused write: what is in the fields was typed (`data-rl-rejected`).
    rejected: bool,
    has_header: bool,
    title: String,
    description: String,
    op: &'static str,
    id: String,
    csrf: String,
    saved: String,
    errors: Vec<String>,
    fields: Vec<FieldV>,
    cancel_href: String,
    submit_label: String,
    bare: bool,
}

/// A standalone create/edit form for one registered entity — the same form [`Table`](super::Table) shows in its
/// dialog, without the table.
///
/// This is the building block for an app's **own** pages, where [`Admin`](super::Admin) is the wrong shape: a signup
/// form, a "new ticket" page, a settings screen. It reads the entity's columns, so the widgets, the
/// required markers, the enum dropdowns, the relation pickers, the datetime handling and the
/// validation messages all come for free and stay in step with the model.
///
/// ```ignore
/// // GET /ticket/new
/// let html = Form::new(&engine, "ticket")
///     .title("New ticket")
///     .fields(["subject", "body", "priority"])
///     .redirect("/tickets/{id}")
///     .render_for(&headers, &state).await?;   // 401/403 rather than a form that can't submit
/// ```
pub struct Form<'a> {
    engine: &'a Engine,
    slug: String,
    dom_id: Option<String>,
    title: Option<String>,
    description: Option<String>,
    heading: Option<bool>,
    edit_id: Option<String>,
    fields: Vec<String>,
    omit: Vec<String>,
    submit_label: Option<String>,
    saved_message: Option<String>,
    cancel_href: Option<String>,
    redirect: Option<String>,
    initial: Vec<(String, Value)>,
    /// [`choices`](Form::choices): `(relation, filters on its target)`.
    choices: Vec<(String, Vec<(String, String)>)>,
    /// Inside a [`Picker`](super::Picker)'s dialog: no card (the dialog is one).
    embedded: bool,
}

impl<'a> Form<'a> {
    /// A form that **creates** a row of `slug`. Add [`edit`](Form::edit) to update one. It writes only
    /// that, so build the same `Form` for the `POST` as for the `GET` ([`submit`](Form::submit)).
    pub fn new(engine: &'a Engine, slug: impl Into<String>) -> Self {
        Self {
            engine,
            slug: slug.into(),
            dom_id: None,
            title: None,
            description: None,
            heading: None,
            edit_id: None,
            fields: Vec::new(),
            omit: Vec::new(),
            submit_label: None,
            saved_message: None,
            cancel_href: None,
            redirect: None,
            initial: Vec::new(),
            choices: Vec::new(),
            embedded: false,
        }
    }

    /// Edit this existing row: the form renders its current values and saves over them.
    pub fn edit(mut self, id: impl Into<String>) -> Self {
        self.edit_id = Some(id.into());
        self
    }
    /// Heading in the card header. Setting a title (or a description) shows the header; without
    /// either there is none, since an app page usually has its own heading already.
    pub fn title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }
    /// A muted line under the title — what this form is for.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
    /// Force the card header on or off, overriding the "on if titled" default.
    pub fn heading(mut self, on: bool) -> Self {
        self.heading = Some(on);
        self
    }
    /// Render **only** these columns, in this order. Without it the form shows every writable
    /// column, which is the admin's default and rarely what a user-facing form wants.
    pub fn fields<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.fields = names.into_iter().map(Into::into).collect();
        self
    }
    /// Drop these columns, keeping the rest (the complement of [`fields`](Form::fields)).
    pub fn omit<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.omit = names.into_iter().map(Into::into).collect();
        self
    }
    /// Text on the submit button. Default: `Save`.
    pub fn submit_label(mut self, label: impl Into<String>) -> Self {
        self.submit_label = Some(label.into());
        self
    }
    /// The confirmation shown after a save when there is no [`redirect`](Form::redirect).
    /// Default: `Saved.`
    pub fn saved_message(mut self, msg: impl Into<String>) -> Self {
        self.saved_message = Some(msg.into());
        self
    }
    /// Show a Cancel link to this URL. Without it there is no Cancel button.
    pub fn cancel(mut self, href: impl Into<String>) -> Self {
        self.cancel_href = Some(href.into());
        self
    }
    /// Where [`submit`](Form::submit) points after a successful save. `{id}` is replaced with the
    /// saved row's id, so `"/tickets/{id}"` lands on the new row. Without it the form redirects to
    /// itself and shows [`saved_message`](Form::saved_message).
    pub fn redirect(mut self, url: impl Into<String>) -> Self {
        self.redirect = Some(url.into());
        self
    }
    /// Pre-fill `field` in the **create** form with `value`, for this request — what
    /// [`MetaField::default`](crate::crud::MetaField::default) does once for every form,
    /// but chosen per page: the ticket's author is the caller, a reply's subject is the original's,
    /// the parent is the one the page is about.
    ///
    /// `value` is a stored value, as `default` takes: Unix seconds for a `.datetime()` column, the
    /// target's id for a to-one relation (an array of ids for a to-many). It is only a pre-fill —
    /// the operator can change it, and the write is checked like any other — so the field must be
    /// one the form renders; one it doesn't is a render-time error naming it. Ignored when editing:
    /// the row's own values win.
    ///
    /// ```ignore
    /// Form::new(&engine, "ticket").initial("reporter", who.id.parse::<i64>()?).initial("priority", "normal")
    /// ```
    pub fn initial(mut self, field: impl Into<String>, value: impl Into<Value>) -> Self {
        let field = field.into();
        self.initial.retain(|(n, _)| *n != field);
        self.initial.push((field, value.into()));
        self
    }
    /// Offer only the target rows matching `filters` in the relation `relation`'s input, for this
    /// request — the addresses of the airline the page is about, its aircraft. Each filter is
    /// `(name, value)` on the **target**, exactly as `filter[name]=value` in a table's URL: a field,
    /// a to-one relation by the target's id, or a to-many one (an N:M link table) by the rows it
    /// links. Several are ANDed.
    ///
    /// It narrows every input the relation may become: the `<select>` (a multi-select for a
    /// to-many) lists only the matching rows, and past the relation's `picker_threshold` the picker
    /// opens with the same filters, so its list, search and pages hold only those. A row already
    /// chosen outside them — the edited row's stored address, no longer the airline's — stays
    /// chosen and is marked, so an unchanged save keeps it. "+ New" is not offered.
    ///
    /// The save is checked against the filters as well: a posted id outside them, other than the
    /// one the row already holds, is refused under the field ("not one of the choices"). That is
    /// the form's check, made on its `POST` with the filters [`submit`](Form::submit)'s `Form` was
    /// built with — so build the same `Form` for both handlers. It is a convenience, not the rule
    /// itself: a CSV import or a call to `Engine` passes no form.
    ///
    /// `relation` must be a writable relation the form shows, and each filter name something its
    /// target can be filtered by; anything else is a render-time error naming it.
    ///
    /// ```ignore
    /// // address.relate(&operator): `operator` is the N:M through the operator_address link table
    /// Form::new(&engine, "work_order")
    ///     .choices("customeraddress", [("operator", op_id)])
    ///     .choices("aircraft", [("operator", op_id)])
    /// ```
    pub fn choices<I, K, V>(mut self, relation: impl Into<String>, filters: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: ToString,
    {
        let relation = relation.into();
        let filters = filters.into_iter().map(|(k, v)| (k.into(), v.to_string())).collect();
        self.choices.retain(|(n, _)| *n != relation);
        self.choices.push((relation, filters));
        self
    }
    pub(crate) fn embedded(mut self) -> Self {
        self.embedded = true;
        self
    }
    /// Namespaces the fragment's DOM id, so two forms for the same entity can share a page.
    pub fn dom_id(mut self, id: impl Into<String>) -> Self {
        self.dom_id = Some(id.into());
        self
    }

    /// Render the form, refusing rather than rendering one the caller could never submit:
    /// `Err(Error::Unauthorized)` (→ `401`) when the gate wants a login, `Err(Error::Forbidden)`
    /// (→ `403`) when it simply isn't permitted. A page handler turns the first into a redirect to
    /// the login page.
    ///
    /// `state` carries a rejected write's messages; [`ViewState::default`] is a fresh form. A
    /// `?saved=1` in your redirect target shows the saved message.
    pub async fn render_for(&self, headers: &HeaderMap, state: &ViewState) -> Result<String> {
        self.render_in(&Caller::new(headers), state).await
    }

    /// [`render_for`](Form::render_for) for a caller a [`Picker`](super::Picker) already asked about.
    pub(super) async fn render_in(&self, caller: &Caller<'_>, state: &ViewState) -> Result<String> {
        let headers = caller.headers();
        let op = if self.edit_id.is_some() { Operation::Update } else { Operation::Create };
        authorize(self.engine, op, &self.slug, caller).await?;
        let cols = self.engine.columns(&self.slug)?;
        check_widgets(&self.slug, &cols)?;
        check_fields(&self.slug, &cols, &self.fields, &self.omit, &[], self.edit_id.is_none())?;
        let shown = |name: &str| renders(&self.fields, &self.omit, name);
        check_initial(&self.slug, &cols, &self.initial, &shown)?;
        check_choices(self.engine, &self.slug, &cols, &self.choices, &shown)?;
        let tz = Tz::from_headers(headers);
        let row = match &self.edit_id {
            Some(id) => Some(self.engine.get(&self.slug, id).await?),
            None => None,
        };
        let fields = widgets::fields(
            self.engine,
            &cols,
            &shown,
            row.as_ref(),
            state,
            &tz,
            &widgets::Relations::new(&self.slug, caller),
            &widgets::Presets { initial: &self.initial, choices: &self.choices, ..Default::default() },
        )
        .await?;
        FormTmpl {
            dom_id: self.dom_id.clone().unwrap_or_default(),
            rejected: state.rejected.is_some(),
            has_header: self
                .heading
                .unwrap_or(self.title.is_some() || self.description.is_some()),
            title: self.title.clone().unwrap_or_else(|| self.slug.clone()),
            description: self.description.clone().unwrap_or_default(),
            op: if self.edit_id.is_some() { "update" } else { "create" },
            id: self.edit_id.clone().unwrap_or_default(),
            csrf: csrf_token(self.engine, headers),
            saved: match state.saved {
                true => self.saved_message.clone().unwrap_or_else(|| "Saved.".into()),
                false => String::new(),
            },
            errors: banner(state, &fields),
            fields,
            cancel_href: self.cancel_href.clone().unwrap_or_default(),
            submit_label: self.submit_label.clone().unwrap_or_else(|| "Save".into()),
            bare: self.embedded,
        }
        .render()
        .map_err(render_err)
    }

    /// Apply this form's posted body. On success the target is [`redirect`](Form::redirect) with
    /// `{id}` filled in, else `?saved=1` on the current URL.
    ///
    /// It writes only what the form is: a create form refuses a posted update, and an edit form a
    /// posted create (`Err(Error::Forbidden)`, `403`) or an update naming another row's `_id`
    /// (`Err(Error::BadRequest)`, `400`). The page that rendered `.edit(id)` decided which row its
    /// caller may change; the body can't widen that.
    pub async fn submit(
        &self,
        headers: &HeaderMap,
        client_ip: IpAddr,
        body: &[u8],
        state: &ViewState,
    ) -> Result<Outcome> {
        self.submit_in(&Caller::new(headers), client_ip, body, state).await
    }

    /// [`submit`](Form::submit) for a caller a [`Picker`](super::Picker) already asked about.
    pub(super) async fn submit_in(
        &self,
        caller: &Caller<'_>,
        client_ip: IpAddr,
        body: &[u8],
        state: &ViewState,
    ) -> Result<Outcome> {
        let posted = Posted::read(caller.headers(), body)?;
        if let Some(id) = &self.edit_id {
            if posted.one("_id") != Some(id.as_str()) {
                return Err(Error::BadRequest(format!(
                    "crud::Form({}): the posted row is not the one this form edits",
                    self.slug
                )));
            }
        }
        let cols = self.engine.columns(&self.slug)?;
        let shown = |name: &str| renders(&self.fields, &self.omit, name);
        let surface = Surface {
            engine: self.engine,
            slug: &self.slug,
            renders: &shown,
            query: ListQuery::default(),
            pins: Default::default(),
            choices: &self.choices,
            // A form saves one row, the way it was built to. Its query is the whole table, so a posted
            // delete-all or import must not get this far either.
            writes: Writes {
                create: self.edit_id.is_none(),
                update: self.edit_id.is_some(),
                delete: false,
                bulk_delete: false,
                import: false,
            },
        };
        match apply(&surface, &cols, caller, client_ip, &posted, state).await? {
            (Outcome::Done(_), key) => Ok(Outcome::Done(match &self.redirect {
                Some(url) => crate::urlform::fill_id(url, key.as_deref().unwrap_or_default()),
                None => "?saved=1".to_string(),
            })),
            (invalid, _) => Ok(invalid),
        }
    }
}

