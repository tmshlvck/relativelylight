//! Lockout — the brute-force brake in front of the **unauthenticated** credential checks: `POST
//! /login`, the still-pending second factor at `POST /login/totp`, and whatever the app checks itself
//! (HTTP Basic on a machine endpoint). An API key counts against the address inside
//! [`Auth::identify_key`](crate::auth::Auth::identify_key). See `docs/AUTH.md` §5e.
//!
//! Two counters, two tables, two deliberately separate types: [`UsernameLockout`](crate::auth::lockout::UsernameLockout)
//! keyed by account name and [`IpLockout`](crate::auth::lockout::IpLockout) keyed by source address.
//! What each counts and exempts is its own (only an address has a whitelist); the rows and the
//! arithmetic under them are one private `Counter`.
//!
//! **The rule.** A failure upserts the row (`failures += 1`, `last_failure_at = now`) *unless* the key
//! is already at the limit — a locked key records nothing, so an attacker can't push the expiry out.
//! A key is locked while `failures >= after` and `last_failure_at + duration > now`; once that passes,
//! the row reads as absent again and [`prune`](crate::auth::lockout::UsernameLockout::prune) deletes it. So the effective
//! semantics are **"`after` failures, each within `duration` of the previous, lock the key for
//! `duration` after the last one"** — a decaying window, not a strict sliding one. A successful check
//! clears the row.
//!
//! **Why the database.** These rows are the operator's interface: they show who is being guessed at,
//! and deleting one *is* the unlock — through the app's ordinary admin panel, gated, CSRF-checked and
//! audited like any other entity, with no bespoke endpoint. They also survive a restart (a deploy
//! must not hand every attacker a fresh budget) and are shared by every replica. Failures are rare in
//! normal operation, so this costs the DB nothing: a locked key is read-only, and a healthy system
//! writes here about never.
//!
//! **Nothing here is scheduled.** Expired rows are harmless (they read as absent and reset themselves
//! on the next failure), so pruning is the app's housekeeping call — see [`Auth::prune`](crate::auth::Auth::prune).

use ipnet::IpNet;
use sea_orm::ActiveValue::Set;
use sea_orm::{
    ColumnTrait, DatabaseConnection, DbErr, EntityTrait, Iterable, PrimaryKeyToColumn, PrimaryKeyTrait,
    QueryFilter,
};
use std::net::IpAddr;
use std::sync::Arc;

/// How many failures lock a key out, and for how long. Passed to [`Auth::new`](crate::auth::Auth::new)
/// — the brake is not optional, so there is no way to forget to configure it; `0` failures disables a
/// counter for a deployment that limits at its edge.
///
/// Defaults: 10 failures per account, 100 per address, both for 15 minutes. The address budget is
/// deliberately far looser: a locked address turns away *valid* callers too, which matters when your
/// users share one (CGNAT, an office NAT, a reverse proxy).
///
/// The *address* half takes the client's address as [`RealIp`](crate::middleware::RealIp), resolved once
/// at the edge by
/// [`resolve_real_ip`](crate::middleware::resolve_real_ip), which every consumer in this crate shares. An
/// app's own surfaces pass an address to [`IpLockout`] themselves.
///
/// Start from [`Lockout::default`] and set what you want with the builders below.
#[derive(Clone, Debug)]
pub struct Lockout {
    pub(crate) username_after: u32,
    pub(crate) username_duration_secs: i64,
    pub(crate) ip_after: u32,
    pub(crate) ip_duration_secs: i64,
    pub(crate) ip_whitelist: Vec<IpNet>,
}

impl Default for Lockout {
    fn default() -> Self {
        Self {
            username_after: 10,
            username_duration_secs: 15 * 60,
            ip_after: 100,
            ip_duration_secs: 15 * 60,
            ip_whitelist: Vec::new(),
        }
    }
}

impl Lockout {
    /// Failures per **account name** before it locks, and for how long: the lock lasts
    /// `duration_secs` after the last failure, and as much silence resets the count. `0` failures
    /// switches the counter off (nothing read or written); a duration is at least 1 second.
    pub fn accounts(mut self, after: u32, duration_secs: i64) -> Self {
        self.username_after = after;
        self.username_duration_secs = duration_secs;
        self
    }

    /// Failures per **source address** before it locks, and for how long (`0` = never). Keep this looser
    /// than the account limit: a locked address turns away valid callers too, and your users may share one
    /// (CGNAT, an office NAT).
    pub fn addresses(mut self, after: u32, duration_secs: i64) -> Self {
        self.ip_after = after;
        self.ip_duration_secs = duration_secs;
        self
    }

    /// Addresses **never** locked out or counted, on every surface, as CIDRs: an office range, a
    /// monitoring probe. Build the list with [`net::parse_nets`](crate::net::parse_nets); a rule
    /// matches an address however it arrived (IPv4-mapped or plain). It does not exempt the account
    /// counter, and there is no username whitelist (`docs/AUTH.md` §5e).
    pub fn whitelist(mut self, nets: Vec<ipnet::IpNet>) -> Self {
        self.ip_whitelist = nets;
        self
    }
}

/// A locked-out account. Table `auth_username_lockout`, one row per account name that has recent
/// failures — including names that don't exist, which must be counted too or the lockout itself
/// becomes an account-enumeration oracle. Register it in your admin panel (read + delete) to give
/// operators the unlock.
pub mod username_entity {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, serde::Serialize, serde::Deserialize)]
    #[sea_orm(table_name = "auth_username_lockout")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        /// The submitted account name, lower-cased so case can't dodge the bucket.
        pub username: String,
        pub failures: i32,
        /// Unix seconds of the most recent counted failure.
        pub last_failure_at: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// A locked-out source address. Table `auth_ip_lockout`, one row per address with recent failures.
pub mod ip_entity {
    use sea_orm::entity::prelude::*;

    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, serde::Serialize, serde::Deserialize)]
    #[sea_orm(table_name = "auth_ip_lockout")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        /// The client address, canonicalized (`IpAddr`'s own text form).
        pub ip: String,
        pub failures: i32,
        /// Unix seconds of the most recent counted failure.
        pub last_failure_at: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

/// The locked-accounts table for an accounts panel: the counter and its time
/// read-only, so the one thing an operator does is delete a row, which is the unlock. Show it with
/// `Table::create(false).edit(false)`; a row made by hand would lock someone out.
pub fn username_meta_model() -> crate::crud::MetaModel<username_entity::Entity> {
    use sea_orm::IdenStatic;
    use username_entity::Column as C;
    let mut m = crate::crud::MetaModel::new(username_entity::Entity);
    m.field(C::Username.as_str()).label = Some("Account".into());
    counter_fields(&mut m, C::Failures.as_str(), C::LastFailureAt.as_str());
    m
}

/// The locked-addresses table for an accounts panel; see [`username_meta_model`].
pub fn ip_meta_model() -> crate::crud::MetaModel<ip_entity::Entity> {
    use ip_entity::Column as C;
    use sea_orm::IdenStatic;
    let mut m = crate::crud::MetaModel::new(ip_entity::Entity);
    m.field(C::Ip.as_str()).label = Some("Address".into());
    counter_fields(&mut m, C::Failures.as_str(), C::LastFailureAt.as_str());
    m
}

fn counter_fields<E: sea_orm::EntityTrait>(
    m: &mut crate::crud::MetaModel<E>,
    failures: &str,
    last: &str,
) {
    let f = m.field(failures);
    f.label = Some("Failures".into());
    f.read_only = true;
    let f = m.field(last);
    f.label = Some("Last failure".into());
    f.read_only = true;
    f.datetime();
}

/// The account-name counter. Cheap to clone (a DB handle plus two numbers); get one from
/// [`Auth::username_lockout`](crate::auth::Auth::username_lockout) so the app's own credential checks
/// share the login form's budget.
#[derive(Clone, Debug)]
pub struct UsernameLockout(Counter<username_entity::Entity>);

impl UsernameLockout {
    pub(crate) fn new(db: DatabaseConnection, after: u32, duration_secs: i64) -> Self {
        Self(Counter::new(db, after, duration_secs))
    }

    /// Seconds until this account may be checked again, or `None` if it isn't locked. A pure read:
    /// call it *before* looking at the submitted secret, so a locked account costs no argon2 work and
    /// the answer says nothing about whether it exists.
    pub async fn locked(&self, username: &str) -> Option<i64> {
        self.0.locked(normalize_username(username)).await
    }

    /// Record one **checked and rejected** credential. Returns whether this failure is the one that
    /// locked the account, so the caller can log it once instead of on every subsequent attempt.
    ///
    /// Never record an attempt you refused for another reason — no credential presented, a failed CSRF
    /// check, or one already locked out — or a third party can spend someone else's budget.
    pub async fn record_failure(&self, username: &str) -> bool {
        self.0.record_failure(normalize_username(username)).await
    }

    /// Forget this account's failures — a successful check, or an operator unlock.
    pub async fn clear(&self, username: &str) {
        self.0.clear(normalize_username(username)).await
    }

    /// Delete rows whose lockout has expired. Optional for correctness (an expired row reads as absent
    /// and resets itself on the next failure) — this just keeps the table, and the admin panel, clean.
    /// Returns the number of rows removed.
    pub async fn prune(&self) -> Result<u64, DbErr> {
        self.0.prune().await
    }
}

/// The source-address counter — the only thing that brakes credentials carrying no account name (a
/// bearer token) and the only thing that catches username spraying.
#[derive(Clone, Debug)]
pub struct IpLockout {
    counter: Counter<ip_entity::Entity>,
    /// Never-locked-out networks (`Arc` so cloning the handle stays cheap).
    whitelist: Arc<Vec<IpNet>>,
}

impl IpLockout {
    pub(crate) fn new(
        db: DatabaseConnection,
        after: u32,
        duration_secs: i64,
        whitelist: Vec<IpNet>,
    ) -> Self {
        Self { counter: Counter::new(db, after, duration_secs), whitelist: Arc::new(whitelist) }
    }

    /// Whether this address is on the whitelist, and so never locked out or counted. Also the
    /// place to look when a lockout "isn't working": an over-broad rule silently exempts everyone.
    pub fn whitelisted(&self, ip: IpAddr) -> bool {
        crate::net::in_nets(&self.whitelist, ip)
    }

    /// Seconds until this address may be checked again, or `None` if it isn't locked. Pass the
    /// **real** client address, the `RealIp` the middleware resolved.
    pub async fn locked(&self, ip: IpAddr) -> Option<i64> {
        if self.whitelisted(ip) {
            return None;
        }
        self.counter.locked(canonical_key(ip)).await
    }

    /// Record one checked-and-rejected credential from this address; returns whether it just locked.
    pub async fn record_failure(&self, ip: IpAddr) -> bool {
        if self.whitelisted(ip) {
            return false; // never counted, so a whitelisted address can never accumulate a lockout
        }
        self.counter.record_failure(canonical_key(ip)).await
    }

    /// Forget this address's failures. **Not** called on a successful check: one valid credential
    /// shouldn't refund the budget a spraying source is burning.
    pub async fn clear(&self, ip: IpAddr) {
        self.counter.clear(canonical_key(ip)).await
    }

    /// Delete rows whose lockout has expired (see [`UsernameLockout::prune`]).
    pub async fn prune(&self) -> Result<u64, DbErr> {
        self.counter.prune().await
    }
}

/// A counter table: one row per key, its failures and the time of the last.
trait CounterTable: EntityTrait {
    const FAILURES: Self::Column;
    const LAST_FAILURE_AT: Self::Column;
    fn counts(row: &Self::Model) -> (i32, i64);
    fn first(key: String, now: i64) -> Self::ActiveModel;
}

impl CounterTable for username_entity::Entity {
    const FAILURES: Self::Column = username_entity::Column::Failures;
    const LAST_FAILURE_AT: Self::Column = username_entity::Column::LastFailureAt;
    fn counts(row: &Self::Model) -> (i32, i64) {
        (row.failures, row.last_failure_at)
    }
    fn first(key: String, now: i64) -> Self::ActiveModel {
        username_entity::ActiveModel { username: Set(key), failures: Set(1), last_failure_at: Set(now) }
    }
}

impl CounterTable for ip_entity::Entity {
    const FAILURES: Self::Column = ip_entity::Column::Failures;
    const LAST_FAILURE_AT: Self::Column = ip_entity::Column::LastFailureAt;
    fn counts(row: &Self::Model) -> (i32, i64) {
        (row.failures, row.last_failure_at)
    }
    fn first(key: String, now: i64) -> Self::ActiveModel {
        ip_entity::ActiveModel { ip: Set(key), failures: Set(1), last_failure_at: Set(now) }
    }
}

/// The rule of the module docs over one table, keyed by an already-normalized key.
#[derive(Clone, Debug)]
struct Counter<E> {
    db: DatabaseConnection,
    after: u32,
    duration: i64,
    table: std::marker::PhantomData<E>,
}

impl<E> Counter<E>
where
    E: CounterTable,
    <E::PrimaryKey as PrimaryKeyTrait>::ValueType: From<String>,
{
    fn new(db: DatabaseConnection, after: u32, duration_secs: i64) -> Self {
        Self { db, after, duration: duration_secs.max(1), table: std::marker::PhantomData }
    }

    async fn locked(&self, key: String) -> Option<i64> {
        if self.after == 0 {
            return None;
        }
        let row = E::find_by_id(key).one(&self.db).await.ok()??;
        let (failures, last) = E::counts(&row);
        retry_after(failures, last, self.after, self.duration)
    }

    /// Count one failure on `key`; `true` when it is locked now. Atomic in the database: concurrent
    /// failures each count (a read-then-write would let a burst of parallel guesses overwrite one
    /// another's counts and get many times the budget), and a key that is locked is left alone.
    async fn record_failure(&self, key: String) -> bool {
        use sea_orm::sea_query::{Expr, ExprTrait};
        if self.after == 0 {
            return false;
        }
        let now = crate::auth::now_secs();
        let live = Expr::col(E::LAST_FAILURE_AT).gt(now - self.duration);
        let locked = || live.clone().and(Expr::col(E::FAILURES).gte(self.after as i32));
        // A few rounds at most: a row inserted concurrently since our update is updated in the next.
        for _ in 0..3 {
            // A live count goes up by one; an expired one, a lock that ran out included, starts over.
            // `failures` is assigned first, so it reads the old `last_failure_at` on every backend.
            let bumped = E::update_many()
                .col_expr(E::FAILURES, Expr::case(live.clone(), Expr::col(E::FAILURES).add(1)).finally(1).into())
                .col_expr(E::LAST_FAILURE_AT, now.into())
                .filter(by_key::<E>(key.clone()))
                .filter(locked().not())
                .exec(&self.db)
                .await;
            match bumped {
                Ok(r) if r.rows_affected > 0 => {
                    let row = E::find_by_id(key).one(&self.db).await.ok().flatten();
                    return row.is_some_and(|r| E::counts(&r).0 as u32 >= self.after);
                }
                Ok(_) => {}
                Err(_) => return false,
            }
            // No row, or a locked one (left alone, so attempts can't push its expiry out) — or one a
            // concurrent first failure inserted since our update, which the next round counts on.
            if let Some(row) = E::find_by_id(key.clone()).one(&self.db).await.ok().flatten() {
                let (failures, last) = E::counts(&row);
                if retry_after(failures, last, self.after, self.duration).is_some() {
                    return false;
                }
                continue;
            }
            let inserted = E::insert(E::first(key.clone(), now))
                .on_conflict_do_nothing()
                .exec_without_returning(&self.db)
                .await;
            if matches!(inserted, Ok(sea_orm::TryInsertResult::Inserted(n)) if n > 0) {
                return 1 >= self.after;
            }
        }
        false
    }

    async fn clear(&self, key: String) {
        let _ = E::delete_by_id(key).exec(&self.db).await;
    }

    async fn prune(&self) -> Result<u64, DbErr> {
        let cutoff = crate::auth::now_secs() - self.duration;
        let res = E::delete_many().filter(E::LAST_FAILURE_AT.lt(cutoff)).exec(&self.db).await?;
        Ok(res.rows_affected)
    }
}

/// `primary key = key` for a counter table.
fn by_key<E: EntityTrait>(key: String) -> sea_orm::sea_query::SimpleExpr {
    let pk = E::PrimaryKey::iter().next().expect("a counter table has a primary key").into_column();
    pk.eq(key)
}

// ===================== The arithmetic =====================

/// Seconds left on the lockout, or `None` when the key is free: under the limit, or the last failure
/// has aged out (an expired row counts as no row — the pruner will collect it).
fn retry_after(failures: i32, last_failure_at: i64, after: u32, duration: i64) -> Option<i64> {
    if after == 0 {
        return None; // counter disabled
    }
    let expires = last_failure_at + duration;
    let now = crate::auth::now_secs();
    ((failures as u32) >= after && expires > now).then(|| (expires - now).max(1))
}

/// One address, one row: an IPv4 client seen as `::ffff:a.b.c.d` (dual-stack listener) and the same
/// client reported as `a.b.c.d` by a proxy must not end up as two keys.
fn canonical_key(ip: IpAddr) -> String {
    crate::net::canonical(ip).to_string()
}

/// Account names are case-folded and length-capped: the key is attacker-supplied (unknown names are
/// counted on purpose), so it must not become a way to write arbitrarily long rows.
fn normalize_username(username: &str) -> String {
    let lower = username.trim().to_lowercase();
    lower.chars().take(190).collect()
}


#[cfg(test)]
mod tests {
    use super::*;

    const AFTER: u32 = 3;
    const DURATION: i64 = 900;

    #[test]
    fn locks_only_at_the_limit_and_reports_the_wait() {
        let now = crate::auth::now_secs();
        assert_eq!(retry_after(2, now, AFTER, DURATION), None, "under the limit");
        let retry = retry_after(3, now, AFTER, DURATION).expect("locked at the limit");
        assert!((1..=DURATION).contains(&retry), "retry {retry} inside the window");
        // Part-way through, the wait shrinks; past it, the row reads as free again.
        let retry = retry_after(9, now - 300, AFTER, DURATION).expect("still locked");
        assert!((1..=DURATION - 299).contains(&retry), "retry {retry} has decayed");
        assert_eq!(retry_after(9, now - DURATION, AFTER, DURATION), None, "aged out");
        assert_eq!(retry_after(9, now - DURATION - 1, AFTER, DURATION), None);
    }

    #[test]
    fn a_limit_of_zero_never_locks() {
        assert_eq!(retry_after(1000, crate::auth::now_secs(), 0, DURATION), None);
    }

    #[test]
    fn usernames_are_folded_trimmed_and_capped() {
        assert_eq!(normalize_username("  Alice "), "alice");
        assert_eq!(normalize_username(&"x".repeat(500)).len(), 190, "attacker-supplied key is capped");
    }
}
