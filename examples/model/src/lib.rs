//! Example domain model + a helper to spin up a seeded in-memory SQLite database.
//! The `relativelylight` library knows nothing about any of this.

pub mod entities {
    pub mod author;
    pub mod author_publisher;
    pub mod event;
    pub mod post;
    pub mod post_tag;
    pub mod product;
    pub mod profile;
    pub mod publisher;
    pub mod tag;
    pub mod user;
}

pub use entities::{author, author_publisher, event, post, post_tag, product, profile, publisher, tag, user};

use sea_orm::{
    ActiveModelTrait, ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbErr,
    EntityTrait, Schema, Set,
};
use sea_orm::prelude::{ChronoDateTimeUtc, ChronoUnixTimestamp, Date};
use std::time::Duration;

/// An instant from Unix seconds, as an instant field holds it.
fn at(secs: i64) -> ChronoUnixTimestamp {
    ChronoUnixTimestamp::from(ChronoDateTimeUtc::from_timestamp(secs, 0).expect("a valid timestamp"))
}

/// Connect to an in-memory SQLite DB, create the schema from the entities, and seed data.
///
/// **The pool is pinned to one permanent connection on purpose.** An in-memory SQLite database lives
/// *inside* its connection, and a pool recycles connections — SeaORM defaults to a 30-minute
/// `max_lifetime` and a 10-minute `idle_timeout`. When the pool closes the connection holding the
/// database, the database goes with it, and the next query fails with `no such table: post`. So an
/// example left open for half an hour would lose its data, which looked like a bug in the library and
/// was a bug in this function.
///
/// A second connection would be just as bad: with plain `sqlite::memory:` each one gets its **own**
/// empty database, so whichever request landed on it would see no tables. `max_connections(1)` avoids
/// both, and the long lifetimes stop the one connection being retired underneath us. (A real app points
/// at a file or a server and needs none of this.)
pub async fn setup() -> Result<DatabaseConnection, DbErr> {
    const FOREVER: Duration = Duration::from_secs(100 * 365 * 24 * 60 * 60);
    let mut opt = ConnectOptions::new("sqlite::memory:".to_owned());
    opt.max_connections(1)
        .min_connections(1)
        .idle_timeout(FOREVER)
        .max_lifetime(FOREVER);
    let db = Database::connect(opt).await?;
    create_table(&db, author::Entity).await?;
    create_table(&db, publisher::Entity).await?;
    create_table(&db, author_publisher::Entity).await?;
    create_post_table(&db).await?;
    create_table(&db, user::Entity).await?;
    create_table(&db, profile::Entity).await?;
    create_table(&db, tag::Entity).await?;
    create_table(&db, post_tag::Entity).await?;
    create_table(&db, event::Entity).await?;
    create_table(&db, product::Entity).await?;
    seed(&db).await?;
    Ok(db)
}

/// The `post` table as its entity says, plus the rule a post's publishing house keeps: it is one
/// its author works with. That is a **composite foreign key** onto the link table,
/// `(author_id, publisher_id) → author_publisher`, which a `NULL` house skips. So every surface
/// is held to it — the admin table's dialogs, a CSV import, `Engine` — where the forms' `choices`
/// only keep the operator from picking a wrong one. It is `DEFERRABLE INITIALLY DEFERRED`, checked
/// at commit, because saving an author's houses rewrites the links (delete, then insert) inside one
/// transaction. SeaORM's entity can't say any of this, so it is added to the statement it builds.
/// (On PostgreSQL the same clause works; there it could also be named, for
/// `MetaModel::constraint_message` to find.)
async fn create_post_table(db: &DatabaseConnection) -> Result<(), DbErr> {
    let backend = db.get_database_backend();
    let sql = backend.build(&Schema::new(backend).create_table_from_entity(post::Entity)).to_string();
    let end = sql.rfind(')').expect("a CREATE TABLE statement ends with its column list");
    let rule = ", FOREIGN KEY (\"author_id\", \"publisher_id\") \
                REFERENCES \"author_publisher\" (\"author_id\", \"publisher_id\") \
                DEFERRABLE INITIALLY DEFERRED";
    db.execute_unprepared(&format!("{}{rule}{}", &sql[..end], &sql[end..])).await?;
    Ok(())
}

async fn create_table<E: EntityTrait>(db: &DatabaseConnection, e: E) -> Result<(), DbErr> {
    let backend = db.get_database_backend();
    let stmt = Schema::new(backend).create_table_from_entity(e);
    db.execute(&stmt).await?;
    Ok(())
}

async fn seed(db: &DatabaseConnection) -> Result<(), DbErr> {
    // The last author is left without contact details, so the nullable columns show both states.
    let authors = [
        ("Ada Lovelace", "UK", Some("ada@example.com"), Some("https://example.com/ada")),
        ("Bjarne Stroustrup", "DK", Some("bjarne@example.com"), None),
        ("Grace Hopper", "US", Some("grace@example.com"), Some("https://example.com/grace")),
        ("Linus Torvalds", "FI", Some("linus@example.com"), None),
        ("Barbara Liskov", "US", Some("barbara@example.com"), Some("https://example.com/liskov")),
        ("Alan Kay", "US", None, None),
    ];
    for (i, (name, country, email, homepage)) in authors.iter().enumerate() {
        author::ActiveModel {
            id: Set(i as i32 + 1),
            name: Set((*name).into()),
            country: Set((*country).into()),
            email: Set(email.map(Into::into)),
            homepage: Set(homepage.map(Into::into)),
        }
        .insert(db)
        .await?;
    }
    // Fifty more, so `author` is past the default `picker_threshold` (50): a post's author is edited
    // in the picker dialog. Delete six and it is a plain `<select>` again.
    let countries = ["CZ", "DE", "FR", "JP", "BR"];
    for i in 1..=50i32 {
        author::ActiveModel {
            id: Set(authors.len() as i32 + i),
            name: Set(format!("Guest author {i:02}")),
            country: Set(countries[i as usize % countries.len()].into()),
            email: Set(None),
            homepage: Set(None),
        }
        .insert(db)
        .await?;
    }

    // Four publishing houses, and which of them each named author works with. A post's house is one
    // of its author's: the post's edit page offers only those (`Form::choices`). The guest authors
    // work with none, so a post of theirs has no house to choose.
    let publishers = ["Addison-Wesley", "O'Reilly", "No Starch Press", "Manning"];
    for (i, name) in publishers.iter().enumerate() {
        publisher::ActiveModel { id: Set(i as i32 + 1), name: Set((*name).into()) }.insert(db).await?;
    }
    // Ada: AW · Bjarne: AW, O'Reilly · Grace: O'Reilly, No Starch · Linus: No Starch ·
    // Barbara: AW, Manning · Alan: O'Reilly, Manning
    let works_with: [&[i32]; 6] = [&[1], &[1, 2], &[2, 3], &[3], &[1, 4], &[2, 4]];
    for (a, houses) in works_with.iter().enumerate() {
        for h in *houses {
            author_publisher::ActiveModel { author_id: Set(a as i32 + 1), publisher_id: Set(*h) }
                .insert(db)
                .await?;
        }
    }

    // 56 tags, past the default picker threshold (50) as well: a to-many in the picker, with the
    // chosen tags as badges.
    let tags = [
        "rust", "systems", "beginner", "async", "web", "database", "testing", "performance",
        "macros", "traits", "lifetimes", "ownership", "borrowing", "concurrency", "wasm", "cli",
        "embedded", "networking", "security", "serialization", "parsing", "graphics", "gamedev",
        "ml", "data-science", "devops", "cloud", "docker", "kubernetes", "ffi", "unsafe", "generics",
        "iterators", "closures", "error-handling", "logging", "tracing", "benchmarking", "tooling",
        "cargo", "http", "json", "sql", "orm", "templates", "auth", "csrf", "sessions", "migrations",
        "sqlite", "postgres", "mysql", "tokio", "axum", "serde", "regex",
    ];
    for (i, name) in tags.iter().enumerate() {
        tag::ActiveModel {
            id: Set(i as i32 + 1),
            name: Set((*name).into()),
        }
        .insert(db)
        .await?;
    }

    // 45 posts → 2 pages at per_page 30; topics repeat so full-text search returns subsets.
    let topics = [
        "Rust", "Ownership", "Async", "Web", "Database", "Testing", "Performance", "Macros",
        "Traits", "Lifetimes",
    ];
    for i in 1..=45i32 {
        let topic = topics[(i as usize - 1) % topics.len()];
        post::ActiveModel {
            id: Set(i),
            title: Set(format!("{topic} deep dive #{i}")),
            // Two paragraphs, long enough that a table showing only the start of it has to cut.
            body: Set(format!(
                "Notes about {} — part {i}. What came up while working through it, the code that \
                 answered each question, and what is still open.\n\n\
                 The follow-ups from review are collected here, so part {} can start where this \
                 one stops.",
                topic.to_lowercase(),
                i + 1
            )),
            views: Set((i * 37) % 500),
            published: Set(i % 4 != 0), // a mix of published / draft for the Yes/No badge
            // Spread publish times across ~45 hours from a fixed base (2023-11-14T22:13:20Z), and
            // leave drafts unpublished (None) — so the datetime column shows both values and blanks.
            published_at: Set((i % 4 != 0).then(|| at(1_700_000_000i64 + i as i64 * 3600))),
            // Cycle through the variants, leaving every 7th row blank so the dropdown's "—" choice has
            // something to show (the column is nullable).
            status: Set(match i % 7 {
                0 => None,
                r => {
                    use post::Status::*;
                    Some([Draft, Review, Published, Archived][(r as usize - 1) % 4])
                }
            }),
            author_id: Set((i - 1) % authors.len() as i32 + 1),
            // A published post has a house, its author's first; a draft has none yet.
            publisher_id: Set((i % 4 != 0).then(|| works_with[(i as usize - 1) % authors.len()][0])),
        }
        .insert(db)
        .await?;

        let t1 = (i - 1) % tags.len() as i32 + 1;
        let t2 = i % tags.len() as i32 + 1;
        post_tag::ActiveModel {
            post_id: Set(i),
            tag_id: Set(t1),
        }
        .insert(db)
        .await?;
        if t2 != t1 {
            post_tag::ActiveModel {
                post_id: Set(i),
                tag_id: Set(t2),
            }
            .insert(db)
            .await?;
        }
    }

    for i in 1..=6i32 {
        user::ActiveModel {
            id: Set(i),
            username: Set(format!("user{i}")),
        }
        .insert(db)
        .await?;
        profile::ActiveModel {
            id: Set(i),
            user_id: Set(i),
            bio: Set(format!("Bio of user {i}")),
        }
        .insert(db)
        .await?;
    }
    // Timezone demo rows (registered by `crud-example`). They **straddle both 2026 DST transitions**
    // on purpose: in `Europe/Prague` the January rows read GMT+1 and the June ones GMT+2, from the
    // same integers. The EU switches on the last Sunday of March and October at 01:00 UTC.
    // `rsvp_by` is a calendar date beside them: it reads the same in every zone.
    // (name, happens_at as Unix seconds, rsvp_by as (year, month, day))
    type Seed = (&'static str, Option<i64>, Option<(i32, u32, u32)>);
    let events: &[Seed] = &[
        ("New Year's fireworks", Some(1767268800), Some((2025, 12, 20))), // 2026-01-01 12:00 UTC → 13:00 GMT+1
        ("Winter standup", Some(1768212000), None),       // 2026-01-12 10:00 UTC → 11:00 GMT+1
        ("Spring forward (01:00Z)", Some(1774746000), None), // 2026-03-29 01:00 UTC → 03:00 GMT+2 (02:00 skipped)
        ("Midsummer picnic", Some(1780315200), Some((2026, 5, 15))), // 2026-06-01 12:00 UTC → 14:00 GMT+2
        ("Summer release", Some(1783238400), None),       // 2026-07-05 08:00 UTC → 10:00 GMT+2
        ("Fall back (01:00Z)", Some(1792890000), None),   // 2026-10-25 01:00 UTC → 02:00 GMT+1 (02:00 repeats)
        ("Someday (no date yet)", None, None),            // a nullable timestamp, cleared
    ];
    for (i, (name, happens_at, rsvp_by)) in events.iter().enumerate() {
        event::ActiveModel {
            id: Set(i as i32 + 1),
            name: Set((*name).into()),
            happens_at: Set(happens_at.map(at)),
            rsvp_by: Set(rsvp_by.and_then(|(y, m, d)| Date::from_ymd_opt(y, m, d))),
        }
        .insert(db)
        .await?;
    }

    // The money demo's price list (registered by `crud-example`): prices an `f64` can't hold
    // exactly, and weights with as many decimal places as they need.
    let products: &[(&str, &str, Option<&str>)] = &[
        ("Paper clip", "0.10", Some("0.0004")),
        ("Stapler", "12.50", Some("0.35")),
        ("Desk lamp", "39.99", Some("1.2")),
        ("Office chair", "1234.56", Some("14.865")),
        ("Gift card", "25.00", None),
    ];
    for (i, (name, price, weight)) in products.iter().enumerate() {
        product::ActiveModel {
            id: Set(i as i32 + 1),
            name: Set((*name).into()),
            price: Set(price.parse().expect("a decimal")),
            weight_kg: Set(weight.map(|w| w.parse().expect("a decimal"))),
        }
        .insert(db)
        .await?;
    }

    Ok(())
}
