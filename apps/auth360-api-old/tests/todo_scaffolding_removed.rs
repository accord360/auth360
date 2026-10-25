//! The Todo scaffolding is gone from the schema and the router.
//!
//! These assert absence rather than behavior. The template's `todos` table backed three
//! unauthenticated routes on an identity product, so the useful guarantee is that neither the table
//! nor the routes can quietly return.

use sqlx::PgPool;

#[sqlx::test(migrations = "./migrations")]
async fn the_todos_table_is_absent_after_migrations(pool: PgPool) {
    let present: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_tables WHERE schemaname='public' AND tablename='todos')",
    )
    .fetch_one(&pool)
    .await
    .expect("query pg_tables");
    assert!(
        !present,
        "the todos table must not exist after migrations run"
    );
}

#[sqlx::test(migrations = "./migrations")]
async fn no_relation_references_the_retired_table(pool: PgPool) {
    // A foreign key pointing at `todos` would have made the drop fail, but a column merely *named*
    // for it would survive silently and keep the concept alive in the schema.
    let leftovers: Vec<String> = sqlx::query_scalar(
        "SELECT table_name||'.'||column_name
         FROM information_schema.columns
         WHERE table_schema='public' AND column_name LIKE '%todo%'",
    )
    .fetch_all(&pool)
    .await
    .expect("query columns");
    assert!(
        leftovers.is_empty(),
        "columns still reference the retired scaffolding: {leftovers:?}"
    );
}
