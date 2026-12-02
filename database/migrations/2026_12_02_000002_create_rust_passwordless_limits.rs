use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("rust_passwordless_limits", |table| {
            table.string("bucket").length(64).primary();
            table.big_integer("attempts");
            table.big_integer("expires_at");
            table.index(["expires_at"]);
        })
        .await
}
