use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("rust_passwordless_challenges", |table| {
            table.string("account").length(64);
            table.string("kind").length(10);
            table.string("digest").length(64);
            table.string("nonce").length(32);
            table.string("email").length(254).nullable();
            table.big_integer("expires_at");
            table.primary(["account", "kind"]);
            table.index(["kind", "digest"]);
            table.index(["expires_at"]);
        })
        .await
}
