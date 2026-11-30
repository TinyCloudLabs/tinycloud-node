use sea_orm::DbBackend;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() != DbBackend::Postgres {
            return Ok(());
        }
        let db = manager.get_connection();
        // A CIDv1 raw/blake3 has a fixed prefix. Its final 52 base32 digits
        // encode the digest (including the two fixed bits in the first digit).
        // ASCII orders 2..7 before a..z, unlike bytea/digest order.
        db.execute_unprepared(
            r#"CREATE FUNCTION tc_delegation_cid_order(raw bytea) RETURNS text
               LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $fn$
               SELECT string_agg(substr('abcdefghijklmnopqrstuvwxyz234567', (COALESCE((
                   SELECT sum(((get_byte(raw, 2 + bit_index / 8) >> (7 - bit_index % 8)) & 1) << (4 - digit))
                   FROM generate_series(0, 4) digit
                   CROSS JOIN LATERAL (SELECT 5 * n + digit - 2 AS bit_index) bits
                   WHERE bit_index BETWEEN 0 AND 255
               ), 0) + 1)::integer, 1), '' ORDER BY n)
               FROM generate_series(0, 51) n
               $fn$"#,
        )
        .await?;
        db.execute_unprepared(
            "CREATE INDEX idx_delegation_account_granted_page ON delegation \
             (delegator, issued_at DESC NULLS LAST, (tc_delegation_cid_order(id) COLLATE \"C\"))",
        )
        .await?;
        db.execute_unprepared(
            "CREATE INDEX idx_delegation_account_received_page ON delegation \
             (delegatee, issued_at DESC NULLS LAST, (tc_delegation_cid_order(id) COLLATE \"C\"))",
        )
        .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if manager.get_database_backend() != DbBackend::Postgres {
            return Ok(());
        }
        let db = manager.get_connection();
        db.execute_unprepared("DROP INDEX idx_delegation_account_received_page")
            .await?;
        db.execute_unprepared("DROP INDEX idx_delegation_account_granted_page")
            .await?;
        db.execute_unprepared("DROP FUNCTION tc_delegation_cid_order(bytea)")
            .await?;
        Ok(())
    }
}
