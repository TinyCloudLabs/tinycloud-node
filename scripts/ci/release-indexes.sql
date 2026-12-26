-- Performance indexes. A missing catalog row has NULL flags.
SELECT expected.index_name, i.indisvalid, i.indisready, i.indislive
FROM (VALUES
    ('idx_current_kv_space_deleted_key_c', 'current_kv'),
    ('idx_kv_write_space_value', 'kv_write'),
    ('idx_kv_delete_deleted_invocation', 'kv_delete'),
    ('idx_delegation_expiry_id', 'delegation'),
    ('idx_revocation_revoked_at', 'revocation'),
    ('idx_kv_write_epoch_seq', 'kv_write')
) AS expected(index_name, table_name)
LEFT JOIN pg_catalog.pg_class c ON c.relname = expected.index_name
    AND c.relnamespace = 'public'::pg_catalog.regnamespace
LEFT JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid
    AND i.indrelid = pg_catalog.to_regclass('public.' || expected.table_name);

-- Part 2B indexes, after the primary-key swap. Check uniqueness and PK order.
SELECT expected.index_name, pg_catalog.pg_get_indexdef(i.indexrelid), i.indisunique,
    i.indisvalid, i.indisready, i.indislive,
    i.indisunique = (expected.pk_columns IS NOT NULL)
        AND (expected.pk_columns IS NULL OR (i.indisprimary AND expected.pk_columns = ARRAY(
            SELECT pg_catalog.pg_get_indexdef(i.indexrelid, n, false)
            FROM pg_catalog.generate_series(1, i.indnkeyatts) AS n ORDER BY n
        ))) AS expected_definition
FROM (VALUES
    ('idx_invocation_issued_at', 'invocation', NULL),
    ('pk-epoch_order', 'epoch_order', ARRAY['space', 'parent', 'child']),
    ('pk-ability', 'ability', ARRAY['delegation', 'ability', 'resource'])
) AS expected(index_name, table_name, pk_columns)
LEFT JOIN pg_catalog.pg_class c ON c.relname = expected.index_name
    AND c.relnamespace = 'public'::pg_catalog.regnamespace
LEFT JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid
    AND i.indrelid = pg_catalog.to_regclass('public.' || expected.table_name)
ORDER BY expected.index_name;
