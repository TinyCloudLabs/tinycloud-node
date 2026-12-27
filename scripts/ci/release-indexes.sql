-- Performance indexes. A missing catalog row has NULL flags.
SELECT expected.index_name, i.indisvalid, i.indisready, i.indislive,
    i.indexprs IS NULL AND (pg_catalog.pg_get_expr(i.indpred, i.indrelid) IS NOT DISTINCT FROM expected.predicate)
    AND (expected.last_key_collation IS NULL
        OR i.indcollation[pg_catalog.cardinality(expected.key_columns) - 1] = expected.last_key_collation::pg_catalog.regcollation)
    AND expected.key_columns = ARRAY(
        SELECT pg_catalog.pg_get_indexdef(i.indexrelid, n, false)
        FROM pg_catalog.generate_series(1, i.indnkeyatts) AS n ORDER BY n
    ) AS expected_definition
FROM (VALUES
    ('idx_current_kv_space_deleted_key_c', 'current_kv', ARRAY['space', 'deleted', 'key'], NULL, 'pg_catalog."C"'),
    ('idx_kv_write_space_value', 'kv_write', ARRAY['space', 'value', 'generation'], NULL, NULL),
    ('idx_kv_delete_deleted_invocation', 'kv_delete', ARRAY['deleted_invocation_id'], NULL, NULL),
    ('idx_delegation_expiry_id', 'delegation', ARRAY['expiry', 'id'], '(expiry IS NOT NULL)', NULL),
    ('idx_revocation_revoked_at', 'revocation', ARRAY['revoked_at'], '(revoked_at IS NOT NULL)', NULL),
    ('idx_kv_write_epoch_seq', 'kv_write', ARRAY['epoch', 'epoch_seq'], NULL, NULL)
) AS expected(index_name, table_name, key_columns, predicate, last_key_collation)
LEFT JOIN pg_catalog.pg_class c ON c.relname = expected.index_name
    AND c.relnamespace = 'public'::pg_catalog.regnamespace
LEFT JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid
    AND i.indrelid = pg_catalog.to_regclass('public.' || expected.table_name);

-- Part 2B indexes, after the primary-key swap.
SELECT expected.index_name, i.indisvalid, i.indisready, i.indislive,
    i.indexprs IS NULL AND i.indpred IS NULL
    AND i.indisunique = expected.is_primary AND i.indisprimary = expected.is_primary
    AND expected.key_columns = ARRAY(
        SELECT pg_catalog.pg_get_indexdef(i.indexrelid, n, false)
        FROM pg_catalog.generate_series(1, i.indnkeyatts) AS n ORDER BY n
    ) AS expected_definition
FROM (VALUES
    ('idx_invocation_issued_at', 'invocation', ARRAY['issued_at'], false),
    ('pk-epoch_order', 'epoch_order', ARRAY['space', 'parent', 'child'], true),
    ('pk-ability', 'ability', ARRAY['delegation', 'ability', 'resource'], true)
) AS expected(index_name, table_name, key_columns, is_primary)
LEFT JOIN pg_catalog.pg_class c ON c.relname = expected.index_name
    AND c.relnamespace = 'public'::pg_catalog.regnamespace
LEFT JOIN pg_catalog.pg_index i ON i.indexrelid = c.oid
    AND i.indrelid = pg_catalog.to_regclass('public.' || expected.table_name)
ORDER BY expected.index_name;
