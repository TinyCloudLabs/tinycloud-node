-- TC-1149: the grants file for one registration, run inside Amos's READ ONLY transaction.
-- :'cid' is the registration's policy_cid (psql -v cid=…). Output: grants.tsv, one line per
-- delegation to the registering key: delegator<TAB>expiry (RFC 3339 UTC or empty)<TAB>parent count.
-- Like the node's owner check (owner_holds_capabilities), it skips policy-minted sessions and
-- roots, and it also skips revoked grants.
\copy (SELECT d.delegator, COALESCE(to_char(d.expiry AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'), ''), (SELECT count(*) FROM parent_delegation p WHERE p.child = d.id) FROM delegation d JOIN policy_v3_registration r ON r.policy_cid = :'cid' WHERE (d.delegatee = r.owner_did OR d.delegatee LIKE r.owner_did || '#%') AND NOT (COALESCE(d.facts::jsonb, '{}'::jsonb) ?| ARRAY['xyz.tinycloud.policy/session-fact', 'xyz.tinycloud.policy/root-profile']) AND NOT EXISTS (SELECT 1 FROM revocation v WHERE v.revoked = d.id)) TO 'grants.tsv'
