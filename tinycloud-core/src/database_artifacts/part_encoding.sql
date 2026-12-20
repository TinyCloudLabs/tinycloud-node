-- At-rest encoding of artifact parts (TC-887). NULL = plaintext chunks,
-- 1 = each chunk is its own TCE1 blob. Sizes and hashes stay plaintext; the
-- account ledger charges the bytes actually stored.
ALTER TABLE artifact_part ADD COLUMN IF NOT EXISTS encoding smallint;
DO $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='artifact_part'::regclass
   AND conname='artifact_part_encoding_known') THEN
   ALTER TABLE artifact_part ADD CONSTRAINT artifact_part_encoding_known
     CHECK(encoding IS NULL OR encoding=1) NOT VALID;
 END IF;
END $$;

-- A sealed 1 MiB chunk stores 1 MiB + 64 header + 16 tags of 16 bytes.
DO $$
DECLARE c record;
BEGIN
 FOR c IN SELECT conname FROM pg_constraint WHERE conrelid='artifact_chunk'::regclass AND contype='c'
   AND conname<>'artifact_chunk_payload_bytes'
   AND pg_get_constraintdef(oid) LIKE '%octet_length(payload)%' LOOP
   EXECUTE format('ALTER TABLE artifact_chunk DROP CONSTRAINT %I', c.conname);
 END LOOP;
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='artifact_chunk'::regclass
   AND conname='artifact_chunk_payload_bytes') THEN
   ALTER TABLE artifact_chunk ADD CONSTRAINT artifact_chunk_payload_bytes
     CHECK(octet_length(payload) BETWEEN 1 AND 1048896) NOT VALID;
 END IF;
END $$;

-- Stored bytes of a part of `size` plaintext bytes in 1 MiB chunks. A TCE1
-- chunk of n plaintext bytes stores n + 64 + 16*max(1, ceil(n/65536)).
CREATE OR REPLACE FUNCTION artifact_part_stored_bytes(size bigint, encoding smallint)
RETURNS bigint LANGUAGE sql IMMUTABLE AS $$
 SELECT CASE WHEN encoding IS NULL OR size<=0 THEN size
 ELSE size + ((size+1048575)/1048576)*320 - 256
   + 16*GREATEST(1,(size-((size+1048575)/1048576-1)*1048576+65535)/65536) END
$$;

CREATE OR REPLACE FUNCTION artifact_reserve_part(p_service text,p_space text,p_name text,p_id text,p_owner text,
 p_size bigint,p_count integer,p_revision bigint,p_hash text,p_wal boolean,p_encoding smallint)
RETURNS boolean LANGUAGE plpgsql SET lock_timeout='50ms' AS $$
DECLARE base record; existing boolean; credit bigint:=0; cap bigint; part_cap bigint; replaced bigint:=0;
 stored bigint; replaced_stored bigint:=0;
BEGIN
 IF p_owner<>artifact_owner(p_space) THEN RAISE EXCEPTION 'TC2917_LAYOUT: owner mismatch'; END IF;
 IF p_encoding IS NOT NULL AND p_encoding<>1 THEN RAISE EXCEPTION 'TC2917_LAYOUT: unknown part encoding'; END IF;
 PERFORM 1 FROM artifact_account WHERE owner=p_owner FOR UPDATE;
 SELECT revision,size_bytes,checkpoint_size_bytes,delta_size_bytes,checkpoint_content_hash,checkpoint_part_id,delta_part_id INTO base FROM database_artifact WHERE service=p_service AND space=p_space AND name=p_name;
 existing:=FOUND;
 IF (p_revision IS NULL AND existing) OR (p_revision IS NOT NULL AND
   (NOT existing OR base.revision<>p_revision OR base.checkpoint_content_hash<>p_hash)) THEN
   RAISE EXCEPTION 'TC2917_LAYOUT: superseded reservation';
 END IF;
 IF p_wal AND (NOT existing OR base.checkpoint_part_id IS NULL) THEN RAISE EXCEPTION 'TC2917_LAYOUT: missing checkpoint'; END IF;
 IF EXISTS(SELECT 1 FROM artifact_part WHERE service=p_service AND space=p_space AND name=p_name AND replacing) THEN RAISE EXCEPTION USING ERRCODE='TC001', MESSAGE='TC2917_BUSY'; END IF;
 SELECT account_limit,artifact_limit INTO cap,part_cap FROM artifact_storage_settings WHERE id=1;
 -- The artifact ceiling is on the plaintext database.
 IF p_size<0 OR p_count<>((p_size+1048575)/1048576) OR
    p_size+(CASE WHEN p_wal THEN base.checkpoint_size_bytes ELSE 0 END)>part_cap THEN RETURN false; END IF;
 stored:=artifact_part_stored_bytes(p_size,p_encoding);
 IF existing THEN
   replaced:=CASE WHEN p_wal THEN base.delta_size_bytes ELSE base.size_bytes END;
   IF base.checkpoint_part_id IS NULL THEN
     replaced_stored:=replaced;
   ELSE
     SELECT COALESCE(sum(artifact_part_stored_bytes(size_bytes,encoding)),0) INTO replaced_stored
       FROM artifact_part WHERE service=p_service AND space=p_space AND name=p_name
        AND part_id IN (CASE WHEN p_wal THEN base.delta_part_id ELSE base.checkpoint_part_id END,
                        CASE WHEN p_wal THEN NULL ELSE base.delta_part_id END);
   END IF;
 END IF;
 credit:=LEAST(replaced,p_size);
 -- A rewrite that stores no more, or holds no more plaintext, than what it
 -- replaces is admitted at any usage. The second case lets an account that is
 -- over its cap only by the sealing overhead of its re-sealed parts keep
 -- writing; it adds at most the overhead of sealing p_size bytes.
 UPDATE artifact_account SET reserved_bytes=reserved_bytes+stored,credit_bytes=credit_bytes+credit
 WHERE owner=p_owner AND ((existing AND (stored<=replaced_stored OR p_size<=replaced)) OR
   legacy_bytes+reserved_bytes-credit_bytes-replaced_stored+stored<=cap);
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO artifact_part(service,space,name,part_id,owner,size_bytes,chunk_count,
   replacement_credit,replacing,replaces_part_id,replaces_delta_part_id,encoding)
 VALUES(p_service,p_space,p_name,p_id,p_owner,p_size,p_count,credit,existing,
   CASE WHEN existing THEN CASE WHEN p_wal THEN base.delta_part_id ELSE base.checkpoint_part_id END ELSE NULL END,
   CASE WHEN existing AND NOT p_wal THEN base.delta_part_id ELSE NULL END,p_encoding);
 RETURN true;
EXCEPTION WHEN lock_not_available THEN
 RAISE EXCEPTION USING ERRCODE='TC001', MESSAGE='TC2917_BUSY';
END $$;

-- Writers that predate encodings reserve plaintext parts.
CREATE OR REPLACE FUNCTION artifact_reserve_part(p_service text,p_space text,p_name text,p_id text,p_owner text,
 p_size bigint,p_count integer,p_revision bigint,p_hash text,p_wal boolean)
RETURNS boolean LANGUAGE sql AS $$
 SELECT artifact_reserve_part(p_service,p_space,p_name,p_id,p_owner,p_size,p_count,p_revision,p_hash,p_wal,NULL::smallint)
$$;

-- A sealed copy of one published plaintext part, for the re-seal pass. Same plaintext size and chunk count; it takes no replacement credit
-- and no account admission, so the stored overlap is charged until the old
-- part is reclaimed, and a full account can still be converted.
CREATE OR REPLACE FUNCTION artifact_reserve_reseal(p_service text,p_space text,p_name text,p_id text,p_old text)
RETURNS boolean LANGUAGE plpgsql SET lock_timeout='50ms' AS $$
DECLARE old artifact_part%ROWTYPE; who text:=artifact_owner(p_space);
BEGIN
 PERFORM 1 FROM artifact_account WHERE owner=who FOR UPDATE;
 SELECT * INTO old FROM artifact_part WHERE service=p_service AND space=p_space AND name=p_name
   AND part_id=p_old FOR SHARE;
 IF NOT FOUND OR old.state<>'published' OR old.encoding IS NOT NULL OR old.owner<>who
    OR old.content_hash IS NULL THEN RETURN false; END IF;
 IF NOT EXISTS(SELECT 1 FROM database_artifact WHERE service=p_service AND space=p_space AND name=p_name
   AND NOT frozen AND (checkpoint_part_id=p_old OR delta_part_id=p_old)) THEN RETURN false; END IF;
 INSERT INTO artifact_part(service,space,name,part_id,owner,size_bytes,chunk_count,encoding)
 VALUES(p_service,p_space,p_name,p_id,who,old.size_bytes,old.chunk_count,1);
 UPDATE artifact_account SET reserved_bytes=reserved_bytes+artifact_part_stored_bytes(old.size_bytes,1::smallint)
  WHERE owner=who;
 RETURN true;
EXCEPTION WHEN lock_not_available THEN
 RAISE EXCEPTION USING ERRCODE='TC001', MESSAGE='TC2917_BUSY';
END $$;

-- Whether `new_id` is a sealed copy of the plaintext part `old_id`.
CREATE OR REPLACE FUNCTION artifact_part_resealed(p_service text,p_space text,p_name text,old_id text,new_id text)
RETURNS boolean LANGUAGE sql STABLE AS $$
 SELECT EXISTS(SELECT 1 FROM artifact_part o JOIN artifact_part n
   ON (n.service,n.space,n.name)=(o.service,o.space,o.name)
  WHERE o.service=p_service AND o.space=p_space AND o.name=p_name AND o.part_id=old_id AND n.part_id=new_id
    AND o.encoding IS NULL AND n.encoding=1 AND n.state IN ('sealed','published')
    AND n.size_bytes=o.size_bytes AND n.chunk_count=o.chunk_count AND n.content_hash=o.content_hash)
$$;

CREATE OR REPLACE FUNCTION artifact_layout_guard() RETURNS trigger LANGUAGE plpgsql AS $guard$
BEGIN
 IF TG_OP='UPDATE' AND OLD.checkpoint_part_id IS NOT NULL THEN
   IF NOT (
     NEW.frozen IS DISTINCT FROM OLD.frozen
     AND (
       NEW.service, NEW.space, NEW.name, NEW.revision, NEW.content_hash,
       NEW.payload, NEW.size_bytes, NEW.backend, NEW.storage_mode,
       NEW.created_at, NEW.updated_at, NEW.checkpoint_size_bytes,
       NEW.checkpoint_content_hash, NEW.delta_payload, NEW.delta_content_hash,
       NEW.delta_size_bytes, NEW.checkpoint_part_id, NEW.delta_part_id,
       NEW.layout_generation
     ) IS NOT DISTINCT FROM (
       OLD.service, OLD.space, OLD.name, OLD.revision, OLD.content_hash,
       OLD.payload, OLD.size_bytes, OLD.backend, OLD.storage_mode,
       OLD.created_at, OLD.updated_at, OLD.checkpoint_size_bytes,
       OLD.checkpoint_content_hash, OLD.delta_payload, OLD.delta_content_hash,
       OLD.delta_size_bytes, OLD.checkpoint_part_id, OLD.delta_part_id,
       OLD.layout_generation
     )
   ) THEN
     IF OLD.frozen THEN
       RAISE EXCEPTION USING ERRCODE = 'TC002', MESSAGE = 'TC1491_FROZEN: database artifact is frozen';
     END IF;
     IF NEW.checkpoint_part_id IS NULL OR NEW.storage_mode<>'checkpoint-parts-v1'
        OR NEW.layout_generation<>OLD.layout_generation+1
        OR NEW.revision<=OLD.revision
        OR (NEW.checkpoint_part_id,NEW.delta_part_id) IS NOT DISTINCT FROM (OLD.checkpoint_part_id,OLD.delta_part_id) THEN
       -- A re-seal swaps a plaintext part for its sealed copy at the same
       -- revision: the metadata stays the same and each swapped part must
       -- hold the same plaintext.
       IF NOT (
         NEW.checkpoint_part_id IS NOT NULL AND NEW.storage_mode='checkpoint-parts-v1'
         AND NEW.layout_generation=OLD.layout_generation+1
         AND NEW.revision=OLD.revision
         AND (NEW.checkpoint_part_id,NEW.delta_part_id) IS DISTINCT FROM (OLD.checkpoint_part_id,OLD.delta_part_id)
         AND (NEW.delta_part_id IS NULL)=(OLD.delta_part_id IS NULL)
         AND (
           NEW.content_hash, NEW.payload, NEW.size_bytes, NEW.backend,
           NEW.created_at, NEW.updated_at, NEW.checkpoint_size_bytes,
           NEW.checkpoint_content_hash, NEW.delta_payload, NEW.delta_content_hash,
           NEW.delta_size_bytes, NEW.frozen
         ) IS NOT DISTINCT FROM (
           OLD.content_hash, OLD.payload, OLD.size_bytes, OLD.backend,
           OLD.created_at, OLD.updated_at, OLD.checkpoint_size_bytes,
           OLD.checkpoint_content_hash, OLD.delta_payload, OLD.delta_content_hash,
           OLD.delta_size_bytes, OLD.frozen
         )
         AND (NEW.checkpoint_part_id=OLD.checkpoint_part_id
              OR artifact_part_resealed(NEW.service,NEW.space,NEW.name,OLD.checkpoint_part_id,NEW.checkpoint_part_id))
         AND (NEW.delta_part_id IS NOT DISTINCT FROM OLD.delta_part_id
              OR artifact_part_resealed(NEW.service,NEW.space,NEW.name,OLD.delta_part_id,NEW.delta_part_id))
       ) THEN
         RAISE EXCEPTION 'TC2917_LAYOUT: legacy writes cannot replace checkpoint parts';
       END IF;
     END IF;
   END IF;
 END IF;
 IF TG_OP<>'DELETE' AND NEW.checkpoint_part_id IS NOT NULL THEN
   IF NEW.storage_mode<>'checkpoint-parts-v1' OR NEW.delta_payload IS NOT NULL OR octet_length(NEW.payload)<>0
      OR (NEW.delta_part_id IS NULL)<>(NEW.delta_content_hash IS NULL)
      OR (NEW.delta_part_id IS NULL AND NEW.delta_size_bytes<>0) THEN
     RAISE EXCEPTION 'TC2917_LAYOUT: invalid checkpoint layout';
   END IF;
   IF TG_OP='INSERT' AND NEW.layout_generation<>1 THEN RAISE EXCEPTION 'TC2917_LAYOUT: invalid generation'; END IF;
 END IF;
 IF TG_OP='DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
END $guard$;

CREATE OR REPLACE FUNCTION artifact_reap_one(p_service text,p_space text,p_name text,p_id text,
 abort_upload boolean DEFAULT false) RETURNS boolean LANGUAGE plpgsql SET lock_timeout='50ms' AS $$
DECLARE p artifact_part%ROWTYPE; next_ordinal integer; child_credit bigint;
BEGIN
 SELECT * INTO p FROM artifact_part WHERE service=p_service AND space=p_space AND name=p_name AND part_id=p_id;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM 1 FROM artifact_account WHERE owner=p.owner FOR UPDATE;
 SELECT * INTO p FROM artifact_part WHERE service=p_service AND space=p_space
   AND name=p_name AND part_id=p_id FOR UPDATE;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM database_artifact d WHERE d.service=p.service
   AND d.space=p.space AND d.name=p.name AND
   (d.checkpoint_part_id=p.part_id OR d.delta_part_id=p.part_id)) THEN RETURN false; END IF;
 IF NOT abort_upload AND p.state<>'deleting' AND p.lease_until>clock_timestamp() THEN RETURN false; END IF;
 UPDATE artifact_part SET state='deleting',lease_until=clock_timestamp() WHERE service=p.service AND space=p.space AND name=p.name AND part_id=p.part_id;
 SELECT ordinal INTO next_ordinal FROM artifact_chunk WHERE service=p.service AND space=p.space
   AND name=p.name AND part_id=p.part_id ORDER BY ordinal LIMIT 1;
 IF FOUND THEN DELETE FROM artifact_chunk WHERE service=p.service AND space=p.space
   AND name=p.name AND part_id=p.part_id AND ordinal=next_ordinal; END IF;
 IF NOT EXISTS(SELECT 1 FROM artifact_chunk WHERE service=p.service AND space=p.space AND name=p.name AND part_id=p.part_id) THEN
   -- Reduce overlapping credit only after this whole old part is gone.
   -- Keeping its credit after removing its byte charge would undercount live
   -- usage while another retired part is still awaiting collection.
   SELECT COALESCE(sum(LEAST(replacement_credit,p.size_bytes)),0) INTO child_credit FROM artifact_part
    WHERE service=p.service AND space=p.space AND name=p.name
      AND (replaces_part_id=p.part_id OR replaces_delta_part_id=p.part_id);
   UPDATE artifact_part SET replacement_credit=replacement_credit-LEAST(replacement_credit,p.size_bytes),
     replaces_part_id=CASE WHEN replaces_part_id=p.part_id THEN NULL ELSE replaces_part_id END,
     replaces_delta_part_id=CASE WHEN replaces_delta_part_id=p.part_id THEN NULL ELSE replaces_delta_part_id END
    WHERE service=p.service AND space=p.space AND name=p.name
      AND (replaces_part_id=p.part_id OR replaces_delta_part_id=p.part_id);
   UPDATE artifact_part SET replacing=false
    WHERE service=p.service AND space=p.space AND name=p.name AND state='published'
      AND replaces_part_id IS NULL AND replaces_delta_part_id IS NULL AND replacement_credit=0;
   DELETE FROM artifact_part WHERE service=p.service AND space=p.space AND name=p.name AND part_id=p.part_id;
   -- The part was charged its stored bytes at reservation.
   UPDATE artifact_account SET reserved_bytes=reserved_bytes-artifact_part_stored_bytes(p.size_bytes,p.encoding),
     credit_bytes=credit_bytes-p.replacement_credit-child_credit WHERE owner=p.owner;
 END IF;
 RETURN true;
END $$;

-- `strict` records here, once, that no plaintext part it reads is left
-- (TC-887). `tag` is a TCE1 seal of nothing under the deployment's re-seal
-- key (`BlobIdentity::SqlPartReseal`, docs/at-rest/INTERFACES.md §4); a node
-- that finds a valid tag refuses every plaintext part from then on, and one
-- that finds none, or an invalid one, runs the pass again before it does.
CREATE TABLE IF NOT EXISTS artifact_part_strict(
 id smallint PRIMARY KEY CHECK(id=1),
 tag bytea NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT statement_timestamp());

-- The re-seal pass looks for published plaintext parts. Once a
-- node seals its writes, this index holds only parts not yet converted.
CREATE INDEX IF NOT EXISTS artifact_part_plaintext ON artifact_part(service,space,name)
 WHERE encoding IS NULL AND state='published';
