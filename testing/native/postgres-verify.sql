-- SPDX-License-Identifier: Apache-2.0
-- Run by postgres-verify.sh AFTER the conformance runner, over the database postgres-init.sql found clean. Reads the
-- server through the catalog and plain SQL, independently of the store. It proves the store suite's instance created
-- the native store in busbar_store_qa (store-postgres/src/native.rs SCHEMA and INDEX): the busbar_persistence_v4
-- schema with exactly the metadata, records and slots tables, each with its columns and types, the records_by_key
-- index, and exactly one metadata row (singleton true, facts present, source schema public, the url's current_schema()). The refusal and wipe
-- cases refuse before any connection, so nothing else may appear: no other non-system schema than public.
DO $$
DECLARE got text; want text;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'busbar_persistence_v4') THEN
    RAISE EXCEPTION 'VERIFY FAIL: no native store (busbar_persistence_v4) after the store suite';
  END IF;
  SELECT string_agg(nspname, ',' ORDER BY nspname) INTO got FROM pg_catalog.pg_namespace
    WHERE nspname NOT LIKE 'pg\_%' AND nspname <> 'information_schema';
  IF got <> 'busbar_persistence_v4,public' THEN
    RAISE EXCEPTION 'VERIFY FAIL: schemas are %, want busbar_persistence_v4,public', got;
  END IF;
  SELECT string_agg(c.relname || '.' || a.attname || ':' || t.typname || ':' || a.attnotnull::text, ',' ORDER BY c.relname, a.attnum)
    INTO got
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
    JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
    WHERE n.nspname = 'busbar_persistence_v4' AND c.relkind = 'r' AND a.attnum > 0 AND NOT a.attisdropped;
  want := 'metadata.singleton:bool:true,metadata.facts:bytea:true,metadata.source_schema:text:true,'
       || 'records.locator:bytea:true,records.namespace:bytea:true,records.key:bytea:true,records.value:bytea:true,'
       || 'slots.writer:bytea:true,slots.slot:int4:true,slots.seq:int8:true,slots.fp:bytea:true,'
       || 'slots.verdict:int2:true,slots.observed:int8:true';
  IF got IS DISTINCT FROM want THEN
    RAISE EXCEPTION 'VERIFY FAIL: native tables are %, want %', got, want;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_indexes WHERE schemaname = 'busbar_persistence_v4' AND tablename = 'records' AND indexname = 'records_by_key') THEN
    RAISE EXCEPTION 'VERIFY FAIL: the records_by_key index is missing';
  END IF;
  IF (SELECT count(*) FROM busbar_persistence_v4.metadata) <> 1
     OR NOT EXISTS (SELECT 1 FROM busbar_persistence_v4.metadata WHERE singleton AND octet_length(facts) > 0 AND source_schema = 'public') THEN
    RAISE EXCEPTION 'VERIFY FAIL: the metadata is not one bound row (singleton, facts, source schema public)';
  END IF;
END $$;
\echo postgres conformance verify: ok
