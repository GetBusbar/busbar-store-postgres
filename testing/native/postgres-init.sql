-- SPDX-License-Identifier: Apache-2.0
-- Run by postgres-init.sh inside the CI postgres service container (psql, user busbar, database busbar_store_qa,
-- ON_ERROR_STOP) before the conformance runner. The store suite of testing/conformance/cases.toml opens a store over
-- this database: it must start with no native store, so what postgres-verify.sql reads back afterwards is the
-- runner's work alone.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'busbar_persistence_v4') THEN
    RAISE EXCEPTION 'INIT FAIL: busbar_store_qa already holds a native store (busbar_persistence_v4)';
  END IF;
END $$;
\echo postgres conformance init: ok
