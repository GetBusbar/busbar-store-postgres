-- SPDX-License-Identifier: Apache-2.0
-- Run by postgres-init.sh inside the CI postgres service container (psql, user busbar, ON_ERROR_STOP) before the
-- conformance runner, over each store suite instance's database (postgres-instances.sh), and by postgres-verify.sh
-- over busbar_store_qa after it. The store suite of testing/conformance/cases.toml opens each instance over its own
-- database: it must start with no native store, so what postgres-verify.sql reads back afterwards is the runner's
-- work alone.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = 'busbar_persistence_v4') THEN
    RAISE EXCEPTION 'INIT FAIL: % already holds a native store (busbar_persistence_v4)', current_database();
  END IF;
END $$;
\echo postgres conformance init: ok
