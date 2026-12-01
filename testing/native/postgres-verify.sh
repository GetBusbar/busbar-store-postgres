#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# busbar-ci SERVICE_VERIFY (conformance-kind-postgres only), after the runner: reads the server independently of the
# store and checks what the cases of testing/conformance/cases.toml left in it: each store suite instance's database
# (postgres-instances.sh) holds the native store that instance created, and busbar_store_qa, which no case names
# (the refusal and wipe cases refuse before any connection), still holds none.
set -eu
cd "$(dirname "$0")/../.."
. testing/native/postgres-instances.sh
for db in $instances; do
  echo "postgres conformance verify: $db"
  docker exec -i service psql -v ON_ERROR_STOP=1 -q -U busbar -d "$db" < testing/native/postgres-verify.sql
done
docker exec -i service psql -v ON_ERROR_STOP=1 -q -U busbar -d busbar_store_qa < testing/native/postgres-init.sql
