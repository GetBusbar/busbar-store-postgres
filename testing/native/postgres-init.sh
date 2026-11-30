#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# busbar-ci SERVICE_INIT (conformance-kind-postgres only), once the service container's port answers and before the
# runner: waits until the server takes queries, then checks the service database (BUSBAR_TEST_POSTGRES_URL's
# busbar_store_qa) is the clean one the cases of testing/conformance/cases.toml start from.
set -eu
cd "$(dirname "$0")/../.."
timeout 60 sh -c 'until docker exec service pg_isready -U busbar -d busbar_store_qa -q; do sleep 1; done'
docker exec -i service psql -v ON_ERROR_STOP=1 -q -U busbar -d busbar_store_qa < testing/native/postgres-init.sql
