#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# busbar-ci SERVICE_VERIFY (conformance-kind-postgres only), after the runner: reads the server independently of the
# store and checks what the cases of testing/conformance/cases.toml left in it.
set -eu
cd "$(dirname "$0")/../.."
docker exec -i service psql -v ON_ERROR_STOP=1 -q -U busbar -d busbar_store_qa < testing/native/postgres-verify.sql
