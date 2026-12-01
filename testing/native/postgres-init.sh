#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# busbar-ci SERVICE_INIT (conformance-kind-postgres only), once the service container's port answers and before the
# runner: waits until the server takes queries, turns on TLS with this fixture's server certificate, and creates the
# clean database each store suite instance of testing/conformance/cases.toml opens (postgres-instances.sh).
#
# TLS (busbar 1.6.0 connects only over verified TLS, loopback included: BUSBAR-3160): busbar-ci draws a test PKI for
# this job (SERVICE_TLS, run as the leg's SERVICE_PRE) in $CI_PROJECT_DIR/.service-tls: a CA whose key is deleted once
# it signs (ca.pem) and the server certificate it signed for 127.0.0.1 and localhost (server.pem, server.key). Nothing
# is committed. The store case trusts that CA (roots_pem is {env:BUSBAR_TEST_SERVICE_CA_PEM}, which the leg exports)
# and dials with sslmode=verify-full.
set -eu
cd "$(dirname "$0")/../.."
timeout 60 sh -c 'until docker exec service pg_isready -U busbar -d busbar_store_qa -q; do sleep 1; done'

tls=/var/lib/postgresql/busbar-ci-tls
docker exec service mkdir -p "$tls"
for f in ca.pem server.pem server.key; do
  docker cp "$CI_PROJECT_DIR/.service-tls/$f" "service:$tls/$f"
done
docker exec service sh -c "chown -R postgres:postgres '$tls' && chmod 0700 '$tls' && chmod 0600 '$tls/server.key'"
docker exec -i service psql -v ON_ERROR_STOP=1 -q -U busbar -d busbar_store_qa <<SQL
ALTER SYSTEM SET ssl_cert_file = '$tls/server.pem';
ALTER SYSTEM SET ssl_key_file = '$tls/server.key';
ALTER SYSTEM SET ssl = on;
SELECT pg_reload_conf();
SQL
# The reload is asynchronous, and a certificate the server cannot load leaves ssl off: wait for a verified TLS
# session over TCP to 127.0.0.1 (the address and trust the store case uses).
timeout 30 sh -c "until [ \"\$(docker exec -e PGPASSWORD=busbar service psql 'host=127.0.0.1 port=5432 user=busbar dbname=busbar_store_qa sslmode=verify-full sslrootcert=$tls/ca.pem' -Atqc 'SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()' 2>/dev/null)\" = t ]; do sleep 1; done" \
  || { echo 'INIT FAIL: the postgres service does not serve TLS verifiable against the job CA (.service-tls/ca.pem)' >&2; docker logs --tail 50 service >&2; exit 1; }
echo 'postgres conformance init: verified TLS on 127.0.0.1:5432'

# One database per suite instance (postgres-instances.sh), created here, each checked clean.
. testing/native/postgres-instances.sh
for db in $instances; do
  docker exec service psql -v ON_ERROR_STOP=1 -q -U busbar -d busbar_store_qa -c "CREATE DATABASE \"$db\" OWNER busbar"
  docker exec -i service psql -v ON_ERROR_STOP=1 -q -U busbar -d "$db" < testing/native/postgres-init.sql
done
