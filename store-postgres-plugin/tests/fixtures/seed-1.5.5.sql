-- SPDX-License-Identifier: Apache-2.0
-- 501 rows in every 1.5.5 table but the single-row `store_revision`: one more than a copy page holds.
-- The 5 MB reason makes the byte bound, not the row bound, cut the `denylist` pages.
INSERT INTO keys (id, generation_hash, name, created_at, revision)
    SELECT 'vk_' || n, 'g' || n, 'Key ' || n, n, n FROM generate_series(1, 501) n;
INSERT INTO credentials (id, key_id, kind, slot, public_id, secret, secret_form, created_at, updated_at, revision)
    SELECT 'cr_' || n, 'vk_' || n, 'sigv4', 0, 'AK' || n, 'd' || n, 'digest', n, n, n FROM generate_series(1, 501) n;
INSERT INTO usage_windows (bucket_id, window_start, requests, billable_requests)
    SELECT 'b' || n, n, n, n FROM generate_series(1, 501) n;
INSERT INTO usage_ledger (bucket_id, window_start, model, tokens_input, tokens_output)
    SELECT 'b' || n, n, 'm', n, n FROM generate_series(1, 501) n;
INSERT INTO usage_metering (key_id, bucket, model, provider, requests)
    SELECT 'vk_' || n, n, 'm', 'p', n FROM generate_series(1, 501) n;
INSERT INTO audit_log (seq, ts, action, resource, outcome, principal, prev_hash, hash)
    SELECT n, n, 'create', 'key', 'ok', 'admin', 'h' || (n - 1), 'h' || n FROM generate_series(1, 501) n;
INSERT INTO denylist (sub, reason, created_at)
    SELECT 's' || n, CASE n WHEN 7 THEN repeat('x', 5000000) ELSE 'r' END, n FROM generate_series(1, 501) n;
