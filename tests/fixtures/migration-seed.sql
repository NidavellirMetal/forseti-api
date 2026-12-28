-- Synthetic rows for the migration round trip. They use the schema of release v0.3.1.
INSERT INTO guardrail_versions (tag, commit_sha, index_sha256, imported_at, is_latest) VALUES
    ('0.0.1-synthetic', repeat('a', 40), repeat('1', 64), '2026-01-01T00:00:00Z', false),
    ('0.0.2-synthetic', repeat('b', 40), repeat('2', 64), '2026-02-01T00:00:00Z', true);
INSERT INTO packs (version_id, dir, prefix, kind, title, languages)
    SELECT id, 'synthetic', 'SYN', 'language', 'Synthetic pack', ARRAY['python'] FROM guardrail_versions;
INSERT INTO categories (version_id, token, label)
    SELECT id, 'TEST', 'Testing' FROM guardrail_versions;
INSERT INTO guardrails (
    version_id, gid, pack_dir, kind, prefix, category, section, text, rationale, languages,
    source_path, source_line
)
    SELECT v.id, format('SYN-TEST-%s', lpad(n::text, 3, '0')), 'synthetic', 'language', 'SYN',
        'TEST', 'Tests', format('Synthetic rule %s', n),
        CASE WHEN n % 2 = 0 THEN 'Synthetic reason' END, ARRAY['python'], 'synthetic.md', n
    FROM guardrail_versions v, generate_series(1, 50) n;
INSERT INTO thresholds (version_id, pack_dir, key, default_value, gid)
    SELECT id, 'synthetic', 'coverage', '95', 'SYN-TEST-001' FROM guardrail_versions;
-- Two GitHub repositories had the same name, one after the other.
INSERT INTO repos (github_repository_id, full_name, first_seen, last_report_at) VALUES
    ('1001', 'example/reused', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z'),
    ('1002', 'example/reused', '2026-03-01T00:00:00Z', '2026-03-02T00:00:00Z'),
    ('1003', 'example/unpinned', '2026-03-01T00:00:00Z', '2026-03-03T00:00:00Z');
INSERT INTO reports (
    repo_id, tag, sha, ref, workflow_ref, run_id, run_attempt, guardrails_commit,
    guardrails_version_id, payload_sha256, payload, received_at, status
)
    SELECT r.id, '1.0.0', repeat('c', 40), 'refs/tags/1.0.0',
        'example/w/.github/workflows/r.yml@refs/tags/1.0.0', r.id::text, '1',
        CASE WHEN r.full_name = 'example/unpinned' THEN NULL ELSE repeat('b', 40) END,
        CASE WHEN r.full_name = 'example/unpinned' THEN NULL
            ELSE (SELECT id FROM guardrail_versions WHERE is_latest) END,
        repeat('3', 64), '{"schema_version": 1}', r.last_report_at,
        CASE WHEN r.full_name = 'example/unpinned' THEN 'pending_version' ELSE 'accepted' END
    FROM repos r;
INSERT INTO deviations (report_id, gid, key, org_default, repo_value, why, owner, epic, review, findings)
    SELECT id, 'SYN-TEST-001', 'coverage', '95', '90', 'Synthetic', 'owner', 'SYN-001',
        '2027-06-30', ARRAY[]::text[] FROM reports;
INSERT INTO users (id, username, display_name, password_hash, created_at) VALUES
    ('00000000-0000-4000-8000-000000000001', 'admin', 'Admin', 'synthetic', '2026-01-01T00:00:00Z');
INSERT INTO sessions (token_hash, user_id, csrf_hash, expires_at, last_seen_at) VALUES
    ('\x01', '00000000-0000-4000-8000-000000000001', '\x02', '2030-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
INSERT INTO login_attempts (username, ip_address, succeeded, attempted_at)
    SELECT 'admin', '192.0.2.1', true, '2026-01-01T00:00:00Z'::timestamptz + n * interval '1 day'
    FROM generate_series(1, 100) n;
INSERT INTO oidc_jti (jti, exp) VALUES ('synthetic', '2030-01-01T00:00:00Z');
