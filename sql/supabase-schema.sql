-- Supabase PostgreSQL schema for WP Insecure Dependency Scanner
-- Apply via Supabase Studio SQL editor

-- 1) Create ingest tables
CREATE TABLE IF NOT EXISTS security_patches (
    patch_id               VARCHAR(128) PRIMARY KEY,
    cve_id                 VARCHAR(32)  NOT NULL,
    library_name           VARCHAR(255) NOT NULL,
    library_version        VARCHAR(64)  NOT NULL,
    patched_version        VARCHAR(64),
    affected_versions      VARCHAR(64)  NOT NULL DEFAULT '',
    severity               VARCHAR(32)  NOT NULL DEFAULT '',
    status                 VARCHAR(32)  NOT NULL DEFAULT 'draft',
    remediation_type       VARCHAR(32)  NOT NULL DEFAULT 'file_patch',
    upgrade_metadata       JSONB,
    composer_contract      JSONB,
    affected_package_paths TEXT[],
    files                  JSONB        NOT NULL,
    upgrade_priority       BOOLEAN      NOT NULL DEFAULT true,
    upgrade_failed         BOOLEAN      NOT NULL DEFAULT false,
    upgrade_failure_reason VARCHAR(64),
    diff_verification_hash VARCHAR(64),
    probe_spec             JSONB,
    created_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS security_outcomes (
    id               BIGSERIAL PRIMARY KEY,
    patch_id         VARCHAR(128) NOT NULL,
    plugin_slug      VARCHAR(255) NOT NULL,
    plugin_version   VARCHAR(64),
    wp_version       VARCHAR(16),
    php_version      VARCHAR(16),
    outcome          VARCHAR(32)  NOT NULL,
    is_draft         BOOLEAN      NOT NULL DEFAULT false,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS patch_outcomes (
    id                  BIGSERIAL PRIMARY KEY,
    patch_id            VARCHAR(128) NOT NULL REFERENCES public.security_patches(patch_id),
    plugin_slug         VARCHAR(255) NOT NULL,
    plugin_version      VARCHAR(64),
    wp_version          VARCHAR(16),
    php_version         VARCHAR(16),
    site_env_hash       VARCHAR(64),
    remediation_type    VARCHAR(32)  NOT NULL DEFAULT 'file_patch',
    outcome             VARCHAR(32)  NOT NULL,
    failure_reason      VARCHAR(64),
    php_error           TEXT,
    http_check_ms       INTEGER,
    was_trial           BOOLEAN      NOT NULL DEFAULT false,
    applied_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS patch_applied_registry (
    id                   BIGSERIAL PRIMARY KEY,
    patch_id             VARCHAR(128) NOT NULL REFERENCES public.security_patches(patch_id),
    plugin_slug          VARCHAR(255) NOT NULL,
    plugin_version       VARCHAR(64)  NOT NULL,
    library_name         VARCHAR(255) NOT NULL,
    applied_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    applied_by           VARCHAR(32)  NOT NULL DEFAULT 'auto',
    file_hashes          JSONB        NOT NULL,
    health_check_passed  BOOLEAN      NOT NULL DEFAULT true,
    rolled_back_at       TIMESTAMPTZ,
    rollback_reason      VARCHAR(64),
    UNIQUE(patch_id, plugin_slug)
);

CREATE TABLE IF NOT EXISTS patch_rollback_snapshots (
    id           BIGSERIAL PRIMARY KEY,
    patch_id     VARCHAR(128) NOT NULL REFERENCES public.security_patches(patch_id),
    plugin_slug  VARCHAR(255) NOT NULL,
    snapshot     JSONB        NOT NULL,
    archive_data BYTEA,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ NOT NULL DEFAULT NOW() + INTERVAL '30 days',
    UNIQUE(patch_id, plugin_slug)
);

CREATE INDEX IF NOT EXISTS idx_rollback_expires ON public.patch_rollback_snapshots (expires_at);

-- 2) Enable RLS
ALTER TABLE public.security_patches ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_outcomes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.patch_outcomes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.patch_applied_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.patch_rollback_snapshots ENABLE ROW LEVEL SECURITY;

-- 3) Revoke all, grant only insert
REVOKE ALL ON public.security_patches FROM anon, authenticated;
GRANT INSERT ON public.security_patches TO anon, authenticated;

REVOKE ALL ON public.security_outcomes FROM anon, authenticated;
GRANT INSERT ON public.security_outcomes TO anon, authenticated;

REVOKE ALL ON public.patch_outcomes FROM anon, authenticated;
GRANT INSERT ON public.patch_outcomes TO anon, authenticated;

REVOKE ALL ON public.patch_applied_registry FROM anon, authenticated;
GRANT INSERT ON public.patch_applied_registry TO anon, authenticated;

REVOKE ALL ON public.patch_rollback_snapshots FROM anon, authenticated;
GRANT INSERT ON public.patch_rollback_snapshots TO anon, authenticated;

-- 4) Insert-only policies
CREATE POLICY "insert-only security_patches"
ON public.security_patches
FOR insert
TO anon, authenticated
WITH CHECK (true);

CREATE POLICY "insert-only security_outcomes"
ON public.security_outcomes
FOR insert
TO anon, authenticated
WITH CHECK (true);

CREATE POLICY "insert-only patch_outcomes"
ON public.patch_outcomes
FOR insert
TO anon, authenticated
WITH CHECK (true);

CREATE POLICY "insert-only patch_applied_registry"
ON public.patch_applied_registry
FOR insert
TO anon, authenticated
WITH CHECK (true);

CREATE POLICY "insert-only patch_rollback_snapshots"
ON public.patch_rollback_snapshots
FOR insert
TO anon, authenticated
WITH CHECK (true);

-- 5) Indexes
CREATE INDEX idx_cve ON public.security_patches (cve_id);
CREATE INDEX idx_library ON public.security_patches (library_name);
CREATE INDEX idx_status ON public.security_patches (status);
CREATE INDEX idx_remediation ON public.security_patches (remediation_type);
CREATE INDEX idx_patch ON public.patch_outcomes (patch_id);
CREATE INDEX idx_outcome ON public.patch_outcomes (outcome);
CREATE INDEX idx_registry_patch ON public.patch_applied_registry (patch_id);
CREATE INDEX idx_registry_plugin ON public.patch_applied_registry (plugin_slug);

-- 6) Trigger for updated_at
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER update_security_patches_updated_at BEFORE UPDATE ON public.security_patches
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- 7) Purge expired rollback snapshots
CREATE OR REPLACE FUNCTION purge_expired_rollback_snapshots()
RETURNS void AS $$
BEGIN
    DELETE FROM public.patch_rollback_snapshots WHERE expires_at < NOW();
END;
$$ LANGUAGE plpgsql;

-- 8) Aggregation views
CREATE OR REPLACE VIEW stability
WITH (security_invoker = on)
AS SELECT
    o.patch_id,
    COUNT(*) AS total_count,
    COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'manually_rolled_back')) AS failed_count,
    ROUND(
        COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'manually_rolled_back'))::NUMERIC
        / NULLIF(COUNT(*)::NUMERIC, 0)
    , 2) AS failure_rate
FROM public.patch_outcomes o
WHERE o.is_draft = false
GROUP BY o.patch_id;

CREATE OR REPLACE VIEW outcome_stats
WITH (security_invoker = on)
AS SELECT
    o.patch_id,
    COUNT(*) AS total_count,
    COUNT(*) FILTER (WHERE o.outcome = 'applied') AS applied_count,
    COUNT(*) FILTER (WHERE o.outcome = 'failed') AS failed_count,
    COUNT(*) FILTER (WHERE o.outcome = 'rolled_back') AS rolled_back_count,
    COUNT(*) FILTER (WHERE o.outcome = 'manually_rolled_back') AS manually_rolled_back_count,
    ROUND(
        COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'manually_rolled_back'))::NUMERIC
        / NULLIF(COUNT(*)::NUMERIC, 0)
    , 2) AS failure_rate
FROM public.patch_outcomes o
WHERE o.is_draft = false
GROUP BY o.patch_id;

CREATE OR REPLACE VIEW patch_stability
WITH (security_invoker = on)
AS SELECT
    o.patch_id,
    COUNT(*) AS total_applications,
    COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'zip_restored')) AS failures,
    ROUND(
        COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'zip_restored'))::NUMERIC
        / NULLIF(COUNT(*)::NUMERIC, 0)
    , 4) AS failure_rate,
    COUNT(DISTINCT o.site_env_hash) AS unique_sites,
    MAX(o.applied_at) AS last_application
FROM public.patch_outcomes o
GROUP BY o.patch_id;

CREATE OR REPLACE VIEW patch_plugin_stability
WITH (security_invoker = on)
AS SELECT
    o.patch_id,
    o.plugin_slug,
    o.plugin_version,
    COUNT(*) AS attempts,
    COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'zip_restored')) AS failures,
    ROUND(
        COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'zip_restored'))::NUMERIC
        / NULLIF(COUNT(*)::NUMERIC, 0)
    , 4) AS failure_rate
FROM public.patch_outcomes o
GROUP BY o.patch_id, o.plugin_slug, o.plugin_version;

-- 9) Eligible patch views
CREATE OR REPLACE VIEW public.eligible_free_patches
WITH (security_invoker = on)
AS SELECT
    ppv.plugin_slug,
    ppv.plugin_version,
    ppv.patch_id,
    sp.cve_id,
    sp.library_name,
    sp.patched_version,
    sp.remediation_type,
    sp.upgrade_metadata,
    sp.files,
    sp.upgrade_priority,
    COALESCE(ps.failure_rate, 0) AS failure_rate
FROM public.patch_plugin_versions ppv
JOIN public.security_patches sp ON sp.patch_id = ppv.patch_id
LEFT JOIN public.patch_stability ps ON ps.patch_id = sp.patch_id
WHERE sp.status IN ('stable', 'trial')
  AND ppv.is_applicable = true;

CREATE OR REPLACE VIEW public.eligible_trial_patches
WITH (security_invoker = on)
AS SELECT
    ppv.plugin_slug,
    ppv.plugin_version,
    ppv.patch_id,
    sp.cve_id,
    sp.library_name,
    sp.patched_version,
    sp.remediation_type,
    sp.upgrade_metadata,
    sp.files,
    sp.upgrade_priority,
    COALESCE(ps.failure_rate, 0) AS failure_rate
FROM public.patch_plugin_versions ppv
JOIN public.security_patches sp ON sp.patch_id = ppv.patch_id
LEFT JOIN public.patch_stability ps ON ps.patch_id = sp.patch_id
WHERE sp.status IN ('stable', 'trial')
  AND ppv.is_applicable = true;

CREATE OR REPLACE VIEW public.eligible_stable_patches
WITH (security_invoker = on)
AS SELECT
    ppv.plugin_slug,
    ppv.plugin_version,
    ppv.patch_id,
    sp.cve_id,
    sp.library_name,
    sp.patched_version,
    sp.remediation_type,
    sp.upgrade_metadata,
    sp.files,
    sp.upgrade_priority,
    COALESCE(ps.failure_rate, 0) AS failure_rate
FROM public.patch_plugin_versions ppv
JOIN public.security_patches sp ON sp.patch_id = ppv.patch_id
LEFT JOIN public.patch_stability ps ON ps.patch_id = sp.patch_id
WHERE sp.status = 'stable'
  AND ppv.is_applicable = true;
