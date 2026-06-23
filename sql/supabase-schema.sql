-- Supabase PostgreSQL schema for WP Insecure Dependency Scanner
-- Apply via Supabase Studio SQL editor

-- 1) Create ingest tables
CREATE TABLE IF NOT EXISTS security_patches (
    patch_id           VARCHAR(128) PRIMARY KEY,
    cve_id             VARCHAR(32)  NOT NULL,
    library_name       VARCHAR(255) NOT NULL,
    library_version    VARCHAR(64)  NOT NULL,
    patched_version    VARCHAR(64),
    affected_versions  VARCHAR(64)  NOT NULL DEFAULT '',
    severity           VARCHAR(32)  NOT NULL DEFAULT '',
    status             VARCHAR(32)  NOT NULL DEFAULT 'draft',
    files              JSONB,
    upgrade_failed     BOOLEAN      NOT NULL DEFAULT false,
    upgrade_failure_reason TEXT,
    created_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ  NOT NULL DEFAULT NOW()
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

-- 2) Enable RLS
ALTER TABLE public.security_patches ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.security_outcomes ENABLE ROW LEVEL SECURITY;

-- 3) Revoke all, grant only insert
REVOKE ALL ON public.security_patches FROM anon, authenticated;
GRANT INSERT ON public.security_patches TO anon, authenticated;

REVOKE ALL ON public.security_outcomes FROM anon, authenticated;
GRANT INSERT ON public.security_outcomes TO anon, authenticated;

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

-- 5) Indexes (separate from policy definitions)
CREATE INDEX idx_cve ON public.security_patches (cve_id);
CREATE INDEX idx_library ON public.security_patches (library_name);
CREATE INDEX idx_status ON public.security_patches (status);
CREATE INDEX idx_patch ON public.security_outcomes (patch_id);
CREATE INDEX idx_is_draft ON public.security_outcomes (is_draft);

-- 6) Trigger for updated_at (post-insert updates denied to clients)
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER update_security_patches_updated_at BEFORE UPDATE ON public.security_patches
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

-- 7) Aggregation views with security_invoker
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
FROM public.security_outcomes o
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
FROM public.security_outcomes o
WHERE o.is_draft = false
GROUP BY o.patch_id;

-- 8) Upgrade-first columns (apply after initial schema exists)
ALTER TABLE public.security_patches
    ADD COLUMN IF NOT EXISTS upgrade_failed BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS upgrade_failure_reason TEXT;

ALTER TABLE public.security_patches
    ALTER COLUMN patched_version DROP NOT NULL;
