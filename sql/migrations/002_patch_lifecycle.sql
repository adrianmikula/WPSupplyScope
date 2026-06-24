-- Diff-Based Patch Deployment Pipeline Migration
-- Phase 0: Schema v2 additions
-- Run this migration once in Supabase Studio after the base schema.sql has been applied.

-- =====================================================
-- 1. Extend security_patches with v2 columns
-- =====================================================
ALTER TABLE public.security_patches
    ADD COLUMN IF NOT EXISTS upgrade_priority    BOOLEAN      NOT NULL DEFAULT true,
    ADD COLUMN IF NOT EXISTS cve_description     TEXT,
    ADD COLUMN IF NOT EXISTS diff_verification_hash VARCHAR(64);

-- =====================================================
-- 2. patch_outcomes (replaces/extends security_outcomes)
-- =====================================================
CREATE TABLE IF NOT EXISTS public.patch_outcomes (
    id                  BIGSERIAL PRIMARY KEY,
    patch_id            VARCHAR(128) NOT NULL REFERENCES public.security_patches(patch_id),
    plugin_slug         VARCHAR(255) NOT NULL,
    plugin_version      VARCHAR(64),
    wp_version          VARCHAR(16),
    php_version         VARCHAR(16),
    site_env_hash       VARCHAR(64),
    outcome             VARCHAR(32)  NOT NULL,
    failure_reason      VARCHAR(64),
    php_error           TEXT,
    http_check_ms       INTEGER,
    was_trial           BOOLEAN      NOT NULL DEFAULT false,
    applied_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_outcomes_patch  ON public.patch_outcomes (patch_id, applied_at);
CREATE INDEX IF NOT EXISTS idx_outcomes_site   ON public.patch_outcomes (site_env_hash, applied_at);

-- =====================================================
-- 3. patch_trials (trial campaign metadata)
-- =====================================================
CREATE TABLE IF NOT EXISTS public.patch_trials (
    patch_id              VARCHAR(128) PRIMARY KEY REFERENCES public.security_patches(patch_id),
    trial_started_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    trial_applications    INTEGER      NOT NULL DEFAULT 0,
    trial_failures        INTEGER      NOT NULL DEFAULT 0,
    trial_conversion_pct  INTEGER      NOT NULL DEFAULT 100,
    min_applications      INTEGER      NOT NULL DEFAULT 200,
    failure_threshold     NUMERIC(4,2) NOT NULL DEFAULT 0.02,
    auto_promote          BOOLEAN      NOT NULL DEFAULT true,
    evaluated_at          TIMESTAMPTZ
);

-- =====================================================
-- 4. patch_plugin_versions (stable patch per plugin+version)
-- =====================================================
CREATE TABLE IF NOT EXISTS public.patch_plugin_versions (
    id              BIGSERIAL PRIMARY KEY,
    patch_id        VARCHAR(128) NOT NULL REFERENCES public.security_patches(patch_id),
    plugin_slug     VARCHAR(255) NOT NULL,
    plugin_version  VARCHAR(64)  NOT NULL,
    is_applicable   BOOLEAN      NOT NULL DEFAULT true,
    last_checked_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE(patch_id, plugin_slug, plugin_version)
);

CREATE INDEX IF NOT EXISTS idx_ppv_patch ON public.patch_plugin_versions (patch_id);
CREATE INDEX IF NOT EXISTS idx_ppv_plugin ON public.patch_plugin_versions (plugin_slug, plugin_version);

-- =====================================================
-- 5. patch_plugin_failures (per-combo granular tracking)
-- =====================================================
CREATE TABLE IF NOT EXISTS public.patch_plugin_failures (
    id              BIGSERIAL PRIMARY KEY,
    patch_id        VARCHAR(128) NOT NULL REFERENCES public.security_patches(patch_id),
    plugin_slug     VARCHAR(255) NOT NULL,
    plugin_version  VARCHAR(64)  NOT NULL,
    wp_version      VARCHAR(16)  NOT NULL,
    attempts        INTEGER      NOT NULL DEFAULT 0,
    failures        INTEGER      NOT NULL DEFAULT 0,
    last_attempt_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE(patch_id, plugin_slug, plugin_version, wp_version)
);

CREATE INDEX IF NOT EXISTS idx_ppf_patch ON public.patch_plugin_failures (patch_id);

-- =====================================================
-- 6. Stability aggregation views
-- =====================================================

CREATE OR REPLACE VIEW public.patch_stability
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

CREATE OR REPLACE VIEW public.patch_plugin_stability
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

-- =====================================================
-- 7. Patch channel views
-- =====================================================

-- Free tier: cloud-controlled stable + trial
CREATE OR REPLACE VIEW public.eligible_free_patches
WITH (security_invoker = on)
AS SELECT
    ppv.plugin_slug,
    ppv.plugin_version,
    ppv.patch_id,
    sp.cve_id,
    sp.library_name,
    sp.patched_version,
    sp.files,
    sp.upgrade_priority,
    COALESCE(ps.failure_rate, 0) AS failure_rate
FROM public.patch_plugin_versions ppv
JOIN public.security_patches sp ON sp.patch_id = ppv.patch_id
LEFT JOIN public.patch_stability ps ON ps.patch_id = sp.patch_id
WHERE sp.status IN ('stable', 'trial')
  AND ppv.is_applicable = true;

-- Premium trial channel: stable + trial
CREATE OR REPLACE VIEW public.eligible_trial_patches
WITH (security_invoker = on)
AS SELECT
    ppv.plugin_slug,
    ppv.plugin_version,
    ppv.patch_id,
    sp.cve_id,
    sp.library_name,
    sp.patched_version,
    sp.files,
    sp.upgrade_priority,
    COALESCE(ps.failure_rate, 0) AS failure_rate
FROM public.patch_plugin_versions ppv
JOIN public.security_patches sp ON sp.patch_id = ppv.patch_id
LEFT JOIN public.patch_stability ps ON ps.patch_id = sp.patch_id
WHERE sp.status IN ('stable', 'trial')
  AND ppv.is_applicable = true;

-- Premium stable channel: stable only
CREATE OR REPLACE VIEW public.eligible_stable_patches
WITH (security_invoker = on)
AS SELECT
    ppv.plugin_slug,
    ppv.plugin_version,
    ppv.patch_id,
    sp.cve_id,
    sp.library_name,
    sp.patched_version,
    sp.files,
    sp.upgrade_priority,
    COALESCE(ps.failure_rate, 0) AS failure_rate
FROM public.patch_plugin_versions ppv
JOIN public.security_patches sp ON sp.patch_id = ppv.patch_id
LEFT JOIN public.patch_stability ps ON ps.patch_id = sp.patch_id
WHERE sp.status = 'stable'
  AND ppv.is_applicable = true;
