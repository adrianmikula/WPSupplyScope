-- Plugin Security Ratings & Indexed Scan Cache Migration
-- Related to: #2, #4, #7
-- Apply after sql/supabase-schema.sql and sql/migrations/002_patch_lifecycle.sql
--
-- Architecture:
--   1. public.plugin_scan_results              — Append-only / deduplicated per-site scan cache
--   2. public.plugin_version_security_summary  — Indexed MATERIALIZED VIEW per (plugin_slug, plugin_version)
--   3. public.plugin_latest_security_summary   — Indexed MATERIALIZED VIEW per plugin_slug (stale-version fallback)
--   4. public.refresh_plugin_security_summaries() + pg_cron job (every 10 minutes)

-- =====================================================================
-- 1. Raw scan cache table: public.plugin_scan_results
-- =====================================================================
CREATE TABLE IF NOT EXISTS public.plugin_scan_results (
    id                    BIGSERIAL      PRIMARY KEY,
    plugin_slug           VARCHAR(255)   NOT NULL,
    plugin_version        VARCHAR(64)    NOT NULL,
    scanner_version       VARCHAR(32)    NOT NULL,
    site_env_hash         VARCHAR(64)    NOT NULL,
    wp_version            VARCHAR(16),
    php_version           VARCHAR(16),
    risk_level            VARCHAR(16)    NOT NULL CHECK (risk_level IN ('green', 'yellow', 'red')),
    security_score        NUMERIC(5,2)   CHECK (security_score >= 0 AND security_score <= 100),
    critical_count        SMALLINT       NOT NULL DEFAULT 0 CHECK (critical_count >= 0),
    high_count            SMALLINT       NOT NULL DEFAULT 0 CHECK (high_count >= 0),
    medium_count          SMALLINT       NOT NULL DEFAULT 0 CHECK (medium_count >= 0),
    low_count             SMALLINT       NOT NULL DEFAULT 0 CHECK (low_count >= 0),
    cve_count             SMALLINT       NOT NULL DEFAULT 0 CHECK (cve_count >= 0),
    ast_count             SMALLINT       NOT NULL DEFAULT 0 CHECK (ast_count >= 0),
    source_count          SMALLINT       NOT NULL DEFAULT 0 CHECK (source_count >= 0),
    js_count              SMALLINT       NOT NULL DEFAULT 0 CHECK (js_count >= 0),
    top_impact_categories TEXT[]         NOT NULL DEFAULT '{}'::TEXT[],
    summary_payload       JSONB          NOT NULL DEFAULT '{}'::JSONB,
    scanned_at            TIMESTAMPTZ    NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_plugin_scan_site_scanner
        UNIQUE (plugin_slug, plugin_version, site_env_hash, scanner_version)
);

CREATE INDEX IF NOT EXISTS idx_psr_slug_version_scanned
    ON public.plugin_scan_results (plugin_slug, plugin_version, scanned_at DESC);

CREATE INDEX IF NOT EXISTS idx_psr_slug_scanned
    ON public.plugin_scan_results (plugin_slug, scanned_at DESC);

-- =====================================================================
-- 2. Row Level Security (insert-only for anon/authenticated; reads via service_role)
-- =====================================================================
ALTER TABLE public.plugin_scan_results ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.plugin_scan_results FROM anon, authenticated;
GRANT INSERT ON public.plugin_scan_results TO anon, authenticated;
GRANT USAGE, SELECT ON SEQUENCE public.plugin_scan_results_id_seq TO anon, authenticated;
GRANT ALL ON public.plugin_scan_results TO service_role;
GRANT USAGE, SELECT ON SEQUENCE public.plugin_scan_results_id_seq TO service_role;

DROP POLICY IF EXISTS "insert-only plugin_scan_results" ON public.plugin_scan_results;
CREATE POLICY "insert-only plugin_scan_results"
    ON public.plugin_scan_results
    FOR INSERT
    TO anon, authenticated
    WITH CHECK (true);

-- =====================================================================
-- 3. Combined / averaged materialized view: public.plugin_version_security_summary
--    PostgreSQL cannot index plain VIEWs; a MATERIALIZED VIEW with a UNIQUE
--    composite index supports sub-10ms batch lookups and zero-downtime
--    REFRESH MATERIALIZED VIEW CONCURRENTLY.
-- =====================================================================
CREATE MATERIALIZED VIEW IF NOT EXISTS public.plugin_version_security_summary AS
WITH base_agg AS (
    SELECT
        r.plugin_slug,
        r.plugin_version,
        COUNT(*)::INTEGER                                 AS scan_count,
        COUNT(DISTINCT r.site_env_hash)::INTEGER          AS unique_sites,
        ROUND(AVG(r.security_score), 2)                   AS avg_security_score,
        ROUND(AVG(r.critical_count)::NUMERIC, 2)          AS avg_critical,
        ROUND(AVG(r.high_count)::NUMERIC, 2)              AS avg_high,
        ROUND(AVG(r.medium_count)::NUMERIC, 2)            AS avg_medium,
        ROUND(AVG(r.low_count)::NUMERIC, 2)               AS avg_low,
        ROUND(AVG(r.cve_count)::NUMERIC, 2)               AS avg_cve_count,
        ROUND(AVG(r.ast_count)::NUMERIC, 2)               AS avg_ast_count,
        ROUND(AVG(r.source_count)::NUMERIC, 2)            AS avg_source_count,
        ROUND(AVG(r.js_count)::NUMERIC, 2)                AS avg_js_count,
        CASE
            WHEN AVG(r.critical_count) >= 0.5
              OR AVG(r.high_count) >= 0.5
              OR AVG(r.security_score) < 50
              OR (COUNT(*) FILTER (WHERE r.risk_level = 'red'))::NUMERIC / COUNT(*) >= 0.5 THEN 'red'
            WHEN AVG(r.medium_count) >= 0.5
              OR AVG(r.low_count) >= 0.5
              OR AVG(r.security_score) < 85
              OR (COUNT(*) FILTER (WHERE r.risk_level IN ('red', 'yellow')))::NUMERIC / COUNT(*) >= 0.5 THEN 'yellow'
            ELSE 'green'
        END                                               AS consensus_risk_level,
        (ARRAY_AGG(r.scanner_version ORDER BY r.scanned_at DESC))[1]
                                                          AS latest_scanner_version,
        MAX(r.scanned_at)                                 AS last_scanned_at
    FROM public.plugin_scan_results r
    GROUP BY r.plugin_slug, r.plugin_version
),
category_counts AS (
    SELECT
        r.plugin_slug,
        r.plugin_version,
        cat                                               AS category,
        COUNT(*)                                          AS cat_count,
        ROW_NUMBER() OVER (
            PARTITION BY r.plugin_slug, r.plugin_version
            ORDER BY COUNT(*) DESC, cat ASC
        )                                                 AS rn
    FROM public.plugin_scan_results r
    CROSS JOIN LATERAL UNNEST(r.top_impact_categories) AS cat
    WHERE cat IS NOT NULL AND cat <> ''
    GROUP BY r.plugin_slug, r.plugin_version, cat
),
top_categories AS (
    SELECT
        plugin_slug,
        plugin_version,
        ARRAY_AGG(category ORDER BY cat_count DESC, category ASC) AS top_impact_categories
    FROM category_counts
    WHERE rn <= 3
    GROUP BY plugin_slug, plugin_version
)
SELECT
    b.plugin_slug,
    b.plugin_version,
    b.scan_count,
    b.unique_sites,
    b.avg_security_score,
    b.avg_critical,
    b.avg_high,
    b.avg_medium,
    b.avg_low,
    b.avg_cve_count,
    b.avg_ast_count,
    b.avg_source_count,
    b.avg_js_count,
    b.consensus_risk_level,
    COALESCE(tc.top_impact_categories, '{}'::TEXT[])      AS top_impact_categories,
    b.latest_scanner_version,
    b.last_scanned_at
FROM base_agg b
LEFT JOIN top_categories tc
       ON tc.plugin_slug = b.plugin_slug
      AND tc.plugin_version = b.plugin_version;

-- Required for REFRESH MATERIALIZED VIEW CONCURRENTLY + exact-version batch lookup
CREATE UNIQUE INDEX IF NOT EXISTS idx_pvss_slug_version
    ON public.plugin_version_security_summary (plugin_slug, plugin_version);

-- Fast fallback lookup to latest scanned version per slug
CREATE INDEX IF NOT EXISTS idx_pvss_slug_latest
    ON public.plugin_version_security_summary (plugin_slug, last_scanned_at DESC);

REVOKE ALL ON public.plugin_version_security_summary FROM anon, authenticated;
GRANT SELECT ON public.plugin_version_security_summary TO service_role;

-- =====================================================================
-- 4. Latest-version fallback materialized view: public.plugin_latest_security_summary
--    One row per plugin_slug for O(1) fallback when a plugin's newest
--    WordPress.org version has not been scanned yet.
-- =====================================================================
CREATE MATERIALIZED VIEW IF NOT EXISTS public.plugin_latest_security_summary AS
SELECT DISTINCT ON (plugin_slug)
    plugin_slug,
    plugin_version,
    scan_count,
    unique_sites,
    avg_security_score,
    avg_critical,
    avg_high,
    avg_medium,
    avg_low,
    avg_cve_count,
    avg_ast_count,
    avg_source_count,
    avg_js_count,
    consensus_risk_level,
    top_impact_categories,
    latest_scanner_version,
    last_scanned_at
FROM public.plugin_version_security_summary
ORDER BY plugin_slug, last_scanned_at DESC, plugin_version DESC;

-- Required for REFRESH MATERIALIZED VIEW CONCURRENTLY + O(1) slug fallback lookup
CREATE UNIQUE INDEX IF NOT EXISTS idx_plss_slug
    ON public.plugin_latest_security_summary (plugin_slug);

REVOKE ALL ON public.plugin_latest_security_summary FROM anon, authenticated;
GRANT SELECT ON public.plugin_latest_security_summary TO service_role;

-- =====================================================================
-- 5. Concurrent refresh function & pg_cron schedule
-- =====================================================================
CREATE OR REPLACE FUNCTION public.refresh_plugin_security_summaries()
RETURNS VOID
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    REFRESH MATERIALIZED VIEW CONCURRENTLY public.plugin_version_security_summary;
    REFRESH MATERIALIZED VIEW CONCURRENTLY public.plugin_latest_security_summary;
END;
$$;

REVOKE ALL ON FUNCTION public.refresh_plugin_security_summaries() FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.refresh_plugin_security_summaries() TO service_role;

-- Schedule refresh every 10 minutes when pg_cron is installed (Supabase default)
DO $$
DECLARE
    v_job_id BIGINT;
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_cron') THEN
        SELECT jobid INTO v_job_id
        FROM cron.job
        WHERE jobname = 'refresh-plugin-security-summaries';

        IF v_job_id IS NOT NULL THEN
            PERFORM cron.unschedule(v_job_id);
        END IF;

        PERFORM cron.schedule(
            'refresh-plugin-security-summaries',
            '*/10 * * * *',
            'SELECT public.refresh_plugin_security_summaries();'
        );
    END IF;
END;
$$;

-- =====================================================================
-- 6. Scaling & Query Verification Notes
-- =====================================================================
-- Exact-version batch lookup (uses idx_pvss_slug_version):
--   EXPLAIN ANALYZE
--   SELECT *
--   FROM public.plugin_version_security_summary
--   WHERE (plugin_slug, plugin_version) IN (
--       ('akismet', '5.3.2'), ('woocommerce', '9.4.1') -- up to 50 pairs
--   );
--
-- Stale-version fallback lookup (uses idx_plss_slug):
--   EXPLAIN ANALYZE
--   SELECT *
--   FROM public.plugin_latest_security_summary
--   WHERE plugin_slug = ANY(ARRAY['akismet', 'woocommerce']);
--
-- Scaling beyond periodic REFRESH MATERIALIZED VIEW CONCURRENTLY:
--   When plugin_scan_results exceeds ~10M rows or refresh latency exceeds
--   the 10-minute cron cadence, replace the materialized views with an
--   incrementally maintained rollup table (plugin_version_security_rollup)
--   updated via an AFTER INSERT OR UPDATE trigger or queued Edge Function
--   worker maintaining running sums/counts per (plugin_slug, plugin_version)
--   and a separate latest-pointer table keyed by plugin_slug.
