-- Supabase PostgreSQL schema for WP Insecure Dependency Scanner
-- Apply via Supabase Studio SQL editor

CREATE TABLE IF NOT EXISTS patches (
    patch_id         VARCHAR(128) PRIMARY KEY,
    cve_id           VARCHAR(32)  NOT NULL,
    library_name     VARCHAR(255) NOT NULL,
    library_version  VARCHAR(64)  NOT NULL,
    patched_version  VARCHAR(64)  NOT NULL,
    affected_versions VARCHAR(64) NOT NULL DEFAULT '',
    severity         VARCHAR(32)  NOT NULL DEFAULT '',
    status           VARCHAR(32)  NOT NULL DEFAULT 'draft',
    files            JSONB,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    INDEX idx_cve (cve_id),
    INDEX idx_library (library_name),
    INDEX idx_status (status)
);

-- Trigger to auto-update updated_at
CREATE OR REPLACE FUNCTION update_updated_at_column()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER update_patches_updated_at BEFORE UPDATE ON patches
    FOR EACH ROW EXECUTE FUNCTION update_updated_at_column();

CREATE TABLE IF NOT EXISTS outcomes (
    id               BIGSERIAL PRIMARY KEY,
    patch_id         VARCHAR(128) NOT NULL,
    plugin_slug      VARCHAR(255) NOT NULL,
    plugin_version   VARCHAR(64),
    wp_version       VARCHAR(16),
    php_version      VARCHAR(16),
    outcome          VARCHAR(32)  NOT NULL,
    is_draft         BOOLEAN      NOT NULL DEFAULT false,
    created_at       TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    INDEX idx_patch (patch_id),
    INDEX idx_is_draft (is_draft)
);

CREATE OR REPLACE VIEW stability AS
SELECT
    o.patch_id,
    COUNT(*) AS total_count,
    COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'manually_rolled_back')) AS failed_count,
    ROUND(
        COUNT(*) FILTER (WHERE o.outcome IN ('failed', 'rolled_back', 'manually_rolled_back'))::NUMERIC
        / NULLIF(COUNT(*)::NUMERIC, 0)
    , 2) AS failure_rate
FROM outcomes o
WHERE o.is_draft = false
GROUP BY o.patch_id;

CREATE OR REPLACE VIEW outcome_stats AS
SELECT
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
FROM outcomes o
WHERE o.is_draft = false
GROUP BY o.patch_id;
