-- Cloud database schema for WP Insecure Dependency Scanner
-- Not distributed with the plugin

CREATE TABLE IF NOT EXISTS patch_metadata (
    patch_id        VARCHAR(128) PRIMARY KEY,
    cve_id          VARCHAR(32)  NOT NULL,
    library_name    VARCHAR(255) NOT NULL,
    library_version VARCHAR(64)  NOT NULL,
    patched_version VARCHAR(64)  NOT NULL,
    created_at      TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP    DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_cve (cve_id),
    INDEX idx_library (library_name)
);

CREATE TABLE IF NOT EXISTS patch_outcomes (
    id               BIGINT AUTO_INCREMENT PRIMARY KEY,
    patch_id         VARCHAR(128) NOT NULL,
    site_env_hash    VARCHAR(64)  NOT NULL,
    outcome          ENUM('applied', 'failed', 'rolled_back', 'manually_rolled_back') NOT NULL,
    http_check_ms    INT          DEFAULT 0,
    wp_version       VARCHAR(16),
    php_version      VARCHAR(16),
    created_at       TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_patch (patch_id),
    INDEX idx_hash (site_env_hash),
    FOREIGN KEY (patch_id) REFERENCES patch_metadata(patch_id)
);

CREATE TABLE IF NOT EXISTS patch_stability (
    patch_id      VARCHAR(128) PRIMARY KEY,
    total_count   INT       DEFAULT 0,
    failed_count  INT       DEFAULT 0,
    failure_rate  DECIMAL(5,2) DEFAULT 0.00,
    updated_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (patch_id) REFERENCES patch_metadata(patch_id)
);

CREATE TABLE IF NOT EXISTS canary_groups (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    patch_id    VARCHAR(128) NOT NULL,
    percent     TINYINT UNSIGNED NOT NULL DEFAULT 10,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_patch (patch_id),
    FOREIGN KEY (patch_id) REFERENCES patch_metadata(patch_id)
);
