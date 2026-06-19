<?php
/**
 * PHPUnit bootstrap for WP Insecure Dependency Scanner tests.
 */

define( 'WPIDS_PLUGIN_DIR', dirname( __DIR__ ) . '/free/' );
define( 'WPIDS_SHARED_DIR', dirname( __DIR__ ) . '/shared/' );
define( 'WPIDS_VERSION', '1.0.0' );

require_once WPIDS_SHARED_DIR . 'file-hash.php';
require_once WPIDS_SHARED_DIR . 'wp-compat.php';
require_once WPIDS_SHARED_DIR . 'http.php';
require_once WPIDS_PLUGIN_DIR . 'includes/manifest.php';
require_once WPIDS_PLUGIN_DIR . 'includes/rollback.php';
require_once WPIDS_PLUGIN_DIR . 'includes/health-check.php';
require_once WPIDS_PLUGIN_DIR . 'includes/patcher.php';
