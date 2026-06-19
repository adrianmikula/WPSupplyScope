<?php
/**
 * Plugin Name: WP Insecure Dependency Scanner
 * Plugin URI:  https://example.com/wp-insecure-dependency-scanner
 * Description: Scans WordPress plugins for vulnerable Composer dependencies and applies file-level security patches automatically.
 * Version:     1.0.0
 * Author:      Your Name
 * Author URI:  https://example.com
 * License:     GPL v2 or later
 * Text Domain: wp-insecure-dependency-scanner
 * Domain Path: /languages
 */

if ( ! defined( 'ABSPATH' ) ) exit;

define( 'WPIDS_PLUGIN_FILE', __FILE__ );
define( 'WPIDS_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'WPIDS_VERSION', '1.0.0' );

if ( file_exists( WPIDS_PLUGIN_DIR . 'shared/file-hash.php' ) ) {
    define( 'WPIDS_SHARED_DIR', WPIDS_PLUGIN_DIR . 'shared/' );
} else {
    define( 'WPIDS_SHARED_DIR', dirname( WPIDS_PLUGIN_DIR ) . '/shared/' );
}

require_once WPIDS_SHARED_DIR . 'file-hash.php';
require_once WPIDS_SHARED_DIR . 'wp-compat.php';
require_once WPIDS_SHARED_DIR . 'http.php';
require_once WPIDS_SHARED_DIR . 'signature-verification.php';
require_once WPIDS_PLUGIN_DIR . 'includes/manifest.php';
require_once WPIDS_PLUGIN_DIR . 'includes/cve-client.php';
require_once WPIDS_PLUGIN_DIR . 'includes/rollback.php';
require_once WPIDS_PLUGIN_DIR . 'includes/health-check.php';
require_once WPIDS_PLUGIN_DIR . 'includes/zip-backup.php';
require_once WPIDS_PLUGIN_DIR . 'includes/patcher.php';
require_once WPIDS_PLUGIN_DIR . 'admin/ui.php';

function wpids_init() {
    new WPIDS_Admin();
}
add_action( 'init', 'wpids_init' );

function wpids_activation() {
    if ( ! wp_next_scheduled( 'wpids_hourly_patch_check' ) ) {
        wp_schedule_event( time(), 'hourly', 'wpids_hourly_patch_check' );
    }
}
register_activation_hook( WPIDS_PLUGIN_FILE, 'wpids_activation' );

function wpids_deactivation() {
    $timestamp = wp_next_scheduled( 'wpids_hourly_patch_check' );
    if ( $timestamp ) {
        wp_unschedule_event( $timestamp, 'wpids_hourly_patch_check' );
    }
}
register_deactivation_hook( WPIDS_PLUGIN_FILE, 'wpids_deactivation' );

function wpids_do_patch_check() {
    $patcher = new WPIDS_Patcher();
    $patcher->run();
}
add_action( 'wpids_hourly_patch_check', 'wpids_do_patch_check' );
