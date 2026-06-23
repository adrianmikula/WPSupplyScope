<?php
/**
 * Plugin Name: WP Insecure Dependency Scanner
 * Plugin URI:  https://example.com/wp-insecure-dependency-scanner
 * Description: Scans WordPress plugins for vulnerable Composer dependencies and applies file-level security patches on demand.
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

/**
 * Cron: discover available patches but do NOT apply them.
 * The user applies patches manually from the admin UI.
 */
function wpids_activation() {
    if ( ! wp_next_scheduled( 'wpids_hourly_discovery' ) ) {
        wp_schedule_event( time(), 'hourly', 'wpids_hourly_discovery' );
    }
}
register_activation_hook( WPIDS_PLUGIN_FILE, 'wpids_activation' );

function wpids_deactivation() {
    $timestamp = wp_next_scheduled( 'wpids_hourly_discovery' );
    if ( $timestamp ) {
        wp_unschedule_event( $timestamp, 'wpids_hourly_discovery' );
    }
}
register_deactivation_hook( WPIDS_PLUGIN_FILE, 'wpids_deactivation' );

function wpids_do_discovery() {
    $manifest   = new WPIDS_Manifest();
    $cve_client = new WPIDS_CVE_Client();

    $packages = $manifest->get_packages();
    if ( empty( $packages ) ) {
        return;
    }

    $patches = $cve_client->fetch_patches( $packages );
    if ( is_wp_error( $patches ) || empty( $patches ) ) {
        return;
    }

    update_option( 'wpids_available_patches', $patches );
    update_option( 'wpids_last_run', time() );
}
add_action( 'wpids_hourly_discovery', 'wpids_do_discovery' );

/**
 * Admin-post handler for manual Apply button.
 */
function wpids_handle_manual_apply() {
    if ( ! current_user_can( 'manage_options' ) ) {
        wp_die( esc_html__( 'Unauthorized', 'wp-insecure-dependency-scanner' ) );
    }

    $patch_id = isset( $_POST['patch_id'] ) ? sanitize_text_field( wp_unslash( $_POST['patch_id'] ) ) : '';
    if ( empty( $patch_id ) ) {
        wp_die( esc_html__( 'Missing patch ID', 'wp-insecure-dependency-scanner' ) );
    }

    check_admin_referer( 'wpids_apply_' . $patch_id );

    $patcher = new WPIDS_Patcher();
    $result  = $patcher->apply_stored_patch( $patch_id );

    $log = get_option( 'wpids_patch_log', array() );
    if ( ! is_array( $log ) ) {
        $log = array();
    }
    $log[] = $result;
    update_option( 'wpids_patch_log', $log );

    wp_redirect(
        admin_url( 'tools.php?page=wp-insecure-dependency-scanner' )
    );
    exit;
}
add_action( 'admin_post_wpids_apply', 'wpids_handle_manual_apply' );
