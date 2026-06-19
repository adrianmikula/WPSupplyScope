<?php
if ( ! defined( 'ABSPATH' ) ) exit;

define( 'WPIDS_PREMIUM_VERSION', '1.0.0' );

if ( file_exists( WPIDS_PLUGIN_DIR . 'config.php' ) ) {
    require_once WPIDS_PLUGIN_DIR . 'config.php';
}

require_once WPIDS_PLUGIN_DIR . 'premium/telemetry.php';
require_once WPIDS_PLUGIN_DIR . 'premium/stability-gate.php';
require_once WPIDS_PLUGIN_DIR . 'premium/soak-timer.php';
require_once WPIDS_PLUGIN_DIR . 'premium/canary.php';
require_once WPIDS_PLUGIN_DIR . 'premium/schedule.php';

function wpids_premium_init() {
    remove_action( 'wpids_hourly_patch_check', 'wpids_do_patch_check' );
    add_action( 'wpids_hourly_patch_check', 'wpids_premium_do_patch_check' );

    new WPIDS_Telemetry();
    new WPIDS_Stability_Gate();
    new WPIDS_Soak_Timer();
    new WPIDS_Canary();
    new WPIDS_Schedule();
}
add_action( 'init', 'wpids_premium_init', 5 );

function wpids_premium_do_patch_check() {
    $manifest   = new WPIDS_Manifest();
    $cve_client = new WPIDS_CVE_Client();
    $patcher    = new WPIDS_Patcher();

    $packages = $manifest->get_packages();
    if ( empty( $packages ) ) {
        return;
    }

    $patches = $cve_client->fetch_patches( $packages );
    if ( is_wp_error( $patches ) || empty( $patches ) ) {
        return;
    }

    $stability = new WPIDS_Stability_Gate();
    $soak      = new WPIDS_Soak_Timer();
    $canary    = new WPIDS_Canary();
    $schedule  = new WPIDS_Schedule();

    foreach ( $patches as $patch ) {
        if ( ! $stability->should_apply( $patch ) ) {
            continue;
        }
        if ( ! $soak->should_apply( $patch ) ) {
            continue;
        }
        if ( ! $canary->should_apply( $patch ) ) {
            continue;
        }
        if ( ! $schedule->should_apply( $patch ) ) {
            continue;
        }

        $result = $patcher->apply_single_patch( $patch );

        do_action(
            'wpids_patch_applied',
            $result['patch_id'],
            dirname( $result['plugin'] ),
            $result
        );
    }
}

function wpids_premium_activation() {
    add_option( 'wpids_telemetry_enabled', 1 );
    add_option( 'wpids_soak_hours', 48 );
    add_option( 'wpids_stability_threshold', 2 );
    add_option( 'wpids_canary_enabled', 0 );
    add_option( 'wpids_patch_window_start', '08:00' );
    add_option( 'wpids_patch_window_end', '18:00' );
}
register_activation_hook( WPIDS_PLUGIN_FILE, 'wpids_premium_activation' );

function wpids_premium_deactivation() {
    delete_option( 'wpids_telemetry_enabled' );
    delete_option( 'wpids_soak_hours' );
    delete_option( 'wpids_stability_threshold' );
    delete_option( 'wpids_canary_enabled' );
    delete_option( 'wpids_patch_window_start' );
    delete_option( 'wpids_patch_window_end' );
}
register_deactivation_hook( WPIDS_PLUGIN_FILE, 'wpids_premium_deactivation' );
