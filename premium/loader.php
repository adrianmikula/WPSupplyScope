<?php
if ( ! defined( 'ABSPATH' ) ) exit;

define( 'CMSS_PREMIUM_VERSION', '1.0.0' );

if ( file_exists( CMSS_PLUGIN_DIR . 'config.php' ) ) {
    require_once CMSS_PLUGIN_DIR . 'config.php';
}

require_once CMSS_PLUGIN_DIR . 'premium/telemetry.php';
require_once CMSS_PLUGIN_DIR . 'premium/stability-gate.php';
require_once CMSS_PLUGIN_DIR . 'premium/soak-timer.php';
require_once CMSS_PLUGIN_DIR . 'premium/canary.php';
require_once CMSS_PLUGIN_DIR . 'premium/schedule.php';
require_once CMSS_PLUGIN_DIR . 'premium/includes/patcher.php';
require_once CMSS_PLUGIN_DIR . 'premium/includes/rollback.php';
require_once CMSS_PLUGIN_DIR . 'premium/includes/health-check.php';
require_once CMSS_PLUGIN_DIR . 'premium/includes/zip-backup.php';
require_once CMSS_PLUGIN_DIR . 'premium/includes/package-patcher.php';

function cmss_premium_init() {
    remove_action( 'cmss_hourly_patch_check', 'cmss_do_patch_check' );
    add_action( 'cmss_hourly_patch_check', 'cmss_premium_do_patch_check' );

    new CMSS_Telemetry();
    new CMSS_Stability_Gate();
    new CMSS_Soak_Timer();
    new CMSS_Canary();
    new CMSS_Schedule();
}
add_action( 'init', 'cmss_premium_init', 5 );

function cmss_premium_do_patch_check() {
    $manifest   = new CMSS_Manifest();
    $cve_client = new CMSS_CVE_Client();
    $patcher    = new CMSS_Patcher( true, null, defined( 'CMSS_PREMIUM_API_URL' ) ? CMSS_PREMIUM_API_URL : null );

    $packages = $manifest->get_packages();
    if ( empty( $packages ) ) {
        return;
    }

    $channel       = get_option( 'cmss_patch_channel', 'stable' );
    $allowedViews  = array( 'eligible_stable_patches', 'eligible_trial_patches' );

    $patches = $cve_client->fetch_patches_for_channel( $packages, $channel );
    if ( is_wp_error( $patches ) || empty( $patches ) ) {
        return;
    }

    $stability = new CMSS_Stability_Gate();
    $soak      = new CMSS_Soak_Timer();
    $canary    = new CMSS_Canary();
    $schedule  = new CMSS_Schedule();

    $isTrial = ( $channel === 'trial' );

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

        $patcher = new CMSS_Patcher( $isTrial, null, defined( 'CMSS_PREMIUM_API_URL' ) ? CMSS_PREMIUM_API_URL : null );
        $result  = $patcher->apply_single_patch( $patch );

        do_action(
            'cmss_patch_applied',
            $result['patch_id'],
            dirname( $result['plugin'] ),
            $result
        );
    }
}

function cmss_premium_activation() {
    add_option( 'cmss_telemetry_enabled', 1 );
    add_option( 'cmss_soak_hours', 48 );
    add_option( 'cmss_stability_threshold', 2 );
    add_option( 'cmss_canary_enabled', 0 );
    add_option( 'cmss_patch_window_start', '08:00' );
    add_option( 'cmss_patch_window_end', '18:00' );
    add_option( 'cmss_patch_channel', 'stable' );
}
register_activation_hook( CMSS_PLUGIN_FILE, 'cmss_premium_activation' );

function cmss_premium_deactivation() {
    delete_option( 'cmss_telemetry_enabled' );
    delete_option( 'cmss_soak_hours' );
    delete_option( 'cmss_stability_threshold' );
    delete_option( 'cmss_canary_enabled' );
    delete_option( 'cmss_patch_window_start' );
    delete_option( 'cmss_patch_window_end' );
    delete_option( 'cmss_patch_channel' );
}
register_deactivation_hook( CMSS_PLUGIN_FILE, 'cmss_premium_deactivation' );
