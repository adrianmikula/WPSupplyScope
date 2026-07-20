<?php
if ( ! defined( 'ABSPATH' ) ) exit;

define( 'CMSS_TESTING_VERSION', '1.0.0' );

if ( file_exists( CMSS_PLUGIN_DIR . 'config.php' ) ) {
    require_once CMSS_PLUGIN_DIR . 'config.php';
}

function cmss_testing_init() {
    if ( defined( 'CMSS_CVE_API_URL_DRAFT' ) ) {
        define( 'CMSS_CVE_API_URL', CMSS_CVE_API_URL_DRAFT );
    }

    add_action( 'cmss_patch_applied', array( 'CMSS_Testing_Outcome_Reporter', 'report' ), 10, 3 );
}
add_action( 'init', 'cmss_testing_init' );

class CMSS_Testing_Outcome_Reporter {

    private static $report_url = null;

    private static function get_report_url(): string {
        if ( self::$report_url === null ) {
            $base = defined( 'CMSS_PREMIUM_API_URL' ) ? rtrim( CMSS_PREMIUM_API_URL, '/' ) : '';
            self::$report_url = $base . '/report-outcome';
        }
        return self::$report_url;
    }

    public static function report( $patch_id, $plugin_slug, $result ) {
        $api_url = self::get_report_url();
        if ( ! $api_url ) {
            return;
        }

        if ( ! get_option( 'cmss_telemetry_enabled', 1 ) ) {
            return;
        }

        $body = array(
            'patch_outcome'    => $result['status'],
            'patch_id'         => $patch_id,
            'plugin_slug'      => $plugin_slug,
            'plugin_version'   => 'testing',
            'wp_version'       => get_bloginfo( 'version' ),
            'php_version'      => PHP_VERSION,
            'is_draft'         => true,
            'site_env_hash'    => cmss_hash( home_url() ),
            'rollback_triggered' => in_array( $result['status'], array( 'rolled_back', 'manually_rolled_back' ), true ),
            'http_check_ms'    => 0,
        );

        wp_remote_post( $api_url, array(
            'headers' => array(
                'Content-Type' => 'application/json',
            ),
            'body'    => wp_json_encode( $body ),
            'timeout' => 15,
            'blocking' => false,
        ) );
    }
}
