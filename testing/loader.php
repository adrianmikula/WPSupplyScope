<?php
if ( ! defined( 'ABSPATH' ) ) exit;

define( 'WPIDS_TESTING_VERSION', '1.0.0' );

if ( file_exists( WPIDS_PLUGIN_DIR . 'config.php' ) ) {
    require_once WPIDS_PLUGIN_DIR . 'config.php';
}

function wpids_testing_init() {
    if ( defined( 'WPIDS_CVE_API_URL_DRAFT' ) ) {
        define( 'WPIDS_CVE_API_URL', WPIDS_CVE_API_URL_DRAFT );
    }

    add_action( 'wpids_patch_applied', array( 'WPIDS_Testing_Outcome_Reporter', 'report' ), 10, 3 );
}
add_action( 'init', 'wpids_testing_init' );

class WPIDS_Testing_Outcome_Reporter {

    private static $report_url = null;

    private static function get_report_url(): string {
        if ( self::$report_url === null ) {
            $base = defined( 'WPIDS_PREMIUM_API_URL' ) ? rtrim( WPIDS_PREMIUM_API_URL, '/' ) : '';
            self::$report_url = $base . '/report-outcome';
        }
        return self::$report_url;
    }

    public static function report( $patch_id, $plugin_slug, $result ) {
        $api_url = self::get_report_url();
        if ( ! $api_url ) {
            return;
        }

        if ( ! get_option( 'wpids_telemetry_enabled', 1 ) ) {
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
            'site_env_hash'    => wpids_hash( home_url() ),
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
