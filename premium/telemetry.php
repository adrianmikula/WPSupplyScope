<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Telemetry {

    private $api_url;

    public function __construct() {
        $this->api_url = defined( 'WPIDS_PREMIUM_API_URL' ) ? WPIDS_PREMIUM_API_URL : null;

        if ( $this->api_url !== null ) {
            add_action( 'wpids_patch_applied', array( $this, 'report_outcome' ), 10, 3 );
        }
    }

    public function report_outcome( $patch_id, $plugin_slug, $result ) {
        if ( $this->api_url === null ) {
            return;
        }

        if ( ! get_option( 'wpids_telemetry_enabled', 1 ) ) {
            return;
        }

        $body = array(
            'patch_outcome'      => $result['status'],
            'patch_id'           => $patch_id,
            'site_env_hash'      => wpids_hash( home_url() ),
            'rollback_triggered' => in_array( $result['status'], array( 'rolled_back', 'manually_rolled_back' ), true ),
            'http_check_ms'      => 0,
            'wp_version'         => get_bloginfo( 'version' ),
            'php_version'        => PHP_VERSION,
            'is_draft'           => apply_filters( 'wpids_telemetry_is_draft', false ),
        );

        wp_remote_post( $this->api_url, array(
            'headers' => array(
                'Content-Type' => 'application/json',
            ),
            'body'    => wp_json_encode( $body ),
            'timeout' => 15,
            'blocking' => false,
        ) );
    }
}
