<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Canary {

    public function should_apply( $patch ) {
        if ( ! get_option( 'wpids_canary_enabled', 0 ) ) {
            return true;
        }

        $site_hash    = hash( 'sha256', home_url() );
        $canary_group = $this->get_canary_group( $patch['patch_id'] );

        if ( empty( $canary_group ) ) {
            return false;
        }

        $site_index      = abs( crc32( $site_hash ) ) % 100;
        $canary_percent  = isset( $canary_group['percent'] ) ? (int) $canary_group['percent'] : 0;

        return $site_index < $canary_percent;
    }

    private function get_canary_group( $patch_id ) {
        $api_url = defined( 'WPIDS_PREMIUM_API_URL' )
            ? WPIDS_PREMIUM_API_URL . '/canary/' . $patch_id
            : 'https://api.example.com/v1/canary/' . $patch_id;

        $response = wp_remote_get( $api_url, array( 'timeout' => 10 ) );

        if ( is_wp_error( $response ) ) {
            return array();
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        return is_array( $data ) ? $data : array();
    }
}
