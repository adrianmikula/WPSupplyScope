<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Canary {

    public function should_apply( $patch ) {
        if ( ! get_option( 'wpids_canary_enabled', 0 ) ) {
            return true;
        }

        $site_hash    = wpids_hash( home_url() );
        $canary_group = $this->get_canary_group( $patch['patch_id'] );

        if ( empty( $canary_group ) ) {
            return false;
        }

        $site_index      = abs( crc32( $site_hash ) ) % 100;
        $canary_percent  = isset( $canary_group['percent'] ) ? (int) $canary_group['percent'] : 0;

        return $site_index < $canary_percent;
    }

    private function get_canary_group( $patch_id ) {
        static $cache = array();

        if ( isset( $cache[ $patch_id ] ) ) {
            return $cache[ $patch_id ];
        }

        if ( ! defined( 'WPIDS_PREMIUM_API_URL' ) ) {
            return array();
        }

        $api_url = WPIDS_PREMIUM_API_URL . '/canary/' . $patch_id;
        $response = wp_remote_get( $api_url, array( 'timeout' => 10 ) );

        if ( is_wp_error( $response ) ) {
            $cache[ $patch_id ] = array();
            return $cache[ $patch_id ];
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        $cache[ $patch_id ] = is_array( $data ) ? $data : array();
        return $cache[ $patch_id ];
    }
}
