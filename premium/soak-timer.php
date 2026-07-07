<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Soak_Timer {

    public function should_apply( $patch ) {
        $soak_hours = (int) get_option( 'wpids_soak_hours', 48 );
        $patch_age  = $this->get_patch_age( $patch['patch_id'] );

        if ( $patch_age < $soak_hours ) {
            return false;
        }

        return true;
    }

    private function get_patch_age( $patch_id ) {
        static $cache = array();

        if ( isset( $cache[ $patch_id ] ) ) {
            return $cache[ $patch_id ];
        }

        if ( ! defined( 'WPIDS_PREMIUM_API_URL' ) ) {
            $cache[ $patch_id ] = PHP_INT_MAX;
            return $cache[ $patch_id ];
        }

        $api_url = WPIDS_PREMIUM_API_URL . '/patch-age/' . $patch_id;
        $response = wp_remote_get( $api_url, array( 'timeout' => 10 ) );

        if ( is_wp_error( $response ) ) {
            $cache[ $patch_id ] = PHP_INT_MAX;
            return $cache[ $patch_id ];
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        if ( ! isset( $data['age_hours'] ) ) {
            $cache[ $patch_id ] = PHP_INT_MAX;
            return $cache[ $patch_id ];
        }

        $cache[ $patch_id ] = (int) $data['age_hours'];
        return $cache[ $patch_id ];
    }
}
