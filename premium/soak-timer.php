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
        $api_url = defined( 'WPIDS_PREMIUM_API_URL' )
            ? WPIDS_PREMIUM_API_URL . '/patch-age/' . $patch_id
            : 'https://api.example.com/v1/patch-age/' . $patch_id;

        $response = wp_remote_get( $api_url, array( 'timeout' => 10 ) );

        if ( is_wp_error( $response ) ) {
            return PHP_INT_MAX;
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        if ( ! isset( $data['age_hours'] ) ) {
            return PHP_INT_MAX;
        }

        return (int) $data['age_hours'];
    }
}
