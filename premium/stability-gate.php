<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Stability_Gate {

    public function should_apply( $patch ) {
        $threshold = (float) get_option( 'wpids_stability_threshold', 2.0 );
        $failure_rate = $this->get_failure_rate( $patch['patch_id'] );

        if ( $failure_rate > $threshold ) {
            return false;
        }

        return true;
    }

    private function get_failure_rate( $patch_id ) {
        if ( ! defined( 'WPIDS_PREMIUM_API_URL' ) ) {
            return 0;
        }

        $api_url = WPIDS_PREMIUM_API_URL . '/stability/' . $patch_id;
        $response = wp_remote_get( $api_url, array( 'timeout' => 10 ) );

        if ( is_wp_error( $response ) ) {
            return 0;
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        if ( ! isset( $data['failure_rate'] ) ) {
            return 0;
        }

        return (float) $data['failure_rate'];
    }
}
