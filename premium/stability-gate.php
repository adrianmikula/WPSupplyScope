<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Stability_Gate {

    public function should_apply( $patch ) {
        $patch_id = $patch['patch_id'] ?? '';
        $status   = $patch['status'] ?? '';

        if ( $status === 'withdrawn' || $status === 'draft' || $status === 'unstable' ) {
            return false;
        }

        if ( ! defined( 'WPIDS_PREMIUM_API_URL' ) ) {
            return true;
        }

        $api_url  = WPIDS_PREMIUM_API_URL . '/stability/' . rawurlencode( $patch_id );
        $response = wp_remote_get( $api_url, array( 'timeout' => 10 ) );

        if ( is_wp_error( $response ) ) {
            return true;
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        if ( ! isset( $data['failure_rate'] ) ) {
            return true;
        }

        $threshold = (float) get_option( 'wpids_stability_threshold', 0.02 );

        if ( isset( $data['total_applications'] ) && (int) $data['total_applications'] < 200 ) {
            $threshold = max( $threshold, 0.05 );
        }

        return (float) $data['failure_rate'] <= $threshold;
    }
}
