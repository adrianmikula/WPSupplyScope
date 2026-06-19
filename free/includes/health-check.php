<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Health_Check {

    public function run() {
        $results = array(
            'http'    => $this->check_http(),
            'php_log' => $this->check_php_error_log(),
            'passed'  => false,
        );

        $results['passed'] = $results['http'] && $results['php_log'];
        return $results;
    }

    private function check_http() {
        $url = home_url();
        $start = microtime( true );
        $response = wp_remote_get( $url, array( 'timeout' => 15 ) );
        $elapsed = ( microtime( true ) - $start ) * 1000;

        if ( is_wp_error( $response ) ) {
            return false;
        }

        $code = wp_remote_retrieve_response_code( $response );
        return $code >= 200 && $code < 400;
    }

    private function check_php_error_log() {
        $log_file = ini_get( 'error_log' );
        if ( ! $log_file || ! file_exists( $log_file ) ) {
            return true;
        }

        $size = @filesize( $log_file );
        if ( $size === false || $size === 0 ) {
            return true;
        }

        $last_modified = @filemtime( $log_file );
        if ( $last_modified === false ) {
            return true;
        }

        $recent_entries = ( time() - $last_modified ) < 300;
        if ( ! $recent_entries ) {
            return true;
        }

        return false;
    }
}
