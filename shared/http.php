<?php
if ( ! defined( 'ABSPATH' ) ) exit;

if ( ! function_exists( 'wpids_http_post' ) ) {
    function wpids_http_post( $url, $body, $timeout = 30 ) {
        $response = wp_remote_post( $url, array(
            'headers' => array(
                'Content-Type' => 'application/json',
                'User-Agent'   => 'WPInsecureDependencyScanner/1.0.0',
            ),
            'body'    => wp_json_encode( $body ),
            'timeout' => $timeout,
        ) );

        if ( is_wp_error( $response ) ) {
            return $response;
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code < 200 || $code >= 300 ) {
            return new WP_Error(
                'http_error',
                sprintf( 'HTTP %d: %s', $code, wp_remote_retrieve_response_message( $response ) )
            );
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        if ( json_last_error() !== JSON_ERROR_NONE ) {
            return new WP_Error( 'json_error', 'Failed to parse API response' );
        }

        return $data;
    }
}

if ( ! function_exists( 'wpids_http_get' ) ) {
    function wpids_http_get( $url, $timeout = 15 ) {
        $response = wp_remote_get( $url, array(
            'headers' => array(
                'User-Agent' => 'WPInsecureDependencyScanner/1.0.0',
            ),
            'timeout' => $timeout,
        ) );

        if ( is_wp_error( $response ) ) {
            return $response;
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code < 200 || $code >= 300 ) {
            return new WP_Error(
                'http_error',
                sprintf( 'HTTP %d: %s', $code, wp_remote_retrieve_response_message( $response ) )
            );
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        if ( json_last_error() !== JSON_ERROR_NONE ) {
            return new WP_Error( 'json_error', 'Failed to parse API response' );
        }

        return $data;
    }
}
