<?php
if ( ! defined( 'ABSPATH' ) ) exit;

if ( ! function_exists( 'wpids_file_sha256' ) ) {
    function wpids_file_sha256( $path ) {
        if ( ! file_exists( $path ) || ! is_readable( $path ) ) {
            return false;
        }
        return hash_file( 'sha256', $path );
    }
}

if ( ! function_exists( 'wpids_content_sha256' ) ) {
    function wpids_content_sha256( $content ) {
        return hash( 'sha256', $content );
    }
}
