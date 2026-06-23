<?php
if ( ! defined( 'ABSPATH' ) ) exit;

if ( ! defined( 'WPIDS_HASH_ALGO' ) ) {
    define( 'WPIDS_HASH_ALGO', 'sha256' );
}

if ( ! function_exists( 'wpids_hash' ) ) {
    function wpids_hash( $data, $raw = false ) {
        $algo = defined( 'WPIDS_HASH_ALGO' ) ? WPIDS_HASH_ALGO : 'sha256';
        if ( ! in_array( $algo, hash_algos(), true ) ) {
            $algo = 'sha256';
        }
        return hash( $algo, $data, $raw );
    }
}

if ( ! function_exists( 'wpids_file_sha256' ) ) {
    function wpids_file_sha256( $path ) {
        if ( ! file_exists( $path ) || ! is_readable( $path ) ) {
            return false;
        }
        $algo = defined( 'WPIDS_HASH_ALGO' ) ? WPIDS_HASH_ALGO : 'sha256';
        if ( ! in_array( $algo, hash_algos(), true ) ) {
            $algo = 'sha256';
        }
        return hash_file( $algo, $path );
    }
}

if ( ! function_exists( 'wpids_content_sha256' ) ) {
    function wpids_content_sha256( $content ) {
        return wpids_hash( $content );
    }
}
