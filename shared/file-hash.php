<?php
if ( ! defined( 'ABSPATH' ) ) exit;

if ( ! defined( 'CMSS_HASH_ALGO' ) ) {
    define( 'CMSS_HASH_ALGO', 'sha256' );
}

if ( ! function_exists( 'cmss_hash' ) ) {
    function cmss_hash( $data, $raw = false ) {
        $algo = defined( 'CMSS_HASH_ALGO' ) ? CMSS_HASH_ALGO : 'sha256';
        if ( ! in_array( $algo, hash_algos(), true ) ) {
            $algo = 'sha256';
        }
        return hash( $algo, $data, $raw );
    }
}

if ( ! function_exists( 'cmss_file_sha256' ) ) {
    function cmss_file_sha256( $path ) {
        if ( ! file_exists( $path ) || ! is_readable( $path ) ) {
            return false;
        }
        $algo = defined( 'CMSS_HASH_ALGO' ) ? CMSS_HASH_ALGO : 'sha256';
        if ( ! in_array( $algo, hash_algos(), true ) ) {
            $algo = 'sha256';
        }
        return hash_file( $algo, $path );
    }
}

if ( ! function_exists( 'cmss_content_sha256' ) ) {
    function cmss_content_sha256( $content ) {
        return cmss_hash( $content );
    }
}
