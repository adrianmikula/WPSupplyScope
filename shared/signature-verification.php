<?php
if ( ! defined( 'ABSPATH' ) ) exit;

define( 'WPIDS_SIGNATURE_PUBLIC_KEY', '9wcdRoZGbyaJMbjwhLNBObQt+I0+R2Xavla380rstEo=' );

/**
 * Verify an Ed25519-detached signature against a message body.
 *
 * The API response must include an X-Signature-Ed25519 header
 * containing the base64-encoded Ed25519 signature of the raw
 * response body.
 *
 * Returns true on success, WP_Error on failure.
 */
if ( ! function_exists( 'wpids_verify_response' ) ) {
function wpids_verify_response( $body, $signature_b64 ) {
    if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) {
        return new WP_Error(
            'sodium_missing',
            'PHP Sodium extension is required for API response verification'
        );
    }

    $pub_key = base64_decode( WPIDS_SIGNATURE_PUBLIC_KEY );
    if ( strlen( $pub_key ) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES ) {
        return new WP_Error(
            'bad_key',
            'Invalid signing public key configuration'
        );
    }

    if ( empty( $signature_b64 ) ) {
        return new WP_Error(
            'missing_sig',
            'API response missing required X-Signature-Ed25519 header'
        );
    }

    $sig = base64_decode( $signature_b64, true );
    if ( $sig === false ) {
        return new WP_Error(
            'bad_sig_encoding',
            'API response signature is not valid base64'
        );
    }

    if ( ! sodium_crypto_sign_verify_detached( $sig, $body, $pub_key ) ) {
        return new WP_Error(
            'sig_mismatch',
            'API response signature verification failed — possible tampering'
        );
    }

    return true;
}
}
