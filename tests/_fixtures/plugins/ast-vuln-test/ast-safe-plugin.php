<?php
/**
 * Fixture: a plugin with properly sanitized code for AST scanner testing.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

function safe_display_handler() {
    $name = isset( $_GET['name'] ) ? sanitize_text_field( wp_unslash( $_GET['name'] ) ) : '';
    echo '<div>Hello ' . esc_html( $name ) . '</div>';
}

function safe_query_handler() {
    global $wpdb;
    $id = isset( $_GET['id'] ) ? intval( $_GET['id'] ) : 0;
    return $wpdb->get_row( $wpdb->prepare( "SELECT * FROM wp_posts WHERE ID = %d", $id ) );
}

add_action( 'wp_ajax_safe_action', function () {
    check_ajax_referer( 'safe' );
    if ( ! current_user_can( 'manage_options' ) ) {
        wp_die( 'no' );
    }
    echo esc_html( $_POST['data'] );
    wp_die();
} );

function no_superglobal_function() {
    $items = get_option( 'my_items', array() );
    foreach ( $items as $item ) {
        echo esc_html( $item );
    }
}
