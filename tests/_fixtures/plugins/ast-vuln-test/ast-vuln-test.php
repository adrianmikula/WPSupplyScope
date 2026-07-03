<?php
/**
 * Fixture: a plugin with various vulnerability patterns for AST scanner testing.
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

// XSS vuln: echo $_GET without sanitization
function xss_vuln_handler() {
    $name = $_GET['name'];
    echo '<div>Hello ' . $name . '</div>';
}

// Safe: echo with esc_html
function xss_safe_handler() {
    $name = $_GET['name'];
    echo '<div>Hello ' . esc_html( $name ) . '</div>';
}

// XSS vuln: print $_POST without sanitization
function xss_post_vuln() {
    $msg = $_POST['message'];
    print $msg;
}

// SQLi vuln: $wpdb->query without prepare
function sqli_vuln_query() {
    global $wpdb;
    $id = $_GET['id'];
    $results = $wpdb->query( "SELECT * FROM wp_posts WHERE ID = $id" );
    return $results;
}

// Safe SQLi: $wpdb->query with prepare
function sqli_safe_query() {
    global $wpdb;
    $id = $_GET['id'];
    $results = $wpdb->query( $wpdb->prepare( "SELECT * FROM wp_posts WHERE ID = %d", $id ) );
    return $results;
}

// SQLi vuln: get_results without prepare
function sqli_vuln_results() {
    global $wpdb;
    $cat = $_POST['category'];
    return $wpdb->get_results( "SELECT * FROM wp_posts WHERE category = '$cat'" );
}

// CSRF vuln: AJAX handler without nonce
function ajax_without_nonce() {
    $user_id = $_POST['user_id'];
    update_user_meta( $user_id, 'role', 'admin' );
    wp_die();
}
add_action( 'wp_ajax_change_role', 'ajax_without_nonce' );

// Safe AJAX: with nonce
function ajax_with_nonce() {
    check_ajax_referer( 'my_action', 'nonce' );
    $user_id = intval( $_POST['user_id'] );
    update_user_meta( $user_id, 'role', 'subscriber' );
    wp_die();
}
add_action( 'wp_ajax_safe_change', 'ajax_with_nonce' );

// Auth bypass: nopriv AJAX without login check
function nopriv_sensitive_action() {
    $data = $_POST['data'];
    update_option( 'some_option', $data );
    wp_die();
}
add_action( 'wp_ajax_nopriv_do_sensitive', 'nopriv_sensitive_action' );

// Privilege escalation: AJAX without capability check
function ajax_no_cap_check() {
    $post_id = intval( $_POST['post_id'] );
    wp_delete_post( $post_id, true );
    wp_die();
}
add_action( 'wp_ajax_delete_any_post', 'ajax_no_cap_check' );

// Safe: AJAX with capability check
function ajax_with_cap_check() {
    if ( ! current_user_can( 'edit_posts' ) ) {
        wp_die( 'Unauthorized' );
    }
    $post_id = intval( $_POST['post_id'] );
    wp_delete_post( $post_id, true );
    wp_die();
}
add_action( 'wp_ajax_safe_delete', 'ajax_with_cap_check' );
