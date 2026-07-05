<?php
/**
 * Plugin Name: Test AST Scanner
 * Description: Dummy plugin with SQL injection, XSS, and AJAX flaws for AST scanner testing.
 * Version: 1.0.0
 */

// SQLi: $wpdb->query without prepare
function test_ast_sqli() {
    global $wpdb;
    $id = $_GET['id'];
    $wpdb->query("SELECT * FROM wp_posts WHERE ID = $id");
}

// XSS: echo unsanitized shortcode attribute
function test_ast_shortcode($atts) {
    $name = $atts['name'];
    echo '<div>Hello ' . $name . '</div>';
}
add_shortcode('test_ast_shortcode', 'test_ast_shortcode');

// Include from user input
function test_ast_include() {
    $page = $_GET['page'];
    include wp_normalize_path($page . '.php');
}

// AJAX without nonce or capability check
function test_ast_ajax() {
    $user_id = $_POST['user_id'];
    update_user_meta($user_id, 'role', 'administrator');
}
add_action('wp_ajax_test_ast_action', 'test_ast_ajax');
