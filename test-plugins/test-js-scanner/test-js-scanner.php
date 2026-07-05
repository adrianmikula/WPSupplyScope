<?php
/**
 * Plugin Name: Test JS Scanner
 * Description: Dummy plugin with jQuery, lodash, React, Vue enqueued for JS scanner testing.
 * Version: 1.0.0
 */

function test_js_scanner_scripts() {
    // jQuery with explicit vulnerable version
    wp_enqueue_script('test-jquery', plugins_url('jquery-3.6.0.min.js', __FILE__), array(), '3.6.0');

    // lodash with explicit version
    wp_enqueue_script('test-lodash', plugins_url('lodash-4.17.21.min.js', __FILE__), array(), '4.17.21');

    // React from CDN with explicit version
    wp_enqueue_script('test-react', 'https://cdn.jsdelivr.net/npm/react@18.2.0/umd/react.production.min.js', array(), '18.2.0');

    // Vue from CDN
    wp_enqueue_script('test-vue', 'https://cdn.jsdelivr.net/npm/vue@3.3.4/dist/vue.global.prod.js', array(), '3.3.4');
}
add_action('wp_enqueue_scripts', 'test_js_scanner_scripts');
