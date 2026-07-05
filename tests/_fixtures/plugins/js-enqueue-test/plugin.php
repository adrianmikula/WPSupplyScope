<?php
/**
 * Plugin Name: JS Enqueue Test Plugin
 * Description: Test plugin for wp_enqueue_script detection
 */

function js_enqueue_test_scripts() {
    // Test 1: wp_enqueue_script with local file and explicit version
    wp_enqueue_script(
        'my-jquery',
        plugins_url('jquery-custom.js', __FILE__),
        array(),
        '3.7.1'
    );

    // Test 2: wp_enqueue_script with explicit version
    wp_enqueue_script(
        'my-lodash',
        plugins_url('lodash-custom.js', __FILE__),
        array(),
        '4.17.21'
    );

    // Test 3: wp_enqueue_script with external CDN
    wp_enqueue_script(
        'external-vue',
        'https://cdn.jsdelivr.net/npm/vue@3.3.4/dist/vue.js',
        array(),
        null
    );

    // Test 4: wp_register_script (should also be detected)
    wp_register_script(
        'registered-react',
        plugins_url('react-custom.js', __FILE__),
        array(),
        '18.2.0'
    );

    // Test 5: wp_enqueue_script with relative path
    wp_enqueue_script(
        'relative-axios',
        'assets/axios.min.js',
        array(),
        '1.6.2'
    );

    // Test 6: wp_enqueue_script with absolute path (starting with /)
    wp_enqueue_script(
        'absolute-moment',
        '/assets/moment.min.js',
        array(),
        '2.29.4'
    );
}
