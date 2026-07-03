<?php
/**
 * Plugin Name: JS Test Plugin
 * Description: Test plugin for JS scanner
 */

function js_test_enqueue_scripts() {
    wp_enqueue_script_module(
        'my-vue-app',
        'https://cdn.jsdelivr.net/npm/vue@3.3.4/dist/vue.runtime.esm-browser.js',
        array(),
        '1.0.0'
    );

    wp_register_script_module(
        'my-lodash',
        'https://unpkg.com/lodash@4.17.21/lodash.js',
        array(),
        '1.0.0'
    );

    wp_enqueue_script(
        'jquery',
        plugins_url('jquery.min.js', __FILE__),
        array(),
        '3.6.0'
    );
}
