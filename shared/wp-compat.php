<?php
if ( ! defined( 'ABSPATH' ) ) exit;

if ( ! function_exists( 'wpids_get_active_plugins' ) ) {
    function wpids_get_active_plugins() {
        if ( ! function_exists( 'get_plugins' ) ) {
            require_once ABSPATH . 'wp-admin/includes/plugin.php';
        }

        $all_plugins = get_plugins();
        $active = get_option( 'active_plugins', array() );

        if ( is_multisite() ) {
            $sitewide = get_site_option( 'active_sitewide_plugins', array() );
            if ( is_array( $sitewide ) ) {
                $active = array_merge( $active, array_keys( $sitewide ) );
            }
        }

        $result = array();
        foreach ( $active as $plugin_file ) {
            $plugin_dir = WP_PLUGIN_DIR . '/' . dirname( $plugin_file );

            if ( dirname( $plugin_file ) === 'wp-insecure-dependency-scanner' ) {
                continue;
            }

            $result[] = array(
                'file' => $plugin_file,
                'dir'  => trailingslashit( $plugin_dir ),
                'name' => isset( $all_plugins[ $plugin_file ] )
                    ? $all_plugins[ $plugin_file ]['Name']
                    : $plugin_file,
            );
        }

        return $result;
    }
}
