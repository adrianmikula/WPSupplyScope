<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Manifest {

    public function get_packages() {
        $plugins = wpids_get_active_plugins();
        $packages = array();

        foreach ( $plugins as $plugin ) {
            $installed_json = $plugin['dir'] . 'vendor/composer/installed.json';
            if ( ! file_exists( $installed_json ) ) {
                continue;
            }

            $data = json_decode( file_get_contents( $installed_json ), true );
            if ( json_last_error() !== JSON_ERROR_NONE ) {
                continue;
            }

            $installed = isset( $data['packages'] ) ? $data['packages'] : $data;

            foreach ( $installed as $package ) {
                if ( ! isset( $package['name'], $package['version'] ) ) {
                    continue;
                }

                if ( isset( $package['type'] ) && $package['type'] === 'project' ) {
                    continue;
                }

                if ( strpos( $package['name'], 'wp-insecure-dependency-scanner' ) !== false ) {
                    continue;
                }

                $packages[] = array(
                    'name'    => $package['name'],
                    'version' => isset( $package['version_normalized'] )
                        ? $package['version_normalized']
                        : $package['version'],
                    'plugin'  => $plugin['file'],
                );
            }
        }

        return $packages;
    }
}
