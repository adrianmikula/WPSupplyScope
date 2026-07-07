<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * WPIDS_Manifest class.
 *
 * @since 1.0.0
 */
class WPIDS_Manifest {

    /**
     * @since 1.0.0
     */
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

                $autoload_type = '';
                if ( isset( $package['autoload']['psr-4'] ) && ! empty( $package['autoload']['psr-4'] ) ) {
                    $autoload_type = 'psr4';
                } elseif ( isset( $package['autoload']['classmap'] ) && ! empty( $package['autoload']['classmap'] ) ) {
                    $autoload_type = 'classmap';
                } elseif ( isset( $package['autoload']['files'] ) && ! empty( $package['autoload']['files'] ) ) {
                    $autoload_type = 'files';
                }

                $source_files = isset( $package['autoload']['psr-4'] )
                    ? $this->resolve_psr4_files( $plugin['dir'], $package['autoload']['psr-4'] )
                    : array();

                $packages[] = array(
                    'name'          => $package['name'],
                    'version'       => isset( $package['version_normalized'] )
                        ? $package['version_normalized']
                        : $package['version'],
                    'plugin'        => $plugin['file'],
                    'path'          => 'vendor/' . str_replace( '/', '/', $package['name'] ),
                    'autoload_type' => $autoload_type,
                    'source_files'  => $source_files,
                );
            }
        }

        return $packages;
    }

    private function resolve_psr4_files( $plugin_dir, $psr4_map ): array {
        $files = array();
        foreach ( $psr4_map as $namespace => $relative_paths ) {
            foreach ( (array) $relative_paths as $relative_path ) {
                $base_dir = $plugin_dir . 'vendor/' . ltrim( $relative_path, '/' );
                if ( ! is_dir( $base_dir ) ) {
                    continue;
                }
                $iterator = new RecursiveIteratorIterator(
                    new RecursiveDirectoryIterator( $base_dir, RecursiveDirectoryIterator::SKIP_DOTS )
                );
                foreach ( $iterator as $file ) {
                    if ( strtolower( $file->getExtension() ) === 'php' ) {
                        $rel = str_replace( $plugin_dir, '', $file->getPathname() );
                        $rel = ltrim( str_replace( '\\', '/', $rel ), '/' );
                        $files[] = $rel;
                    }
                }
            }
        }
        return array_values( array_unique( $files ) );
    }
}
