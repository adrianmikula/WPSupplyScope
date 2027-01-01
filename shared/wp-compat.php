<?php
if ( ! defined( 'ABSPATH' ) ) exit;

if ( ! function_exists( 'cmss_get_active_plugins' ) ) {
    function cmss_get_active_plugins() {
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

            if ( dirname( $plugin_file ) === 'codemedic-supplyscope' ) {
                continue;
            }

            $result[] = array(
                'file'    => $plugin_file,
                'dir'     => trailingslashit( $plugin_dir ),
                'name'    => isset( $all_plugins[ $plugin_file ] )
                    ? $all_plugins[ $plugin_file ]['Name']
                    : $plugin_file,
                'version' => isset( $all_plugins[ $plugin_file ]['Version'] )
                    ? $all_plugins[ $plugin_file ]['Version']
                    : '',
            );
        }

        return $result;
    }
}

if ( ! function_exists( 'cmss_find_files' ) ) {
    function cmss_find_files( string $dir, int $max_depth = 3, array $exts = array(), bool $skip_vendor = false ): array {
        static $cache = array();
        $dir = rtrim( $dir, '/' );
        $vendor = $dir . '/vendor';

        $cache_key = md5( $dir . '|' . $max_depth . '|' . implode( ',', $exts ) . '|' . ( $skip_vendor ? '1' : '0' ) );
        if ( isset( $cache[ $cache_key ] ) ) {
            return $cache[ $cache_key ];
        }

        $files = array();
        if ( ! is_dir( $dir ) ) {
            $cache[ $cache_key ] = $files;
            return $files;
        }

        try {
            $iterator = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS ),
                RecursiveIteratorIterator::SELF_FIRST
            );
            $iterator->setMaxDepth( $max_depth );

            foreach ( $iterator as $file ) {
                if ( ! $file->isFile() ) {
                    continue;
                }
                $path = $file->getPathname();
                if ( $skip_vendor && strpos( $path, $vendor . '/' ) === 0 ) {
                    continue;
                }
                $ext = $file->getExtension();
                foreach ( $exts as $e ) {
                    if ( $ext === $e ) {
                        $files[] = $path;
                        break;
                    }
                }
            }
        } catch ( Exception $e ) {
            // ignore
        }

        $cache[ $cache_key ] = $files;
        return $files;
    }
}
