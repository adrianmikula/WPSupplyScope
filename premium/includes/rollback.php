<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Rollback {

    const STORE_KEY = 'wpids_rollback_store';
    const RETENTION_DAYS = 30;
    const PACKAGE_ARCHIVE_KEY = 'wpids_package_archive_store';

    private $pending_store = array();
    private $pending_archives = array();
    private $flush_store = false;
    private $flush_archives = false;

    public function store_pre_patch( $plugin_slug, $relative_path, $patch_id, $content ) {
        $key = $plugin_slug . ':' . $relative_path . ':' . $patch_id;

        $record = array(
            'sha256'    => wpids_content_sha256( $content ),
            'content'   => $content,
            'timestamp' => time(),
        );

        $store = get_option( self::STORE_KEY, array() );
        if ( ! is_array( $store ) ) {
            $store = array();
        }
        $store[ $key ] = $record;
        update_option( self::STORE_KEY, $store );

        $this->pending_store[ $key ] = $record;
        $this->flush_store = true;

        if ( count( $this->pending_store ) >= 5 ) {
            $this->commit();
        }

        return $key;
    }

    public function store_package_archive( $plugin_slug, $package_name, $archive_path ) {
        $key = $plugin_slug . ':' . $package_name;
        $record = null;

        if ( is_readable( $archive_path ) ) {
            $content = file_get_contents( $archive_path );
            $record = array(
                'archive'   => base64_encode( $content ),
                'timestamp' => time(),
            );
        }

        if ( $record !== null ) {
            $store = get_option( self::PACKAGE_ARCHIVE_KEY, array() );
            if ( ! is_array( $store ) ) {
                $store = array();
            }
            $store[ $key ] = $record;
            update_option( self::PACKAGE_ARCHIVE_KEY, $store );

            $this->pending_archives[ $key ] = $record;
            $this->flush_archives = true;
            $this->commit();
            return true;
        }

        return false;
    }

    public function commit() {
        if ( $this->flush_store ) {
            $this->pending_store = array();
            $this->flush_store = false;
        }

        if ( $this->flush_archives ) {
            $this->pending_archives = array();
            $this->flush_archives = false;
        }
    }

    public function get_package_archive( $plugin_slug, $package_name ) {
        $store = get_option( self::PACKAGE_ARCHIVE_KEY, array() );
        if ( ! is_array( $store ) ) {
            return '';
        }

        $key = $plugin_slug . ':' . $package_name;
        if ( isset( $store[ $key ] ) ) {
            return $store[ $key ]['archive'] ?? '';
        }

        return '';
    }

    public function restore_package_archive( $plugin_slug, $package_name, $target_dir ) {
        $archived = $this->get_package_archive( $plugin_slug, $package_name );
        if ( empty( $archived ) ) {
            return false;
        }

        $data = base64_decode( $archived );
        if ( $data === false ) {
            return false;
        }

        $tmp_file = sys_get_temp_dir() . '/wpids_restore_' . uniqid() . '.zip';
        file_put_contents( $tmp_file, $data );

        if ( ! class_exists( 'ZipArchive' ) ) {
            @unlink( $tmp_file );
            return false;
        }

        $zip = new ZipArchive();
        if ( $zip->open( $tmp_file ) !== true ) {
            @unlink( $tmp_file );
            return false;
        }

        if ( is_dir( $target_dir ) ) {
            $this->delete_dir_recursive( $target_dir );
        }
        wp_mkdir_p( $target_dir );
        $zip->extractTo( $target_dir );
        $zip->close();
        @unlink( $tmp_file );

        return true;
    }

    public function delete_dir_recursive( $dir ) {
        $items = scandir( $dir );
        if ( ! $items ) {
            @rmdir( $dir );
            return;
        }
        foreach ( $items as $item ) {
            if ( $item === '.' || $item === '..' ) {
                continue;
            }
            $path = $dir . '/' . $item;
            if ( is_dir( $path ) ) {
                $this->delete_dir_recursive( $path );
            } else {
                @unlink( $path );
            }
        }
        @rmdir( $dir );
    }

    public function restore( $plugin_slug, $relative_path, $patch_id ) {
        $key = $plugin_slug . ':' . $relative_path . ':' . $patch_id;
        $store = get_option( self::STORE_KEY, array() );

        if ( ! is_array( $store ) || ! isset( $store[ $key ] ) ) {
            return false;
        }

        $record = $store[ $key ];
        $target = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $relative_path;
        $dir = dirname( $target );

        if ( ! is_dir( $dir ) ) {
            wp_mkdir_p( $dir );
        }

        $result = file_put_contents( $target, $record['content'] );
        if ( $result === false ) {
            return false;
        }

        unset( $store[ $key ] );
        update_option( self::STORE_KEY, $store );
        return true;
    }

    public function get_rollback_data( $patch_id = null ) {
        $store = get_option( self::STORE_KEY, array() );
        if ( ! is_array( $store ) ) {
            return array();
        }

        if ( $patch_id !== null ) {
            $filtered = array();
            foreach ( $store as $key => $data ) {
                if ( strpos( $key, $patch_id ) !== false ) {
                    $filtered[ $key ] = $data;
                }
            }
            return $filtered;
        }

        return $store;
    }

    public function purge_expired() {
        $store = get_option( self::STORE_KEY, array() );
        if ( ! is_array( $store ) ) {
            return;
        }

        $cutoff = time() - ( self::RETENTION_DAYS * DAY_IN_SECONDS );
        $changed = false;

        foreach ( $store as $key => $data ) {
            if ( $data['timestamp'] < $cutoff ) {
                unset( $store[ $key ] );
                $changed = true;
            }
        }

        if ( $changed ) {
            update_option( self::STORE_KEY, $store );
        }
    }

    public function purge_package_archives() {
        $store = get_option( self::PACKAGE_ARCHIVE_KEY, array() );
        if ( ! is_array( $store ) ) {
            return;
        }

        $cutoff = time() - ( self::RETENTION_DAYS * DAY_IN_SECONDS );
        $changed = false;

        foreach ( $store as $key => $data ) {
            if ( isset( $data['timestamp'] ) && $data['timestamp'] < $cutoff ) {
                unset( $store[ $key ] );
                $changed = true;
            }
        }

        if ( $changed ) {
            update_option( self::PACKAGE_ARCHIVE_KEY, $store );
        }
    }
}
