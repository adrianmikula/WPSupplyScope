<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Rollback {

    const STORE_KEY = 'wpids_rollback_store';
    const RETENTION_DAYS = 30;

    public function store_pre_patch( $plugin_slug, $relative_path, $patch_id, $content ) {
        $store = get_option( self::STORE_KEY, array() );
        if ( ! is_array( $store ) ) {
            $store = array();
        }

        $key = $plugin_slug . ':' . $relative_path . ':' . $patch_id;

        $store[ $key ] = array(
            'sha256'    => wpids_content_sha256( $content ),
            'content'   => $content,
            'timestamp' => time(),
        );

        update_option( self::STORE_KEY, $store );
        return $key;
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
}
