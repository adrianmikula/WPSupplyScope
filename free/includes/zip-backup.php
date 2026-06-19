<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_ZipBackup {

    private $backup_dir;

    public function __construct() {
        $this->backup_dir = WP_CONTENT_DIR . '/wpids-backups/';
    }

    public function create_backup() {
        if ( ! class_exists( 'ZipArchive' ) ) {
            return false;
        }

        if ( ! is_dir( $this->backup_dir ) ) {
            wp_mkdir_p( $this->backup_dir );
        }

        $file = $this->backup_dir . 'plugins-' . date( 'YmdHis' ) . '.zip';

        $zip = new ZipArchive();
        if ( $zip->open( $file, ZipArchive::CREATE ) !== true ) {
            return false;
        }

        $this->add_dir( $zip, WP_PLUGIN_DIR, basename( WP_PLUGIN_DIR ) );
        $zip->close();

        $this->cleanup_old();

        update_option( 'wpids_plugins_backup', $file );

        return $file;
    }

    public function restore_backup() {
        $file = get_option( 'wpids_plugins_backup', '' );
        if ( ! $file || ! file_exists( $file ) ) {
            return false;
        }

        $zip = new ZipArchive();
        if ( $zip->open( $file ) !== true ) {
            return false;
        }

        for ( $i = 0; $i < $zip->numEntries; $i++ ) {
            $name = $zip->getNameIndex( $i );
            if ( $this->is_traversal_path( $name ) ) {
                $zip->close();
                return false;
            }
        }

        $zip->extractTo( WP_PLUGIN_DIR );
        $zip->close();

        delete_option( 'wpids_plugins_backup' );

        return true;
    }

    private function is_traversal_path( $entry_name ) {
        $parts = explode( '/', $entry_name );
        foreach ( $parts as $part ) {
            if ( $part === '..' ) {
                return true;
            }
        }
        if ( strpos( $entry_name, '/' ) === 0 ) {
            return true;
        }
        return false;
    }

    private function add_dir( $zip, $dir, $relative ) {
        $items = scandir( $dir );
        if ( $items === false ) {
            return;
        }

        foreach ( $items as $item ) {
            if ( $item === '.' || $item === '..' ) {
                continue;
            }

            $path  = $dir . '/' . $item;
            $rpath = $relative . '/' . $item;

            if ( is_dir( $path ) ) {
                $zip->addEmptyDir( $rpath );
                $this->add_dir( $zip, $path, $rpath );
            } else {
                $zip->addFile( $path, $rpath );
            }
        }
    }

    private function cleanup_old() {
        $files = glob( $this->backup_dir . 'plugins-*.zip' );
        if ( $files === false ) {
            return;
        }

        $cutoff = time() - DAY_IN_SECONDS;

        foreach ( $files as $file ) {
            if ( filemtime( $file ) < $cutoff ) {
                @unlink( $file );
            }
        }
    }
}
