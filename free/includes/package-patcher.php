<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Package_Patcher {

    private $rollback;
    private $manifest;
    const BACKUP_DIR = 'wpids-package-backups/';
    const MAX_BACKUP_BYTES = 5242880;

    public function __construct() {
        $this->rollback = new WPIDS_Rollback();
        $this->manifest = new WPIDS_Manifest();
    }

    public function apply_vendor_replace_archive( array $patch, string $plugin_slug ): array {
        $upgrade = isset( $patch['upgrade_metadata'] ) ? $patch['upgrade_metadata'] : array();
        $package_name = isset( $upgrade['package_name'] ) ? $upgrade['package_name'] : '';
        $new_version  = isset( $upgrade['new_version'] ) ? $upgrade['new_version'] : '';
        $dist_url     = isset( $upgrade['dist_url'] ) ? $upgrade['dist_url'] : '';
        $dist_shasum  = isset( $upgrade['dist_shasum'] ) ? $upgrade['dist_shasum'] : '';
        $package_path = $this->resolve_package_path( $plugin_slug, $package_name );

        if ( empty( $package_name ) || empty( $package_path ) ) {
            return array(
                'status'        => 'failed',
                'error'         => 'vendor_replace_archive: missing package_name or cannot resolve package path',
                'applied_files' => array(),
            );
        }

        $plugin_dir  = WP_PLUGIN_DIR . '/' . $plugin_slug;
        $target_dir  = $plugin_dir . '/' . $package_path;

        if ( ! is_dir( $target_dir ) ) {
            return array(
                'status'        => 'failed',
                'error'         => "vendor_replace_archive: expected subtree not found: $package_path",
                'applied_files' => array(),
            );
        }

        $archive_path = '';
        $archive_bytes = 0;

        if ( ! empty( $dist_url ) ) {
            $archive_path = $this->download_archive( $dist_url, $plugin_slug, $package_name );
            if ( is_wp_error( $archive_path ) ) {
                return array(
                    'status'        => 'failed',
                    'error'         => 'vendor_replace_archive download failed: ' . $archive_path->get_error_message(),
                    'applied_files' => array(),
                );
            }
            $archive_bytes = filesize( $archive_path );
            if ( $archive_bytes > self::MAX_BACKUP_BYTES ) {
                @unlink( $archive_path );
                return array(
                    'status'        => 'failed',
                    'error'         => "vendor_replace_archive: archive too large ({$archive_bytes} bytes, limit " . self::MAX_BACKUP_BYTES . ")",
                    'applied_files' => array(),
                );
            }
            if ( ! empty( $dist_shasum ) && ! $this->verify_shasum( $archive_path, $dist_shasum ) ) {
                @unlink( $archive_path );
                return array(
                    'status'        => 'failed',
                    'error'         => 'vendor_replace_archive: shasum verification failed',
                    'applied_files' => array(),
                );
            }
        } else {
            return array(
                'status'        => 'failed',
                'error'         => 'vendor_replace_archive: missing dist_url in upgrade_metadata',
                'applied_files' => array(),
            );
        }

        $backup_zip = $this->create_subtree_backup( $plugin_dir, $package_path, $plugin_slug, $package_name );
        if ( ! $backup_zip ) {
            @unlink( $archive_path );
            return array(
                'status'        => 'failed',
                'error'         => 'vendor_replace_archive: failed to create subtree backup',
                'applied_files' => array(),
            );
        }

        $this->rollback->store_package_archive( $plugin_slug, $package_name, $backup_zip );

        $extract_dir = $this->extract_archive( $archive_path );
        if ( is_wp_error( $extract_dir ) ) {
            $this->restore_package_archive( $plugin_slug, $package_name, $plugin_dir . '/' . $package_path );
            @unlink( $archive_path );
            return array(
                'status'        => 'failed',
                'error'         => 'vendor_replace_archive extract failed: ' . $extract_dir->get_error_message(),
                'applied_files' => array(),
            );
        }

        $copied = $this->copy_extracted_subtree( $extract_dir, $target_dir );
        @unlink( $archive_path );
        wpids_cleanup_dir( $extract_dir );

        if ( ! $copied ) {
            $this->restore_package_archive( $plugin_slug, $package_name, $target_dir );
            return array(
                'status'        => 'failed',
                'error'         => 'vendor_replace_archive: failed to copy extracted files to target',
                'applied_files' => array(),
            );
        }

        $autoload_changed = isset( $upgrade['autoload_changed'] ) ? (bool) $upgrade['autoload_changed'] : false;
        if ( $autoload_changed ) {
            $this->refresh_autoload_files( $plugin_dir, $package_path );
        }

        $root_hash = wpids_file_sha256( $target_dir );
        $applied_files = array(
            array(
                'path'           => $package_path,
                'remediation_type' => 'vendor_replace_archive',
                'pre_patch_hash' => wpids_file_sha256( $backup_zip ),
                'post_patch_hash'=> $root_hash ?: '',
            ),
        );

        return array(
            'status'        => 'applied',
            'error'         => '',
            'applied_files' => $applied_files,
            'backup_zip'    => $backup_zip,
        );
    }

    public function apply_composer_update( array $patch, string $plugin_slug ): array {
        $upgrade = isset( $patch['upgrade_metadata'] ) ? $patch['upgrade_metadata'] : array();
        $package_name = isset( $upgrade['package_name'] ) ? $upgrade['package_name'] : '';
        $new_version  = isset( $upgrade['new_version'] ) ? $upgrade['new_version'] : '';

        if ( empty( $package_name ) || empty( $new_version ) ) {
            return array(
                'status'        => 'failed',
                'error'         => 'composer_update: missing package_name or new_version',
                'applied_files' => array(),
            );
        }

        $plugin_dir  = WP_PLUGIN_DIR . '/' . $plugin_slug;
        $composer_json = $plugin_dir . '/composer.json';

        if ( ! file_exists( $composer_json ) ) {
            return array(
                'status'        => 'failed',
                'error'         => 'composer_update: composer.json not found in plugin directory',
                'applied_files' => array(),
            );
        }

        $vendor_snapshot = $this->create_vendor_backup( $plugin_dir );
        if ( ! $vendor_snapshot ) {
            return array(
                'status'        => 'failed',
                'error'         => 'composer_update: failed to create vendor snapshot',
                'applied_files' => array(),
            );
        }

        $this->rollback->store_package_archive( $plugin_slug, 'vendor', $vendor_snapshot );

        $composer_binary = $this->find_composer_binary();
        if ( ! $composer_binary ) {
            $this->restore_package_archive( $plugin_slug, 'vendor', $plugin_dir . '/vendor' );
            return array(
                'status'        => 'failed',
                'error'         => 'composer_update: composer binary not found',
                'applied_files' => array(),
            );
        }

        $cmd = escapeshellcmd( $composer_binary )
             . ' update ' . escapeshellarg( $package_name . ':' . $new_version )
             . ' --no-interaction --quiet --working-dir=' . escapeshellarg( $plugin_dir )
             . ' 2>&1';

        exec( $cmd, $output_lines, $exit_code );
        $output = implode( "\n", $output_lines );

        if ( $exit_code !== 0 ) {
            $this->restore_package_archive( $plugin_slug, 'vendor', $plugin_dir . '/vendor' );
            return array(
                'status'        => 'failed',
                'error'         => 'composer_update failed (exit ' . $exit_code . '): ' . $output,
                'applied_files' => array(),
            );
        }

        $applied_files = array(
            array(
                'path'             => 'vendor/',
                'remediation_type' => 'composer_update',
                'pre_patch_hash'   => wpids_file_sha256( $vendor_snapshot ),
                'post_patch_hash'  => wpids_file_sha256( $plugin_dir . '/vendor' ),
            ),
        );

        return array(
            'status'        => 'applied',
            'error'         => '',
            'applied_files' => $applied_files,
            'backup_zip'    => $vendor_snapshot,
        );
    }

    public function resolve_package_path( string $plugin_slug, string $package_name ): string {
        $parts = explode( '/', $package_name, 2 );
        if ( count( $parts ) < 2 ) {
            return '';
        }
        return 'vendor/' . $parts[0] . '/' . $parts[1];
    }

    private function download_archive( string $dist_url, string $plugin_slug, string $package_name ): string {
        $context = stream_context_create( array(
            'http' => array(
                'method'  => 'GET',
                'timeout' => 60,
                'header'  => "User-Agent: WPIDS-Patcher/1.0\r\n",
            ),
        ) );
        $response = @file_get_contents( $dist_url, false, $context );
        if ( $response === false ) {
            return new WP_Error( 'download_failed', 'Failed to download archive from ' . $dist_url );
        }
        $backup_dir = WP_CONTENT_DIR . '/wpids-downloads/';
        if ( ! is_dir( $backup_dir ) ) {
            wp_mkdir_p( $backup_dir );
        }
        $filename = $plugin_slug . '_' . preg_replace( '/[^a-z0-9_-]/i', '_', $package_name ) . '_' . uniqid() . '.tar.gz';
        $path = $backup_dir . $filename;
        file_put_contents( $path, $response );
        return $path;
    }

    private function verify_shasum( string $path, string $expected ): bool {
        $actual = hash_file( 'sha256', $path );
        return hash_equals( $expected, $actual );
    }

    private function extract_archive( string $archive_path ): string {
        $tmpDir = sys_get_temp_dir() . '/wpids_archive_' . uniqid();
        if ( ! mkdir( $tmpDir, 0755, true ) && ! is_dir( $tmpDir ) ) {
            return new WP_Error( 'mkdir_failed', 'Failed to create extraction directory' );
        }
        $cmd = 'tar -xzf ' . escapeshellarg( $archive_path ) . ' -C ' . escapeshellarg( $tmpDir ) . ' 2>&1';
        exec( $cmd, $output_lines, $exit_code );
        if ( $exit_code !== 0 ) {
            wpids_cleanup_dir( $tmpDir );
            return new WP_Error( 'extract_failed', 'tar extraction failed: ' . implode( "\n", $output_lines ) );
        }
        $top = scandir( $tmpDir );
        if ( $top && count( $top ) === 3 && in_array( '.', $top, true ) && in_array( '..', $top, true ) ) {
            foreach ( $top as $entry ) {
                if ( $entry !== '.' && $entry !== '..' ) {
                    return $tmpDir . '/' . $entry;
                }
            }
        }
        return $tmpDir;
    }

    private function copy_extracted_subtree( string $source_dir, string $target_dir ): bool {
        if ( ! is_dir( $target_dir ) ) {
            wp_mkdir_p( $target_dir );
        }
        $items = scandir( $source_dir );
        if ( $items === false ) {
            return false;
        }
        foreach ( $items as $item ) {
            if ( $item === '.' || $item === '..' ) {
                continue;
            }
            $src  = $source_dir . '/' . $item;
            $dest = $target_dir . '/' . $item;
            if ( is_dir( $src ) ) {
                if ( ! $this->copy_extracted_subtree( $src, $dest ) ) {
                    return false;
                }
            } else {
                if ( ! copy( $src, $dest ) ) {
                    return false;
                }
            }
        }
        return true;
    }

    private function create_subtree_backup( string $plugin_dir, string $package_path, string $plugin_slug, string $package_name ): string {
        $backup_dir = WP_CONTENT_DIR . '/' . self::BACKUP_DIR;
        if ( ! is_dir( $backup_dir ) ) {
            wp_mkdir_p( $backup_dir );
        }
        $filename = $plugin_slug . '_' . preg_replace( '/[^a-z0-9_-]/i', '_', $package_name ) . '_' . date( 'YmdHis' ) . uniqid() . '.zip';
        $zip_path = $backup_dir . $filename;

        if ( ! class_exists( 'ZipArchive' ) ) {
            return '';
        }

        $zip = new ZipArchive();
        if ( $zip->open( $zip_path, ZipArchive::CREATE ) !== true ) {
            return '';
        }

        $full_path = rtrim( $plugin_dir . '/' . $package_path, '/' );
        $base_name = basename( $full_path );

        if ( ! is_dir( $full_path ) ) {
            $zip->close();
            @unlink( $zip_path );
            return '';
        }

        $this->add_dir_to_zip( $zip, $full_path, $base_name );
        $zip->close();

        return $zip_path;
    }

    private function restore_package_archive( string $plugin_slug, string $package_name, string $target_dir ): bool {
        $archive_path = $this->rollback->get_package_archive( $plugin_slug, $package_name );
        if ( ! $archive_path || ! file_exists( $archive_path ) ) {
            return false;
        }

        if ( ! class_exists( 'ZipArchive' ) ) {
            return false;
        }

        $zip = new ZipArchive();
        if ( $zip->open( $archive_path ) !== true ) {
            return false;
        }

        if ( is_dir( $target_dir ) ) {
            $this->delete_dir( $target_dir );
        }

        wp_mkdir_p( $target_dir );
        $zip->extractTo( $target_dir );
        $zip->close();

        return true;
    }

    private function delete_dir( string $dir ): void {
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
                $this->delete_dir( $path );
            } else {
                @unlink( $path );
            }
        }
        @rmdir( $dir );
    }

    private function create_vendor_backup( string $plugin_dir ): string {
        $backup_dir = WP_CONTENT_DIR . '/wpids-package-backups/';
        if ( ! is_dir( $backup_dir ) ) {
            wp_mkdir_p( $backup_dir );
        }
        $filename = basename( $plugin_dir ) . '_vendor_' . date( 'YmdHis' ) . uniqid() . '.zip';
        $zip_path = $backup_dir . $filename;

        if ( ! class_exists( 'ZipArchive' ) ) {
            return '';
        }

        $zip = new ZipArchive();
        if ( $zip->open( $zip_path, ZipArchive::CREATE ) !== true ) {
            return '';
        }

        $this->add_dir_to_zip( $zip, $plugin_dir . '/vendor', 'vendor' );
        $zip->close();

        return $zip_path;
    }

    private function add_dir_to_zip( ZipArchive $zip, string $dir, string $relative ): void {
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
                $this->add_dir_to_zip( $zip, $path, $rpath );
            } else {
                $zip->addFile( $path, $rpath );
            }
        }
    }

    private function find_composer_binary(): ?string {
        $php_dir = dirname( PHP_BINARY );
        $candidates = array(
            $php_dir . '/composer',
            $php_dir . '/composer.phar',
            'composer',
            'composer.phar',
        );
        foreach ( $candidates as $binary ) {
            $escaped = escapeshellcmd( $binary );
            exec( $escaped . ' --version 2>&1', $output, $exit_code );
            if ( $exit_code === 0 && ! empty( $output ) ) {
                return $binary;
            }
        }
        return null;
    }

    private function refresh_autoload_files( string $plugin_dir, string $package_path ): void {
        $autoload_files = array(
            'vendor/composer/autoload_psr4.php',
            'vendor/composer/autoload_classmap.php',
            'vendor/composer/autoload_static.php',
        );

        foreach ( $autoload_files as $af ) {
            $af_path = $plugin_dir . '/' . $af;
            if ( ! file_exists( $af_path ) ) {
                continue;
            }
            $content = file_get_contents( $af_path );
            if ( $content === false ) {
                continue;
            }
            $checksum_regex = '/[\'"]([a-f0-9]{64})[\'"]/';
            $content = preg_replace( $checksum_regex, '""', $content, -1, $count );
            if ( $count > 0 ) {
                file_put_contents( $af_path, $content );
            }
        }
    }
}
