<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Patcher {

    private $manifest;
    private $cve_client;
    private $rollback;
    private $health_check;
    private $zip_backup;
    private $log;

    public function __construct() {
        $this->manifest     = new WPIDS_Manifest();
        $this->cve_client   = new WPIDS_CVE_Client();
        $this->rollback     = new WPIDS_Rollback();
        $this->health_check = new WPIDS_Health_Check();
        $this->zip_backup   = new WPIDS_ZipBackup();
    }

    public function run() {
        $this->load_log();

        $this->zip_backup->create_backup();

        $packages = $this->manifest->get_packages();
        if ( empty( $packages ) ) {
            $this->save_log();
            return;
        }

        $patches = $this->cve_client->fetch_patches( $packages );
        if ( is_wp_error( $patches ) ) {
            $this->log_error( 'api_error', $patches->get_error_message() );
            $this->save_log();
            return;
        }

        foreach ( $patches as $patch ) {
            $result = $this->apply_single_patch( $patch );
            $this->log[] = $result;

            if ( $result['status'] === 'zip_restored' ) {
                $this->zip_backup->restore_backup();
                $this->log[] = array(
                    'patch_id'  => 'system',
                    'cve_id'    => '',
                    'library'   => '',
                    'plugin'    => '',
                    'timestamp' => time(),
                    'status'    => 'aborted',
                    'error'     => 'Individual rollback failed — full plugins directory restored from ZIP backup, patching aborted',
                );
                $this->save_log();
                return;
            }

            do_action(
                'wpids_patch_applied',
                $result['patch_id'],
                dirname( $result['plugin'] ),
                $result
            );
        }

        $this->rollback->purge_expired();
        $this->save_log();
    }

    public function apply_single_patch( $patch ) {
        $patch_id  = isset( $patch['patch_id'] ) ? $patch['patch_id'] : '';
        $cve_id    = isset( $patch['cve_id'] ) ? $patch['cve_id'] : '';
        $library   = isset( $patch['library'] ) ? $patch['library'] : '';
        $plugin    = isset( $patch['plugin'] ) ? $patch['plugin'] : '';
        $files     = isset( $patch['files'] ) ? $patch['files'] : array();
        $plugin_slug = dirname( $plugin );

        $status = 'applied';
        $error  = '';

        foreach ( $files as $file ) {
            $path    = isset( $file['path'] ) ? $file['path'] : '';
            $content = isset( $file['content'] ) ? $file['content'] : '';

            if ( empty( $path ) || empty( $content ) ) {
                continue;
            }

            $target_path = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $path;
            $decoded = base64_decode( $content, true );
            if ( $decoded === false ) {
                $status = 'failed';
                $error  = sprintf( 'Failed to decode patch content for %s', $path );
                break;
            }

            $existing_content = file_exists( $target_path )
                ? file_get_contents( $target_path )
                : '';

            $this->rollback->store_pre_patch(
                $plugin_slug,
                $path,
                $patch_id,
                $existing_content
            );

            $dir = dirname( $target_path );
            if ( ! is_dir( $dir ) ) {
                wp_mkdir_p( $dir );
            }

            $result = file_put_contents( $target_path, $decoded );
            if ( $result === false ) {
                $status = 'failed';
                $error  = sprintf( 'Failed to write patch file %s', $path );
                break;
            }
        }

        if ( $status !== 'failed' ) {
            $health = $this->health_check->run();
            if ( ! $health['passed'] ) {
                $all_restored = true;
                foreach ( $files as $file ) {
                    $path     = isset( $file['path'] ) ? $file['path'] : '';
                    $restored = $this->rollback->restore( $plugin_slug, $path, $patch_id );
                    if ( ! $restored ) {
                        $all_restored = false;
                    }
                }

                if ( $all_restored ) {
                    $status = 'rolled_back';
                    $error  = 'Health check failed after patching';
                } else {
                    $status = 'zip_restored';
                    $error  = 'Individual rollback failed — full ZIP restore triggered';
                }
            }
        }

        return array(
            'patch_id'  => $patch_id,
            'cve_id'    => $cve_id,
            'library'   => $library,
            'plugin'    => $plugin,
            'timestamp' => time(),
            'status'    => $status,
            'error'     => $error,
        );
    }

    public function apply_stored_patch( $patch_id ) {
        $available = get_option( 'wpids_available_patches', array() );
        if ( empty( $available ) ) {
            return array(
                'patch_id'  => $patch_id,
                'cve_id'    => '',
                'library'   => '',
                'plugin'    => '',
                'timestamp' => time(),
                'status'    => 'failed',
                'error'     => 'No available patches found. Run discovery first.',
            );
        }

        $patch = null;
        foreach ( $available as $p ) {
            if ( isset( $p['patch_id'] ) && $p['patch_id'] === $patch_id ) {
                $patch = $p;
                break;
            }
        }

        if ( $patch === null ) {
            return array(
                'patch_id'  => $patch_id,
                'cve_id'    => '',
                'library'   => '',
                'plugin'    => '',
                'timestamp' => time(),
                'status'    => 'failed',
                'error'     => sprintf( 'Patch %s not found in available patches', $patch_id ),
            );
        }

        $this->zip_backup->create_backup();
        $result = $this->apply_single_patch( $patch );

        if ( $result['status'] === 'zip_restored' ) {
            $this->zip_backup->restore_backup();
        }

        $this->rollback->purge_expired();

        return $result;
    }

    private function load_log() {
        $this->log = get_option( 'wpids_patch_log', array() );
        if ( ! is_array( $this->log ) ) {
            $this->log = array();
        }
    }

    private function save_log() {
        update_option( 'wpids_last_run', time() );
        update_option( 'wpids_patch_log', $this->log );
    }

    private function log_error( $type, $message ) {
        $this->log[] = array(
            'patch_id'  => 'error',
            'cve_id'    => '',
            'library'   => '',
            'plugin'    => '',
            'timestamp' => time(),
            'status'    => 'error',
            'error'     => $type . ': ' . $message,
        );
    }
}
