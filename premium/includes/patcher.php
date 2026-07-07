<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Patcher {

    private $manifest;
    private $cve_client;
    private $rollback;
    private $health_check;
    private $zip_backup;
    private $package_patcher;
    private $log;
    private $is_trial;

    public function __construct( $is_trial = false, $package_patcher = null, $api_url = null ) {
        $this->manifest     = new WPIDS_Manifest();
        $this->cve_client   = new WPIDS_CVE_Client( $api_url );
        $this->rollback     = new WPIDS_Rollback();
        $this->health_check = new WPIDS_Health_Check();
        $this->zip_backup   = new WPIDS_ZipBackup();
        $this->package_patcher = $package_patcher;
        $this->is_trial     = (bool) $is_trial;
    }

    private function get_package_patcher() {
        if ( $this->package_patcher === null ) {
            require_once __DIR__ . '/package-patcher.php';
            $this->package_patcher = new WPIDS_Package_Patcher();
        }
        return $this->package_patcher;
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

        $applied_cache_raw = get_option( 'wpids_applied_patches', array() );
        if ( ! is_array( $applied_cache_raw ) ) {
            $applied_cache_raw = array();
        }
        $applied_cache = array_flip( $applied_cache_raw );

        foreach ( $patches as $patch ) {
            $plugin_slug = dirname( isset( $patch['plugin'] ) ? $patch['plugin'] : '' );
            $patch_id    = isset( $patch['patch_id'] ) ? $patch['patch_id'] : '';

            if ( ! empty( $plugin_slug ) && ! empty( $patch_id ) ) {
                $cache_key = $plugin_slug . ':' . $patch_id;
                if ( isset( $applied_cache[ $cache_key ] ) ) {
                    continue;
                }
            }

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

            if ( $result['status'] === 'applied' && ! empty( $patch_id ) && ! empty( $plugin_slug ) ) {
                $applied_cache[ $plugin_slug . ':' . $patch_id ] = true;
            } elseif ( ( $result['status'] === 'rolled_back' || $result['status'] === 'manually_rolled_back' ) && ! empty( $patch_id ) && ! empty( $plugin_slug ) ) {
                unset( $applied_cache[ $plugin_slug . ':' . $patch_id ] );
            }

            $this->report_outcome( $patch, $result );

            do_action(
                'wpids_patch_applied',
                $result['patch_id'],
                dirname( $result['plugin'] ),
                $result
            );
        }

        update_option( 'wpids_applied_patches', array_keys( $applied_cache ) );

        $this->rollback->purge_expired();
        $this->rollback->purge_package_archives();
        $this->rollback->commit();
        $this->save_log();
    }

    public function apply_single_patch( $patch ) {
        $patch_id    = isset( $patch['patch_id'] ) ? $patch['patch_id'] : '';
        $cve_id      = isset( $patch['cve_id'] ) ? $patch['cve_id'] : '';
        $library     = isset( $patch['library'] ) ? $patch['library'] : '';
        $plugin      = isset( $patch['plugin'] ) ? $patch['plugin'] : '';
        $files       = isset( $patch['files'] ) ? $patch['files'] : array();
        $plugin_slug = dirname( $plugin );
        $remediation_type = isset( $patch['remediation_type'] ) ? $patch['remediation_type'] : 'file_patch';

        $status                   = 'applied';
        $error                    = '';
        $applied_files            = array();

        if ( empty( $patch_id ) ) {
            return array(
                'patch_id'   => $patch_id,
                'cve_id'     => $cve_id,
                'library'    => $library,
                'plugin'     => $plugin,
                'timestamp'  => time(),
                'status'     => 'failed',
                'error'      => 'Missing patch_id',
                'is_trial'   => $this->is_trial,
            );
        }

        if ( $remediation_type === 'vendor_replace_archive' ) {
            $result = $this->get_package_patcher()->apply_vendor_replace_archive( $patch, $plugin_slug );
            $status = $result['status'];
            $error  = $result['error'];

            if ( $status === 'applied' && ! empty( $result['applied_files'] ) ) {
                $applied_files = $result['applied_files'];
            }
        } elseif ( $remediation_type === 'composer_update' ) {
            $result = $this->get_package_patcher()->apply_composer_update( $patch, $plugin_slug );
            $status = $result['status'];
            $error  = $result['error'];

            if ( $status === 'applied' && ! empty( $result['applied_files'] ) ) {
                $applied_files = $result['applied_files'];
            }
        } elseif ( in_array( $remediation_type, array( 'file_patch', 'file_replace' ), true ) ) {
            if ( empty( $files ) ) {
                return array(
                    'patch_id'   => $patch_id,
                    'cve_id'     => $cve_id,
                    'library'    => $library,
                    'plugin'     => $plugin,
                    'timestamp'  => time(),
                    'status'     => 'failed',
                    'error'      => 'Empty patch',
                    'is_trial'   => $this->is_trial,
                );
            }
            $file_result   = $this->apply_file_patch( $patch, $plugin_slug, $files, $applied_files );
            $status        = isset( $file_result['status'] ) ? $file_result['status'] : 'applied';
            $error         = isset( $file_result['error'] ) ? $file_result['error'] : '';
        } else {
            return array(
                'patch_id'   => $patch_id,
                'cve_id'     => $cve_id,
                'library'    => $library,
                'plugin'     => $plugin,
                'timestamp'  => time(),
                'status'     => 'failed',
                'error'      => 'Unknown remediation_type: ' . $remediation_type,
                'is_trial'   => $this->is_trial,
            );
        }

        if ( $status === 'applied' && ! empty( $applied_files ) ) {
            $health = $this->health_check->run( $patch );
            if ( ! $health['passed'] ) {
                $all_restored = true;
                foreach ( $applied_files as $af ) {
                    $path = isset( $af['path'] ) ? $af['path'] : '';
                    if ( empty( $path ) ) {
                        continue;
                    }
                    if ( isset( $af['remediation_type'] ) && $af['remediation_type'] === 'vendor_replace_archive' ) {
                        $package_name = isset( $patch['upgrade_metadata']['package_name'] ) ? $patch['upgrade_metadata']['package_name'] : '';
                        if ( ! empty( $package_name ) ) {
                            $restored = $this->get_package_patcher()->restore_package_archive( $plugin_slug, $package_name, WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $path );
                            if ( ! $restored ) {
                                $all_restored = false;
                            }
                        } else {
                            $all_restored = false;
                        }
                    } else {
                        $restored = $this->rollback->restore( $plugin_slug, $path, $patch_id );
                        if ( ! $restored ) {
                            $all_restored = false;
                        }
                    }
                }

                if ( $all_restored ) {
                    $status = 'rolled_back';
                    $error  = 'Health check failed after patching: ' . ( $health['failure_reason'] ?? '' );
                } else {
                    $status = 'zip_restored';
                    $error  = 'Individual rollback failed — full ZIP restore triggered';
                }
            } else {
                $error = '';
            }
        }

        if ( $status === 'failed' && ! empty( $applied_files ) ) {
            foreach ( $applied_files as $af ) {
                $path = isset( $af['path'] ) ? $af['path'] : '';
                if ( empty( $path ) ) {
                    continue;
                }
                if ( isset( $af['remediation_type'] ) && $af['remediation_type'] === 'vendor_replace_archive' ) {
                    $package_name = isset( $patch['upgrade_metadata']['package_name'] ) ? $patch['upgrade_metadata']['package_name'] : '';
                    if ( ! empty( $package_name ) ) {
                        $this->get_package_patcher()->restore_package_archive( $plugin_slug, $package_name, WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $path );
                    }
                } else {
                    $this->rollback->restore( $plugin_slug, $path, $patch_id );
                }
            }
        }

        return array(
            'patch_id'   => $patch_id,
            'cve_id'     => $cve_id,
            'library'    => $library,
            'plugin'     => $plugin,
            'timestamp'  => time(),
            'status'     => $status,
            'error'      => $error,
            'is_trial'   => $this->is_trial,
        );
    }

    private function apply_file_patch( $patch, $plugin_slug, $files, &$applied_files ) {
        $status        = 'applied';
        $error         = '';
        $patch_id      = isset( $patch['patch_id'] ) ? $patch['patch_id'] : '';

        foreach ( $files as $file ) {
            $path      = isset( $file['path'] ) ? $file['path'] : '';
            $file_type = isset( $file['type'] ) ? $file['type'] : 'replace';

            if ( empty( $path ) ) {
                continue;
            }

            $target_path = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $path;

            if ( ! file_exists( $target_path ) ) {
                continue;
            }

            $existing_content = file_get_contents( $target_path );
            if ( $existing_content === false ) {
                $status = 'failed';
                $error  = sprintf( 'Failed to read target file: %s', $path );
                break;
            }

            $lint = self::lint_php_file( $target_path );
            if ( ! $lint['passed'] ) {
                $status = 'failed';
                $error  = sprintf( 'Pre-patch lint failed for %s: %s', $path, $lint['output'] );
                break;
            }

            $this->rollback->store_pre_patch(
                $plugin_slug,
                $path,
                $patch_id,
                $existing_content
            );

            $new_content = $existing_content;

            try {
                if ( $file_type === 'patch' && ! empty( $file['diff'] ) ) {
                    $new_content = wpids_apply_unified_diff( $existing_content, $file['diff'], $path );
                } elseif ( $file_type === 'replace' && isset( $file['content'] ) ) {
                    $decoded = base64_decode( $file['content'], true );
                    if ( $decoded === false ) {
                        throw new RuntimeException( 'Failed to decode base64 content for ' . $path );
                    }
                    $new_content = $decoded;
                } else {
                    throw new RuntimeException( 'Invalid file entry in patch (missing diff/content for ' . $path . ')' );
                }
            } catch ( Exception $e ) {
                $status = 'failed';
                $error  = sprintf( 'Patch apply failed for %s: %s', $path, $e->getMessage() );
                break;
            }

            if ( isset( $file['expected_hash'] ) ) {
                $actual_hash = wpids_content_sha256( $new_content );
                if ( $actual_hash !== $file['expected_hash'] ) {
                    $status = 'failed';
                    $error  = sprintf(
                        'Hash mismatch after patching %s (expected %s, got %s)',
                        $path,
                        $file['expected_hash'],
                        $actual_hash
                    );
                    break;
                }
            }

            $dir = dirname( $target_path );
            if ( ! is_dir( $dir ) ) {
                wp_mkdir_p( $dir );
            }

            $result = file_put_contents( $target_path, $new_content );
            if ( $result === false ) {
                $status = 'failed';
                $error  = sprintf( 'Failed to write patched file %s', $path );
                break;
            }

            $postLint = self::lint_php_file( $target_path );
            if ( ! $postLint['passed'] ) {
                $status = 'failed';
                $error  = sprintf( 'Post-patch lint failed for %s: %s', $path, $postLint['output'] );
                break;
            }

            $applied_files[] = array(
                'path'             => $path,
                'remediation_type' => $file_type,
                'pre_patch_hash'   => wpids_content_sha256( $existing_content ),
                'post_patch_hash'  => wpids_content_sha256( $new_content ),
            );
        }

        return array( 'status' => $status, 'error' => $error );
    }

    public function apply_stored_patch( $patch_id, $is_trial = false ) {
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
                'is_trial'  => $is_trial,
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
                'is_trial'  => $is_trial,
            );
        }

        $this->is_trial = $is_trial;
        $this->zip_backup->create_backup();
        $result = $this->apply_single_patch( $patch );

        if ( $result['status'] === 'zip_restored' ) {
            $this->zip_backup->restore_backup();
        }

        $this->rollback->purge_expired();
        $this->rollback->purge_package_archives();

        return $result;
    }

    private static function lint_php_file( $filePath ) {
        if ( ! file_exists( $filePath ) ) {
            return array( 'passed' => false, 'output' => 'File not found: ' . $filePath, 'exit_code' => -1 );
        }

        $phpBinary = PHP_BINARY;
        $cmd       = escapeshellcmd( $phpBinary ) . ' -l ' . escapeshellarg( $filePath ) . ' 2>&1';
        exec( $cmd, $outputLines, $exitCode );

        $output  = implode( "\n", $outputLines );
        $passed  = $exitCode === 0 && stripos( $output, 'Errors parsing' ) === false;

        return array(
            'passed'    => $passed,
            'output'    => $output,
            'exit_code' => $exitCode,
        );
    }

    private function report_outcome( $patch, $result ) {
        if ( ! apply_filters( 'wpids_telemetry_enabled', true ) ) {
            return;
        }

        $api_url = apply_filters( 'wpids_telemetry_api_url', null );

        if ( ! $api_url ) {
            return;
        }

        $outcome_endpoint = rtrim( $api_url, '/' ) . '/patch-outcomes';

        $body = array(
            'patch_id'      => $result['patch_id'],
            'outcome'       => $result['status'],
            'plugin_slug'   => dirname( $result['plugin'] ),
            'plugin_version'=> apply_filters( 'wpids_current_plugin_version', '' ),
            'wp_version'    => get_bloginfo( 'version' ),
            'php_version'   => PHP_VERSION,
            'site_env_hash' => wpids_hash( home_url() ),
            'failure_reason'=> $result['error'] ?: null,
            'was_trial'     => $this->is_trial,
            'http_check_ms' => 0,
        );

        wp_remote_post( $outcome_endpoint, array(
            'headers'   => array( 'Content-Type' => 'application/json' ),
            'body'      => wp_json_encode( $body ),
            'timeout'   => 15,
            'blocking'  => false,
        ) );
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
