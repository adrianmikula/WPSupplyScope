<?php
/**
 * Plugin Name: CodeMedic SupplyScope
 * Plugin URI:  https://wordpress.org/plugins/codemedic-supplyscope/
 * Description: Scans WordPress plugins for vulnerable Composer dependencies and reports CVEs before they become breaches.
 * Version:     1.0.0
 * Author:      Adrian M
 * License:     GPL v2 or later
 * Text Domain: codemedic-supplyscope
 * Domain Path: /languages
 */

if ( ! defined( 'ABSPATH' ) ) exit;

define( 'CMSS_PLUGIN_FILE', __FILE__ );
define( 'CMSS_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'CMSS_SHARED_DIR', CMSS_PLUGIN_DIR . 'shared/' );
define( 'CMSS_VERSION', '1.0.0' );

require_once CMSS_SHARED_DIR . 'file-hash.php';
require_once CMSS_SHARED_DIR . 'wp-compat.php';
require_once CMSS_SHARED_DIR . 'http.php';
require_once CMSS_SHARED_DIR . 'signature-verification.php';

require_once CMSS_PLUGIN_DIR . 'includes/ratings-client.php';
require_once CMSS_PLUGIN_DIR . 'includes/plugin-install-ratings.php';
require_once CMSS_PLUGIN_DIR . 'admin/ui.php';

/**
 * @since 1.0.0
 */
function cmss_init() {
    new CMSS_Admin();
    $install_ratings = new CMSS_Plugin_Install_Ratings();
    $install_ratings->register_hooks();
}
add_action( 'init', 'cmss_init' );

/**
 * Cron: discover available patches but do NOT apply them.
 * The user applies patches manually from the admin UI.
 */
/**
 * @since 1.0.0
 */
function cmss_activation() {
    if ( ! wp_next_scheduled( 'cmss_hourly_discovery' ) ) {
        wp_schedule_event( time(), 'hourly', 'cmss_hourly_discovery' );
    }
}
register_activation_hook( CMSS_PLUGIN_FILE, 'cmss_activation' );

/**
 * @since 1.0.0
 */
function cmss_deactivation() {
    $timestamp = wp_next_scheduled( 'cmss_hourly_discovery' );
    if ( $timestamp ) {
        wp_unschedule_event( $timestamp, 'cmss_hourly_discovery' );
    }
}
register_deactivation_hook( CMSS_PLUGIN_FILE, 'cmss_deactivation' );

/**
 * @since 1.0.0
 */
function cmss_default_view() {
    return 'technical';
}

/**
 * @since 1.0.0
 */
function cmss_set_scan_status( $status, $step = null, $current = null, $total = null ) {
    $data = array(
        'status'   => $status,
        'step'     => $step,
        'current'  => $current,
        'total'    => $total,
        'message'  => '',
    );

    if ( $step ) {
        if ( $current !== null && $total !== null ) {
            $data['message'] = sprintf( '%s (%d/%d)', $step, $current, $total );
        } else {
            $data['message'] = $step;
        }
    }

    set_transient( 'cmss_scan_status', $data, 60 );
}

/**
 * @since 1.0.0
 */
function cmss_do_discovery() {
    require_once CMSS_PLUGIN_DIR . 'includes/manifest.php';
    require_once CMSS_PLUGIN_DIR . 'includes/cve-client.php';
    require_once CMSS_PLUGIN_DIR . 'includes/impact-classifier.php';
    require_once CMSS_PLUGIN_DIR . 'includes/js-scanner.php';
    require_once CMSS_PLUGIN_DIR . 'includes/ast-scanner.php';
    require_once CMSS_PLUGIN_DIR . 'includes/patch-velocity.php';
    require_once CMSS_PLUGIN_DIR . 'includes/ratings-client.php';

    $start       = microtime( true );
    $start_mem   = memory_get_usage( true );
    $manifest    = new CMSS_Manifest();
    $cve_client  = new CMSS_CVE_Client();
    $classifier  = new CMSS_Impact_Classifier();

    cmss_set_scan_status( 'running', 'Building plugin manifest', null, null );

    $log_entry = array(
        'timestamp'          => time(),
        'duration'           => 0,
        'step_timing'        => array(),
        'memory_peak'        => 0,
        'env'                => array(),
        'plugins'            => array(),
        'packages'           => array(),
        'packages_by_plugin' => array(),
        'osv_queries'        => 0,
        'osv_results'        => 0,
        'osv_request'        => '',
        'osv_response'       => '',
        'classification'     => array(),
        'vulnerabilities'    => 0,
        'source_findings'    => 0,
        'source_scan_detail' => array(),
        'errors'             => array(),
    );

    $log_entry['env']['php_version']    = PHP_VERSION;
    $log_entry['env']['wp_version']     = function_exists( 'get_bloginfo' ) ? get_bloginfo( 'version' ) : 'unknown';
    $log_entry['env']['memory_limit']   = ini_get( 'memory_limit' );
    $log_entry['env']['max_exec_time']  = ini_get( 'max_execution_time' );
    $log_entry['env']['plugins_loaded'] = count( cmss_get_active_plugins() );

    $t0 = microtime( true );
    $plugins = cmss_get_active_plugins();
    foreach ( $plugins as $p ) {
        $log_entry['plugins'][ $p['file'] ] = array(
            'name'            => $p['name'],
            'status'          => 'green',
            'errors'          => array(),
            'vulnerabilities' => 0,
            'has_composer'    => false,
            'composer_file'   => '',
        );
    }

    $packages = $manifest->get_packages();
    $log_entry['step_timing']['get_plugins_and_manifest'] = round( microtime( true ) - $t0, 4 );

    if ( empty( $packages ) ) {
        cmss_set_scan_status( 'complete', 'Scan complete (no dependencies found)' );
        $log_entry['errors'][] = 'No Composer dependencies found in any active plugin.';
        $log_entry['step_timing']['total'] = round( microtime( true ) - $start, 4 );
        $log_entry['duration']             = microtime( true ) - $start;
        $log_entry['memory_peak']          = memory_get_peak_usage( true );
        cmss_save_scan_log( $log_entry );
        return new WP_Error( 'no_packages', __( 'No Composer dependencies found in any active plugin.', 'codemedic-supplyscope' ) );
    }

    $packages_by_plugin = array();
    foreach ( $packages as $pkg ) {
        $plugin = $pkg['plugin'];
        $packages_by_plugin[ $plugin ][] = $pkg;
        $log_entry['packages'][] = $pkg['name'] . '@' . $pkg['version'] . ' (' . $plugin . ')';
        if ( isset( $log_entry['plugins'][ $plugin ] ) ) {
            $log_entry['plugins'][ $plugin ]['has_composer']  = true;
            $log_entry['plugins'][ $plugin ]['composer_file'] = isset( $pkg['source_file'] ) ? $pkg['source_file'] : 'vendor/composer/installed.json';
        }
    }
    $log_entry['packages_by_plugin'] = $packages_by_plugin;

    foreach ( $log_entry['plugins'] as $file => &$pl ) {
        $has_pkg = false;
        foreach ( $packages as $pkg ) {
            if ( $pkg['plugin'] === $file ) {
                $has_pkg = true;
                break;
            }
        }
        $pl['has_composer'] = $has_pkg;
    }
    unset( $pl );

    $t1 = microtime( true );
    $patches = $cve_client->fetch_patches( $packages );
    cmss_set_scan_status( 'running', 'Fetching CVE data' );
    $log_entry['step_timing']['osv_query'] = round( microtime( true ) - $t1, 4 );

    $log_entry['osv_queries'] = count( $packages );

    $osv_queries_body = array();
    foreach ( $packages as $pkg ) {
        $osv_queries_body[] = array(
            'package' => array( 'name' => $pkg['name'], 'ecosystem' => 'Packagist' ),
            'version' => isset( $pkg['version'] ) ? preg_replace( '/^(\d+\.\d+\.\d+).*$/', '$1', $pkg['version'] ) : null,
        );
    }
    $log_entry['osv_request'] = wp_json_encode( array( 'queries' => $osv_queries_body ) );

    if ( is_wp_error( $patches ) ) {
        cmss_set_scan_status( 'complete', 'Scan complete (CVE lookup failed)' );
        $log_entry['errors'][] = 'OSV.dev error: ' . $patches->get_error_message();
        foreach ( $log_entry['plugins'] as &$pl ) {
            $pl['status'] = 'yellow';
        }
        unset( $pl );
        $log_entry['step_timing']['total'] = round( microtime( true ) - $start, 4 );
        $log_entry['duration']             = microtime( true ) - $start;
        $log_entry['memory_peak']          = memory_get_peak_usage( true );
        cmss_save_scan_log( $log_entry );
        return $patches;
    }

    $log_entry['osv_results'] = count( $patches );

    $osv_response_by_package = array();
    foreach ( $patches as $patch ) {
        $lib = isset( $patch['library'] ) ? $patch['library'] : 'unknown';
        $cve = isset( $patch['cve_id'] ) ? $patch['cve_id'] : 'unknown';
        $sev = isset( $patch['severity'] ) ? $patch['severity'] : 'unknown';
        $osv_response_by_package[ $lib ][] = $cve . ' (' . $sev . ')';
    }

    $t2 = microtime( true );
    $classified = $classifier->classify_patches( $patches );
    $log_entry['step_timing']['classification'] = round( microtime( true ) - $t2, 4 );

    $classification_detail = array();
    foreach ( $classified as $patch ) {
        $cve     = isset( $patch['cve_id'] ) ? $patch['cve_id'] : 'unknown';
        $lib     = isset( $patch['library'] ) ? $patch['library'] : 'unknown';
        $plugin  = isset( $patch['plugin'] ) ? $patch['plugin'] : 'unknown';
        $pub     = isset( $patch['cve_published'] ) ? $patch['cve_published'] : '';
        $fix     = isset( $patch['fixed_version'] ) ? $patch['fixed_version'] : '';
        $sev     = isset( $patch['severity'] ) ? $patch['severity'] : 'unknown';
        $bi      = isset( $patch['business_impact'] ) ? $patch['business_impact'] : array();
        $cat     = isset( $bi['top_category'] ) ? $bi['top_category'] : 'unknown';
        $risk    = isset( $bi['risk'] ) ? $bi['risk'] : 'unknown';
        $classification_detail[] = $cve . ' | ' . $plugin . ' | pub=' . $pub . ' | fix=' . $fix . ' | sev=' . $sev . ' | cat=' . $cat . ' | risk=' . $risk;
    }
    $log_entry['classification'] = $classification_detail;

    cmss_set_scan_status( 'running', 'Classifying vulnerabilities' );

    $t3 = microtime( true );
    $source_findings = array();
    $total_plugins = count( $plugins );
    foreach ( $plugins as $idx => $plugin ) {
        cmss_set_scan_status( 'running', 'Scanning source code', $idx + 1, $total_plugins );
        $plugin_dir = $plugin['dir'];
        $plugin_slug = dirname( $plugin['file'] );
        if ( $plugin_slug === '.' || $plugin_slug === '' ) {
            $plugin_slug = basename( $plugin['file'], '.php' );
        }
        $findings = $classifier->classify_source_findings( $plugin_dir, $plugin_slug );
        $source_findings = array_merge( $source_findings, $findings );
        $log_entry['source_scan_detail'][ $plugin['file'] ] = array(
            'name'     => $plugin['name'],
            'dir'      => $plugin_dir,
            'findings' => array_slice( array_map( function( $f ) {
                return array(
                    'label' => isset( $f['label'] ) ? $f['label'] : '',
                    'file'  => isset( $f['file'] ) ? $f['file'] : '',
                    'risk'  => isset( $f['risk'] ) ? $f['risk'] : '',
                );
            }, $findings ), 0, 50 ),
        );
    }
    $log_entry['step_timing']['source_scan'] = round( microtime( true ) - $t3, 4 );

    $t_ast = microtime( true );
    $ast_scanner = new CMSS_AST_Scanner();
    $ast_findings = array();
    foreach ( $plugins as $idx => $plugin ) {
        cmss_set_scan_status( 'running', 'Scanning AST patterns', $idx + 1, $total_plugins );
        $plugin_dir = $plugin['dir'];
        $plugin_slug = dirname( $plugin['file'] );
        if ( $plugin_slug === '.' || $plugin_slug === '' ) {
            $plugin_slug = basename( $plugin['file'], '.php' );
        }
        $ast_results = $ast_scanner->scan_plugin( $plugin_dir, $plugin_slug );
        $ast_findings = array_merge( $ast_findings, $ast_results );
        $log_entry['ast_scan_detail'][ $plugin['file'] ] = array(
            'name'     => $plugin['name'],
            'dir'      => $plugin_dir,
            'findings' => array_slice( array_map( function( $f ) {
                return array(
                    'label'    => isset( $f['label'] ) ? $f['label'] : '',
                    'file'     => isset( $f['file'] ) ? $f['file'] : '',
                    'risk'     => isset( $f['risk'] ) ? $f['risk'] : '',
                    'line'     => isset( $f['line'] ) ? $f['line'] : 0,
                    'ast_cat'  => isset( $f['ast_category'] ) ? $f['ast_category'] : '',
                );
            }, $ast_results ), 0, 50 ),
        );
    }
    $log_entry['step_timing']['ast_scan'] = round( microtime( true ) - $t_ast, 4 );

    $velocity = new CMSS_Patch_Velocity();
    $velocity_eligible = 0;
    $velocity_skipped_reason = array();
    foreach ( $classified as $patch ) {
        $has_fixed = ! empty( $patch['fixed_version'] );
        $has_published = ! empty( $patch['cve_published'] );
        $plugin_slug = isset( $patch['plugin'] ) ? dirname( $patch['plugin'] ) : '';
        if ( $plugin_slug === '.' ) {
            $plugin_slug = isset( $patch['library'] ) ? $patch['library'] : '';
        }

        if ( $has_fixed && $has_published && $plugin_slug ) {
            $is_dep = isset( $patch['source'] ) && $patch['source'] === 'osv';

            if ( ! $is_dep ) {
                $velocity_eligible++;
            }

            $velocity->record_cve(
                $plugin_slug,
                isset( $patch['cve_id'] ) ? $patch['cve_id'] : '',
                $patch['cve_published'],
                $patch['fixed_version'],
                $patch['plugin'],
                $is_dep
            );
        } else {
            $reason = array();
            if ( ! $has_fixed ) {
                $reason[] = 'missing_fixed_version';
            }
            if ( ! $has_published ) {
                $reason[] = 'missing_cve_published';
            }
            if ( empty( $plugin_slug ) ) {
                $reason[] = 'empty_plugin_slug';
            }
            $reason_str = implode( '+', $reason );
            $velocity_skipped_reason[] = $reason_str;
            error_log( '[cmss-velocity] skipped ' . ( isset( $patch['cve_id'] ) ? $patch['cve_id'] : 'unknown' ) . ' reason=' . $reason_str . ' plugin=' . $plugin_slug );
        }
    }

    $active_plugin_slugs = array();
    foreach ( $plugins as $plugin ) {
        $active_plugin_slugs[] = dirname( $plugin['file'] );
    }
    $velocity->populate_from_plugin_slugs( $active_plugin_slugs );

    $log_entry['patch_velocity'] = array(
        'eligible'     => $velocity_eligible,
        'skipped'      => array_count_values( $velocity_skipped_reason ),
    );
    $t_velocity = microtime( true );
    $velocity_scores = $velocity->calculate_scores();
    $log_entry['step_timing']['patch_velocity'] = round( microtime( true ) - $t_velocity, 4 );
    $log_entry['patch_velocity']['plugins']      = count( $velocity_scores );
    $log_entry['patch_velocity']['cves_analyzed'] = array_sum( array_column( $velocity_scores, 'cves_analyzed' ) );

    cmss_set_scan_status( 'running', 'Calculating patch velocity' );
    $t4 = microtime( true );
    $js_scanner = new CMSS_JS_Scanner();
    $js_findings = array();
    foreach ( $plugins as $idx => $plugin ) {
        cmss_set_scan_status( 'running', 'Scanning JS libraries', $idx + 1, $total_plugins );
        $plugin_dir = $plugin['dir'];
        $plugin_slug = dirname( $plugin['file'] );
        if ( $plugin_slug === '.' || $plugin_slug === '' ) {
            $plugin_slug = basename( $plugin['file'], '.php' );
        }
        $js_findings = array_merge( $js_findings, $js_scanner->scan_plugin( $plugin_dir, $plugin_slug ) );
        $log_entry['js_scan_detail'][ $plugin['file'] ] = array(
            'name'     => $plugin['name'],
            'dir'      => $plugin_dir,
            'findings' => array_slice( array_map( function( $f ) {
                return array(
                    'label'   => isset( $f['label'] ) ? $f['label'] : '',
                    'library' => isset( $f['library'] ) ? $f['library'] : '',
                    'version' => isset( $f['version'] ) ? $f['version'] : '',
                    'cve'     => isset( $f['cve_id'] ) ? $f['cve_id'] : '',
                    'risk'    => isset( $f['risk'] ) ? $f['risk'] : '',
                );
            }, array_filter( $js_findings, function( $f ) use ( $plugin_slug ) {
                return isset( $f['plugin'] ) && $f['plugin'] === $plugin_slug;
            }) ), 0, 50 ),
            'libraries' => array(),
        );
        foreach ( $js_scanner->get_libraries() as $lib_key => $lib ) {
            if ( $lib['plugin'] === $plugin_slug ) {
                $log_entry['js_scan_detail'][ $plugin['file'] ]['libraries'][] = $lib['name'] . '@' . $lib['version'];
            }
        }
    }
    $log_entry['step_timing']['js_scan'] = round( microtime( true ) - $t4, 4 );

    $log_entry['vulnerabilities'] = count( $classified );
    $log_entry['source_findings'] = count( $source_findings );
    $log_entry['js_findings']     = $js_findings;
    $log_entry['js_libraries']    = $js_scanner->get_libraries();
    $log_entry['js_vulnerabilities'] = count( $js_findings );
    $log_entry['ast_findings']    = count( $ast_findings );

    update_option( 'cmss_available_patches', $classified );
    update_option( 'cmss_source_findings', $source_findings );
    update_option( 'cmss_js_findings', $js_findings );
    update_option( 'cmss_ast_findings', $ast_findings );
    update_option( 'cmss_last_run', time() );

    $count = count( $classified );
    $log_entry['step_timing']['total'] = round( microtime( true ) - $start, 4 );
    $log_entry['duration']             = microtime( true ) - $start;
    $log_entry['memory_peak']          = memory_get_peak_usage( true );
    cmss_save_scan_log( $log_entry );

    $ratings_client = new CMSS_Ratings_Client();
    $ratings_client->submit_scan_summaries(
        $plugins,
        $classified,
        $source_findings,
        $ast_findings,
        $js_findings
    );

    if ( $count === 0 ) {
        cmss_set_scan_status( 'complete', 'Scan complete. No vulnerabilities found.' );
        return new WP_Error(
            'no_vulnerabilities',
            __( 'Scan complete. No vulnerabilities found.', 'codemedic-supplyscope' )
        );
    }

    cmss_set_scan_status( 'complete', 'Scan complete' );
    return array(
        'patches_count' => $count,
        'source_count'  => count( $source_findings ),
        'ast_count'     => count( $ast_findings ),
    );
}
add_action( 'cmss_hourly_discovery', 'cmss_do_discovery' );

/**
 * @since 1.0.0
 */
function cmss_save_scan_log( array $entry ) {
    $logs   = get_option( 'cmss_scan_log', array() );
    $logs[] = $entry;
    $logs   = array_slice( $logs, -10 );
    update_option( 'cmss_scan_log', $logs );
}
