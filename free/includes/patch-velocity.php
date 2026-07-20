<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * CMSS_Patch_Velocity class.
 *
 * @since 1.0.0
 */
class CMSS_Patch_Velocity {

    const CACHE_TTL = DAY_IN_SECONDS;
    const WP_API_URL       = 'https://api.wordpress.org/plugins/info/1.0/';
    const WP_DOWNLOAD_URL  = 'https://downloads.wordpress.org/plugin/';
    const NVD_API_URL      = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    const WPVULN_API_URL   = 'https://www.wpvulnerability.net/api/v1/vulnerability/plugin/';

    private $records = array();
    private $scores  = array();

    private static $plugin_name_aliases = array(
        'all-in-one-favicon'          => array( 'all-in-one favicon', 'aio favicon', 'all in one favicon' ),
        'download-manager'            => array( 'download manager', 'wp download manager', 'wordpress download manager' ),
        'everest-forms'               => array( 'everest forms', 'everestform', 'evf' ),
        'jwt-authentication-for-wp-rest-api'   => array( 'jwt authentication', 'jwt auth', 'wp-jwt-auth' ),
        'ultimate-auction'            => array( 'ultimate wordpress auction', 'ultimate auction plugin', 'wdm auction' ),
        'ultimate-woocommerce-auction' => array( 'ultimate auction for woocommerce', 'woocommerce auction', 'uwa auction' ),
        'wordfence'                   => array( 'wordfence security', 'wordfence firewall' ),
        'woocommerce'                 => array( 'wooCommerce', 'woocommerce by automattic' ),
        'elementor'                   => array( 'elementor page builder', 'elementor website builder' ),
        'contact-form-7'              => array( 'cf7', 'contact form 7' ),
        'akismet'                     => array( 'akismet anti-spam', 'akismet spam protection' ),
        'wpforms'                     => array( 'wpforms lite', 'wp forms' ),
        'ninja-forms'                 => array( 'ninja forms', 'ninjaforms' ),
        'yoast-seo'                   => array( 'yoast seo', 'wordpress seo by yoast', 'yoast' ),
        'all-in-one-seo-pack'         => array( 'aioseo', 'all in one seo' ),
        'wp-super-cache'              => array( 'wp super cache', 'super cache' ),
    );

    private static $version_patterns = array(
        '/\bversions?\s+(?:up\s+to\s+and\s+including|through|prior\s+to|earlier\s+than)\s+([0-9][0-9a-zA-Z._-]*)/i',
        '/\bbefore\s+(?:version\s+)?([0-9][0-9a-zA-Z._-]*)/i',
        '/\bfixed\s+in\s+(?:version\s+)?([0-9][0-9a-zA-Z._-]*)/i',
        '/\bpatched\s+in\s+(?:version\s+)?([0-9][0-9a-zA-Z._-]*)/i',
        '/\bupdated\s+to\s+(?:version\s+)?([0-9][0-9a-zA-Z._-]*)/i',
        '/\bversion\s+([0-9][0-9a-zA-Z._-]*)/i',
    );

    /**
     * @since 1.0.0
     */
    public function __construct() {
        $stored = get_option( 'cmss_patch_velocity', array() );
        $this->scores = is_array( $stored ) ? $stored : array();
    }

    /**
     * @since 1.0.0
     */
    public function record_cve(
        string $plugin_slug,
        string $cve_id,
        string $published_date,
        string $fixed_version,
        string $plugin_file = '',
        bool $is_dep = false
    ): void {
        $this->records[] = array(
            'plugin_slug'    => $plugin_slug,
            'cve_id'         => $cve_id,
            'published_date' => $published_date,
            'fixed_version'  => $fixed_version,
            'plugin_file'    => $plugin_file,
            'dep'            => $is_dep,
        );
    }

    /**
     * @since 1.0.0
     */
    public function calculate_scores(): array {
        $vendor_groups = $this->group_by_vendor();

        foreach ( $vendor_groups as $vendor_slug => $plugins ) {
            $all_patch_times = array();

            foreach ( $plugins as $plugin_slug => $cves ) {
                foreach ( $cves as $cve ) {
                    if ( isset( $cve['dep'] ) && $cve['dep'] ) {
                        continue;
                    }
                    $patch_time = $this->calculate_patch_time(
                        $cve['published_date'],
                        $cve['fixed_version'],
                        $cve['plugin_slug'],
                        $cve['plugin_file']
                    );

                    if ( $patch_time !== null ) {
                        $all_patch_times[] = $patch_time;
                    }
                }
            }

            if ( empty( $all_patch_times ) ) {
                continue;
            }

            sort( $all_patch_times );
            $count  = count( $all_patch_times );
            $median = $count % 2 === 0
                ? ( $all_patch_times[ (int) ( $count / 2 ) - 1 ] + $all_patch_times[ (int) ( $count / 2 ) ] ) / 2
                : $all_patch_times[ (int) floor( $count / 2 ) ];
            $max    = max( $all_patch_times );
            $trend  = $this->calculate_trend( $all_patch_times );

            $this->scores[ $vendor_slug ] = array(
                'vendor'               => $vendor_slug,
                'cves_analyzed'        => count( $all_patch_times ),
                'median_hours'         => round( $median, 1 ),
                'max_hours'            => round( $max, 1 ),
                'last_updated'         => time(),
                'trend'                => $trend,
                'cves_recorded'        => count( $this->records ),
                'cves_with_timestamp'  => count( $all_patch_times ),
                'plugins'              => array_keys( $plugins ),
            );
        }

        update_option( 'cmss_patch_velocity', $this->scores );

        return $this->scores;
    }

    /**
     * @since 1.0.0
     */
    public function get_scores(): array {
        return $this->scores;
    }

    /**
     * @since 1.0.0
     */
    public function get_vendor_for_plugin( string $plugin_slug ): ?string {
        if ( isset( $this->scores[ $plugin_slug ] ) ) {
            return $plugin_slug;
        }

        foreach ( $this->scores as $vendor => $data ) {
            if ( isset( $data['plugins'] ) && in_array( $plugin_slug, $data['plugins'], true ) ) {
                return $vendor;
            }
        }

        return null;
    }

    /**
     * @since 1.0.0
     */
    public function get_velocity_for_plugin( string $plugin_slug ): ?array {
        $vendor = $this->get_vendor_for_plugin( $plugin_slug );
        if ( $vendor !== null && isset( $this->scores[ $vendor ] ) ) {
            return $this->scores[ $vendor ];
        }

        if ( isset( $this->scores[ $plugin_slug ] ) ) {
            return $this->scores[ $plugin_slug ];
        }

        return null;
    }

    /**
     * @since 1.0.0
     */
    public function get_velocity_badge( string $plugin_slug ): array {
        $data = $this->get_velocity_for_plugin( $plugin_slug );

        if ( $data === null ) {
            return array(
                'color' => 'gray',
                'label' => '—',
                'title' => __( 'Not enough CVE history for this plugin', 'codemedic-supplyscope' ),
            );
        }

        $hours = $data['median_hours'];
        $thresholds = $this->get_thresholds();

        if ( $hours <= $thresholds['green'] ) {
            return array(
                'color' => 'green',
                'label' => __( '≤ 5h', 'codemedic-supplyscope' ),
                'title' => sprintf(
                    /* translators: %s = number of hours */
                    __( 'Median patch time: %1$s hours', 'codemedic-supplyscope' ),
                    $hours
                ),
            );
        }

        if ( $hours <= $thresholds['yellow'] ) {
            return array(
                'color' => 'yellow',
                'label' => sprintf(
                    /* translators: %s = number of days */
                    __( '~%1$s days', 'codemedic-supplyscope' ),
                    round( $hours / 24, 1 )
                ),
                'title' => sprintf(
                    /* translators: %1$s = number of hours, %2$s = number of days */
                    __( 'Median patch time: %1$s hours (%2$s days)', 'codemedic-supplyscope' ),
                    $hours,
                    round( $hours / 24, 1 )
                ),
            );
        }

        return array(
            'color' => 'red',
            'label' => sprintf(
                /* translators: %s = number of days */
                __( '~%1$s days', 'codemedic-supplyscope' ),
                round( $hours / 24, 1 )
            ),
            'title' => sprintf(
                /* translators: %1$s = number of hours, %2$s = number of days */
                __( 'Median patch time: %1$s hours (%2$s days) — consider replacing', 'codemedic-supplyscope' ),
                $hours,
                round( $hours / 24, 1 )
            ),
        );
    }

    private function calculate_patch_time(
        string $published_date,
        string $fixed_version,
        string $plugin_slug,
        string $plugin_file = ''
    ): ?float {
        $disclosure_ts = strtotime( $published_date );
        if ( $disclosure_ts === false ) {
            error_log( '[cmss-velocity] invalid published_date for ' . $plugin_slug . ': ' . $published_date );
            return null;
        }

        $fix_release_ts = $this->get_version_release_timestamp( $plugin_slug, $fixed_version, $plugin_file );
        if ( $fix_release_ts === null ) {
            error_log( '[cmss-velocity] no timestamp for ' . $plugin_slug . ' fixed=' . $fixed_version . ' plugin_file=' . $plugin_file );
            return null;
        }

        $diff_seconds = $fix_release_ts - $disclosure_ts;
        if ( $diff_seconds < 0 ) {
            $diff_seconds = 0;
        }

        return $diff_seconds / 3600;
    }

    private function get_version_release_timestamp( string $plugin_slug, string $version, string $plugin_file = '' ): ?int {
        $wp_ts = $this->try_download_header_timestamp( $plugin_slug, $version );
        if ( $wp_ts !== null ) {
            return $wp_ts;
        }

        $cache_key = 'cmss_wpapi_plugin_versions_' . $plugin_slug;
        $versions = get_transient( $cache_key );

        if ( $versions === false ) {
            $versions = $this->fetch_plugin_versions( $plugin_slug );
            if ( $versions === null ) {
                return null;
            }
            set_transient( $cache_key, $versions, self::CACHE_TTL );
        }

        if ( isset( $versions[ $version ] ) ) {
            return (int) $versions[ $version ];
        }

        foreach ( $versions as $ver => $ts ) {
            if ( version_compare( $ver, $version, '>=' ) ) {
                return (int) $ts;
            }
        }

        return null;
    }

    private function try_download_header_timestamp( string $plugin_slug, string $version ): ?int {
        $cache_key = 'cmss_dl_header_' . md5( $plugin_slug . '|' . $version );
        $cached = get_transient( $cache_key );
        if ( $cached !== false ) {
            return (int) $cached;
        }

        $url = self::WP_DOWNLOAD_URL . rawurlencode( $plugin_slug ) . '.' . rawurlencode( $version ) . '.zip';

        $response = wp_remote_head( $url, array(
            'timeout' => 10,
            'headers' => array(
                'User-Agent' => 'codemedic-supplyscope',
            ),
        ) );

        if ( is_wp_error( $response ) ) {
            return null;
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code !== 200 ) {
            return null;
        }

        $last_modified = wp_remote_retrieve_header( $response, 'last-modified' );
        if ( empty( $last_modified ) ) {
            return null;
        }

        $date = DateTime::createFromFormat( 'D, d M Y H:i:s T', $last_modified );
        if ( ! $date ) {
            $ts = strtotime( $last_modified );
            if ( $ts === false ) {
                return null;
            }
            return (int) $ts;
        }

        $ts = $date->getTimestamp();
        set_transient( $cache_key, $ts, self::CACHE_TTL );

        return (int) $ts;
    }

    private function fetch_plugin_versions( string $plugin_slug ): ?array {
        $url = self::WP_API_URL . rawurlencode( $plugin_slug ) . '.json';

        $response = wp_remote_get( $url, array( 'timeout' => 10 ) );
        if ( is_wp_error( $response ) ) {
            return null;
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code !== 200 ) {
            return null;
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        if ( ! is_array( $data ) || ! isset( $data['versions'] ) ) {
            return null;
        }

        $versions = array();
        foreach ( $data['versions'] as $ver => $info ) {
            if ( $ver === 'trunk' ) {
                continue;
            }
            if ( is_string( $info ) ) {
                $ts = strtotime( $info );
                if ( $ts !== false ) {
                    $versions[ $ver ] = $ts;
                }
            } elseif ( is_array( $info ) && isset( $info['last_updated'] ) ) {
                $ts = strtotime( $info['last_updated'] );
                if ( $ts !== false ) {
                    $versions[ $ver ] = $ts;
                }
            }
        }

        return $versions;
    }

    /**
     * @since 1.0.0
     */
    public function populate_from_plugin_slugs( array $plugin_slugs ): void {
        $plugins = get_plugins();
        $plugin_names = array();
        foreach ( $plugins as $file => $info ) {
            $slug = dirname( $file );
            $plugin_names[ $slug ] = $info['Name'] ?? $slug;
        }

        foreach ( $plugin_slugs as $slug ) {
            if ( empty( $slug ) ) {
                continue;
            }

            $name = $plugin_names[ $slug ] ?? $slug;
            $nvd_cves = $this->query_nvd_for_plugin( $name, $slug );
            $wpv_cves = $this->query_wpvulnerability_for_plugin( $slug );

            $merged = $this->merge_cve_sources( $nvd_cves, $wpv_cves, $slug );

            foreach ( $merged as $cve ) {
                $this->record_cve(
                    $slug,
                    $cve['cve_id'],
                    $cve['published_date'],
                    $cve['fixed_version'],
                    $cve['plugin_file'] ?? '',
                    $cve['dep'] ?? false
                );
            }
        }
    }

    /**
     * Query WPVulnerability public API for a plugin by slug.
     *
     * Returns raw vulnerability entries with keys: fixed_in, version_affected,
     * title, source_links, cve_id (extracted), slug.
     *
     * @since 1.0.0
     *
     * @param string $slug Plugin directory slug.
     * @return array Raw vulnerability entries from WPVulnerability.
     */
    private function query_wpvulnerability_for_plugin( string $slug ): array {
        $cache_key = 'cmss_wpv_plugin_' . md5( $slug );
        $cached = get_transient( $cache_key );
        if ( $cached !== false ) {
            return is_array( $cached ) ? $cached : array();
        }

        $url = self::WPVULN_API_URL . rawurlencode( $slug ) . '/';
        $response = wp_remote_get( $url, array(
            'timeout' => 20,
            'headers' => array(
                'Accept' => 'application/json',
                'User-Agent' => 'codemedic-supplyscope',
            ),
        ) );

        if ( is_wp_error( $response ) ) {
            error_log( '[cmss-velocity] wpv wp_error for ' . $slug . ': ' . $response->get_error_message() );
            return array();
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code !== 200 ) {
            return array();
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );
        if ( ! is_array( $data ) || empty( $data['data'] ) || ! is_array( $data['data'] ) ) {
            return array();
        }

        $results = array();
        foreach ( $data['data'] as $vuln ) {
            $fixed_in = isset( $vuln['fixed_in'] ) ? $vuln['fixed_in'] : '';
            $version_affected = isset( $vuln['version_affected'] ) ? $vuln['version_affected'] : '';
            $affected_in = isset( $vuln['affected_in'] ) ? $vuln['affected_in'] : '';
            $title = isset( $vuln['title'] ) ? $vuln['title'] : '';

            if ( empty( $fixed_in ) ) {
                $fixed_in = $this->extract_fixed_version( $title . ' ' . $version_affected . ' ' . $affected_in );
            }

            $cve_id = '';
            if ( ! empty( $vuln['source'] ) && is_array( $vuln['source'] ) ) {
                foreach ( $vuln['source'] as $src ) {
                    $link = isset( $src['link'] ) ? $src['link'] : '';
                    if ( preg_match( '/cve[-\/](\d{4})-?(\d+)/i', $link, $m ) ) {
                        $cve_id = 'CVE-' . $m[1] . '-' . $m[2];
                        break;
                    }
                }
            }

            if ( empty( $cve_id ) && ! empty( $title ) ) {
                if ( preg_match( '/CVE[-\/](\d{4})-?(\d+)/i', $title, $m ) ) {
                    $cve_id = 'CVE-' . $m[1] . '-' . $m[2];
                }
            }

            $results[] = array(
                'cve_id'           => $cve_id,
                'fixed_version'    => $fixed_in,
                'version_affected' => $version_affected,
                'title'            => $title,
                'source_links'     => isset( $vuln['source'] ) && is_array( $vuln['source'] ) ? $vuln['source'] : array(),
            );
        }

        set_transient( $cache_key, $results, self::CACHE_TTL );

        return $results;
    }

    /**
     * Merge WPVulnerability and NVD results for a single plugin.
     *
     * 1. Index NVD results by CVE ID and by fixed_in version.
     * 2. Walk WPVulnerability results:
     *    - If WPV entry shares a CVE ID with NVD → use NVD published_date, keep WPV fixed_in if NVD has none.
     *    - If WPV entry has no CVE ID but shares fixed_in with an NVD entry → inherit NVD CVE ID and published_date.
     *    - If WPV entry has no match → keep as-is (no published_date → will be skipped for velocity but tracked).
     *
     * @since 1.0.0
     *
     * @param array  $nvd    NVD CVE records.
     * @param array  $wpv    WPVulnerability raw records.
     * @param string $slug   Plugin slug.
     * @return array Merged CVE records ready for record_cve().
     */
    private function merge_cve_sources( array $nvd, array $wpv, string $slug ): array {
        $merged = array();

        $nvd_by_cve = array();
        $nvd_by_fix = array();
        foreach ( $nvd as $row ) {
            $nvd_by_cve[ $row['cve_id'] ] = $row;
            if ( ! empty( $row['fixed_version'] ) ) {
                $nvd_by_fix[ $row['fixed_version'] ] = $row;
            }
        }

        $wanted_keys = array();

        foreach ( $wpv as $wp ) {
            if ( empty( $wp['fixed_version'] ) ) {
                continue;
            }

            $cve_id = $wp['cve_id'] ?? '';
            $published_date = '';
            $fixed_version = $wp['fixed_version'];

            if ( ! empty( $cve_id ) && isset( $nvd_by_cve[ $cve_id ] ) ) {
                $published_date = $nvd_by_cve[ $cve_id ]['published_date'];
                if ( empty( $nvd_by_cve[ $cve_id ]['fixed_version'] ) ) {
                    $nvd_by_cve[ $cve_id ]['fixed_version'] = $fixed_version;
                }
                $key = $cve_id . '|' . $published_date . '|' . $fixed_version;
            } elseif ( ! empty( $wp['fixed_version'] ) && isset( $nvd_by_fix[ $wp['fixed_version'] ] ) ) {
                $match = $nvd_by_fix[ $wp['fixed_version'] ];
                $cve_id = $match['cve_id'];
                $published_date = $match['published_date'];
                $key = $cve_id . '|' . $published_date . '|' . $fixed_version;
            } else {
                $key = $cve_id . '|' . $published_date . '|' . $fixed_version;
            }

            if ( isset( $wanted_keys[ $key ] ) ) {
                continue;
            }
            $wanted_keys[ $key ] = true;

            $merged[] = array(
                'cve_id'         => $cve_id,
                'published_date' => $published_date,
                'fixed_version'  => $fixed_version,
                'plugin_file'    => '',
                'dep'            => false,
            );
        }

        foreach ( $nvd as $row ) {
            $key = $row['cve_id'] . '|' . $row['published_date'] . '|' . ( $row['fixed_version'] ?? '' );
            if ( isset( $wanted_keys[ $key ] ) ) {
                continue;
            }
            $wanted_keys[ $key ] = true;

            $merged[] = array(
                'cve_id'         => $row['cve_id'],
                'published_date' => $row['published_date'],
                'fixed_version'  => $row['fixed_version'] ?? '',
                'plugin_file'    => $row['plugin_file'] ?? '',
                'dep'            => false,
            );
        }

        return $merged;
    }

    /**
     * Return known name aliases for a plugin slug to improve NVD matching.
     *
     * @since 1.0.0
     *
     * @param string $slug Plugin directory slug.
     * @return string[] Lowercased aliases.
     */
    private function get_plugin_name_aliases( string $slug ): array {
        $aliases = isset( self::$plugin_name_aliases[ $slug ] ) ? self::$plugin_name_aliases[ $slug ] : array();
        return array_map( 'strtolower', $aliases );
    }

    /**
     * Check if a CPE name criteria matches a known plugin slug or name alias.
     *
     * @since 1.0.0
     *
     * @param string $cpe_criteria CPE criteria string, e.g. "cpe:2.3:a:author:product:version"
     * @param string $plugin_slug  Plugin directory slug.
     * @param string $plugin_name  Plugin display name.
     * @return bool
     */
    private function cpe_matches_plugin( string $cpe_criteria, string $plugin_slug, string $plugin_name ): bool {
        if ( stripos( $cpe_criteria, $plugin_slug ) !== false ) {
            return true;
        }
        if ( stripos( $cpe_criteria, $plugin_name ) !== false ) {
            return true;
        }
        foreach ( $this->get_plugin_name_aliases( $plugin_slug ) as $alias ) {
            if ( stripos( $cpe_criteria, $alias ) !== false ) {
                return true;
            }
        }
        return false;
    }

    /**
     * Check if a CVE description is plausibly about a given plugin using slug,
     * display name, and aliases.
     *
     * @since 1.0.0
     *
     * @param string $text         CVE description text.
     * @param string $slug         Plugin slug.
     * @param string $plugin_name  Plugin display name.
     * @return bool
     */
    private function cve_matches_plugin( string $text, string $slug, string $plugin_name ): bool {
        $lower = strtolower( $text );

        if ( stripos( $text, $plugin_name ) !== false ) {
            return true;
        }
        if ( stripos( $text, $slug ) !== false ) {
            return true;
        }

        foreach ( $this->get_plugin_name_aliases( $slug ) as $alias ) {
            if ( stripos( $text, $alias ) !== false ) {
                return true;
            }
        }

        return false;
    }

    /**
     * Extract a fixed version from a CVE description using multiple regex patterns.
     *
     * @since 1.0.0
     *
     * @param string $text CVE description text.
     * @return string Version string, or empty string if not found.
     */
    private function extract_fixed_version( string $text ): string {
        foreach ( self::$version_patterns as $pattern ) {
            if ( preg_match( $pattern, $text, $m ) ) {
                return $m[1];
            }
        }

        return '';
    }

    /**
     * Query NVD for CVEs matching a WordPress plugin.
     *
     * Uses a combination of:
     * - Plugin slug exact match in descriptions.
     * - Plugin display name exact match.
     * - Curated alias set per plugin for common naming variations.
     *
     * Falls back to CPE keyword search if no direct match is found.
     *
     * @since 1.0.0
     *
     * @param string $plugin_name Display name of the plugin.
     * @param string $plugin_slug Plugin directory slug.
     * @return array CVE records with keys: cve_id, published_date, fixed_version, plugin_file.
     */
    private function query_nvd_for_plugin( string $plugin_name, string $plugin_slug ): array {
        $cache_key = 'cmss_nvd_plugin_' . md5( $plugin_slug . '|' . $plugin_name );
        $cached = get_transient( $cache_key );
        if ( $cached !== false ) {
            return is_array( $cached ) ? $cached : array();
        }

        $url = self::NVD_API_URL . '?keywordSearch=' . rawurlencode( $plugin_name ) . '&resultsPerPage=20';
        $response = wp_remote_get( $url, array(
            'timeout' => 20,
            'headers' => array(
                'User-Agent' => 'codemedic-supplyscope',
            ),
        ) );

        if ( is_wp_error( $response ) ) {
            error_log( '[cmss-velocity] nvd wp_error for ' . $plugin_name . ': ' . $response->get_error_message() );
            return array();
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code !== 200 ) {
            error_log( '[cmss-velocity] nvd http ' . $code . ' for ' . $plugin_name );
            return array();
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );
        if ( ! is_array( $data ) || empty( $data['vulnerabilities'] ) ) {
            return array();
        }

        $plugins = get_plugins();
        $plugin_file = '';
        foreach ( $plugins as $file => $info ) {
            if ( dirname( $file ) === $plugin_slug ) {
                $plugin_file = $file;
                break;
            }
        }

        $results = array();
        $seen_cve_ids = array();
        foreach ( $data['vulnerabilities'] as $vuln ) {
            $cve = $vuln['cve'];

            $published = $cve['published'] ?? '';
            if ( empty( $published ) ) {
                continue;
            }

            $english_desc = '';
            foreach ( $cve['descriptions'] as $desc ) {
                if ( $desc['lang'] === 'en' ) {
                    $english_desc = $desc['value'];
                    break;
                }
            }

            $matched = false;
            if ( ! empty( $english_desc ) && $this->cve_matches_plugin( $english_desc, $plugin_slug, $plugin_name ) ) {
                $matched = true;
            }

            if ( ! $matched && ! empty( $vuln['configurations'] ) ) {
                foreach ( $vuln['configurations'] as $config ) {
                    if ( ! isset( $config['nodes'] ) || ! is_array( $config['nodes'] ) ) {
                        continue;
                    }
                    foreach ( $config['nodes'] as $node ) {
                        if ( ! isset( $node['cpeMatch'] ) || ! is_array( $node['cpeMatch'] ) ) {
                            continue;
                        }
                        foreach ( $node['cpeMatch'] as $cpe_match ) {
                            $criteria = $cpe_match['criteria'] ?? '';
                            if ( $this->cpe_matches_plugin( $criteria, $plugin_slug, $plugin_name ) ) {
                                $matched = true;
                                break 3;
                            }
                        }
                    }
                }
            }

            if ( ! $matched ) {
                continue;
            }

            $cve_id = $cve['id'] ?? '';
            if ( isset( $seen_cve_ids[ $cve_id ] ) ) {
                continue;
            }
            $seen_cve_ids[ $cve_id ] = true;

            $fixed_version = $this->extract_fixed_version( $english_desc );

            $results[] = array(
                'cve_id'         => $cve_id,
                'published_date' => $published,
                'fixed_version'  => $fixed_version,
                'plugin_file'    => $plugin_file,
            );
        }

        set_transient( $cache_key, $results, DAY_IN_SECONDS );

        return $results;
    }

    private function group_by_vendor(): array {
        $groups = array();

        foreach ( $this->records as $record ) {
            $slug = $record['plugin_slug'];
            $vendor = $this->guess_vendor( $slug );

            if ( ! isset( $groups[ $vendor ] ) ) {
                $groups[ $vendor ] = array();
            }
            if ( ! isset( $groups[ $vendor ][ $slug ] ) ) {
                $groups[ $vendor ][ $slug ] = array();
            }
            $groups[ $vendor ][ $slug ][] = $record;
        }

        return $groups;
    }

    private function guess_vendor( string $plugin_slug ): string {
        return $plugin_slug;
    }

    /**
     * @since 1.0.0
     */
    public function calculate_trend( array $patch_times ): string {
        $count = count( $patch_times );
        if ( $count < 3 ) {
            return 'stable';
        }

        $recent = array_slice( $patch_times, -3 );

        if ( $recent[0] === $recent[1] && $recent[1] === $recent[2] ) {
            return 'stable';
        }

        if ( $recent[0] >= $recent[1] && $recent[1] >= $recent[2] ) {
            return 'improving';
        }

        if ( $recent[0] <= $recent[1] && $recent[1] <= $recent[2] ) {
            return 'worsening';
        }

        return 'stable';
    }

    private function find_version_after_date( array $versions, string $published_date ): ?string {
        $disclosure_ts = strtotime( $published_date );
        if ( $disclosure_ts === false ) {
            return null;
        }

        unset( $versions['trunk'] );

        $candidates = array();
        foreach ( $versions as $ver => $ts ) {
            if ( $ts >= $disclosure_ts ) {
                $candidates[] = array( 'ver' => $ver, 'ts' => $ts );
            }
        }

        if ( empty( $candidates ) ) {
            return null;
        }

        usort( $candidates, function( $a, $b ) { return $a['ts'] <=> $b['ts']; } );

        return $candidates[0]['ver'];
    }

    private function get_thresholds(): array {
        $defaults = array(
            'green'  => 5,
            'yellow' => 168,
        );

        $thresholds = apply_filters( 'cmss_patch_velocity_thresholds', $defaults );

        if ( ! is_array( $thresholds ) ) {
            return $defaults;
        }

        return array(
            'green'  => isset( $thresholds['green'] ) ? max( 0, (float) $thresholds['green'] ) : $defaults['green'],
            'yellow' => isset( $thresholds['yellow'] ) ? max( 0, (float) $thresholds['yellow'] ) : $defaults['yellow'],
        );
    }
}
