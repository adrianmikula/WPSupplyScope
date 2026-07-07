<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * WPIDS_Patch_Velocity class.
 *
 * @since 1.0.0
 */
class WPIDS_Patch_Velocity {

    const CACHE_TTL = DAY_IN_SECONDS;
    const WP_API_URL       = 'https://api.wordpress.org/plugins/info/1.0/';
    const WP_DOWNLOAD_URL  = 'https://downloads.wordpress.org/plugin/';
    const NVD_API_URL      = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

    private $records = array();
    private $scores  = array();

    /**
     * @since 1.0.0
     */
    public function __construct() {
        $stored = get_option( 'wpids_patch_velocity', array() );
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
        string $plugin_file = ''
    ): void {
        $this->records[] = array(
            'plugin_slug'    => $plugin_slug,
            'cve_id'         => $cve_id,
            'published_date' => $published_date,
            'fixed_version'  => $fixed_version,
            'plugin_file'    => $plugin_file,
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

        update_option( 'wpids_patch_velocity', $this->scores );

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
                'title' => __( 'Not enough CVE history for this plugin', 'wp-insecure-dependency-scanner' ),
            );
        }

        $hours = $data['median_hours'];
        $thresholds = $this->get_thresholds();

        if ( $hours <= $thresholds['green'] ) {
            return array(
                'color' => 'green',
                'label' => __( '≤ 5h', 'wp-insecure-dependency-scanner' ),
                'title' => sprintf(
                    /* translators: %s = number of hours */
                    __( 'Median patch time: %1$s hours', 'wp-insecure-dependency-scanner' ),
                    $hours
                ),
            );
        }

        if ( $hours <= $thresholds['yellow'] ) {
            return array(
                'color' => 'yellow',
                'label' => sprintf(
                    /* translators: %s = number of days */
                    __( '~%1$s days', 'wp-insecure-dependency-scanner' ),
                    round( $hours / 24, 1 )
                ),
                'title' => sprintf(
                    /* translators: %1$s = number of hours, %2$s = number of days */
                    __( 'Median patch time: %1$s hours (%2$s days)', 'wp-insecure-dependency-scanner' ),
                    $hours,
                    round( $hours / 24, 1 )
                ),
            );
        }

        return array(
            'color' => 'red',
            'label' => sprintf(
                /* translators: %s = number of days */
                __( '~%1$s days', 'wp-insecure-dependency-scanner' ),
                round( $hours / 24, 1 )
            ),
            'title' => sprintf(
                /* translators: %1$s = number of hours, %2$s = number of days */
                __( 'Median patch time: %1$s hours (%2$s days) — consider replacing', 'wp-insecure-dependency-scanner' ),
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
            error_log( '[wpids-velocity] invalid published_date for ' . $plugin_slug . ': ' . $published_date );
            return null;
        }

        $fix_release_ts = $this->get_version_release_timestamp( $plugin_slug, $fixed_version, $plugin_file );
        if ( $fix_release_ts === null ) {
            error_log( '[wpids-velocity] no timestamp for ' . $plugin_slug . ' fixed=' . $fixed_version . ' plugin_file=' . $plugin_file );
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

        $cache_key = 'wpids_wpapi_plugin_versions_' . $plugin_slug;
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
        $cache_key = 'wpids_dl_header_' . md5( $plugin_slug . '|' . $version );
        $cached = get_transient( $cache_key );
        if ( $cached !== false ) {
            return (int) $cached;
        }

        $url = self::WP_DOWNLOAD_URL . rawurlencode( $plugin_slug ) . '.' . rawurlencode( $version ) . '.zip';

        $response = wp_remote_head( $url, array(
            'timeout' => 10,
            'headers' => array(
                'User-Agent' => 'wp-insecure-dependency-scanner',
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
            $cves = $this->query_nvd_for_plugin( $name, $slug );

            foreach ( $cves as $cve ) {
                $this->record_cve(
                    $slug,
                    $cve['cve_id'],
                    $cve['published_date'],
                    $cve['fixed_version'],
                    $cve['plugin_file'] ?? ''
                );
            }
        }
    }

    private function query_nvd_for_plugin( string $plugin_name, string $plugin_slug ): array {
        $cache_key = 'wpids_nvd_plugin_' . md5( $plugin_name );
        $cached = get_transient( $cache_key );
        if ( $cached !== false ) {
            return is_array( $cached ) ? $cached : array();
        }

        $url = self::NVD_API_URL . '?keywordSearch=' . rawurlencode( $plugin_name ) . '&resultsPerPage=20';
        $response = wp_remote_get( $url, array(
            'timeout' => 20,
            'headers' => array(
                'User-Agent' => 'wp-insecure-dependency-scanner',
            ),
        ) );

        if ( is_wp_error( $response ) ) {
            error_log( '[wpids-velocity] nvd wp_error for ' . $plugin_name . ': ' . $response->get_error_message() );
            return array();
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code !== 200 ) {
            error_log( '[wpids-velocity] nvd http ' . $code . ' for ' . $plugin_name );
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
        foreach ( $data['vulnerabilities'] as $vuln ) {
            $cve = $vuln['cve'];

            $matched = false;
            foreach ( $cve['descriptions'] as $desc ) {
                if ( $desc['lang'] !== 'en' ) {
                    continue;
                }
                $text = $desc['value'];
                if ( stripos( $text, $plugin_name ) !== false || stripos( $text, $plugin_slug ) !== false ) {
                    $matched = true;
                    break;
                }
            }
            if ( ! $matched ) {
                continue;
            }

            $published = $cve['published'] ?? '';
            if ( empty( $published ) ) {
                continue;
            }

            $fixed_version = '';
            foreach ( $cve['descriptions'] as $desc ) {
                if ( $desc['lang'] !== 'en' ) {
                    continue;
                }
                if ( preg_match( '/before\s+(\d+(?:\.\d+)+)/i', $desc['value'], $m ) ) {
                    $fixed_version = $m[1];
                    break;
                }
                if ( preg_match( '/fixed\s+in\s+(\d+(?:\.\d+)+)/i', $desc['value'], $m ) ) {
                    $fixed_version = $m[1];
                    break;
                }
            }

            $results[] = array(
                'cve_id'         => $cve['id'],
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

        $thresholds = apply_filters( 'wpids_patch_velocity_thresholds', $defaults );

        if ( ! is_array( $thresholds ) ) {
            return $defaults;
        }

        return array(
            'green'  => isset( $thresholds['green'] ) ? max( 0, (float) $thresholds['green'] ) : $defaults['green'],
            'yellow' => isset( $thresholds['yellow'] ) ? max( 0, (float) $thresholds['yellow'] ) : $defaults['yellow'],
        );
    }
}
