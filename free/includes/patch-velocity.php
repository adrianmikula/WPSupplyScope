<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Patch_Velocity {

    const CACHE_TTL = DAY_IN_SECONDS;
    const WP_API_URL = 'https://api.wordpress.org/plugins/info/1.0/';
    const WP_DOWNLOAD_URL = 'https://downloads.wordpress.org/plugin/';
    const WPVULN_API_URL = 'https://www.wpvulnerability.com/api/plugin/';

    private $records = array();
    private $scores = array();

    public function __construct() {
        $stored = get_option( 'wpids_patch_velocity', array() );
        $this->scores = is_array( $stored ) ? $stored : array();
    }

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

    public function calculate_scores(): array {
        $vendor_groups = $this->group_by_vendor();

        foreach ( $vendor_groups as $vendor_slug => $plugins ) {
            $all_patch_times = array();
            $plugin_debug = array();

            foreach ( $plugins as $plugin_slug => $cves ) {
                $plugin_debug[ $plugin_slug ] = array(
                    'cves_recorded' => count( $cves ),
                    'cves_with_timestamp' => 0,
                );

                foreach ( $cves as $cve ) {
                    $patch_time = $this->calculate_patch_time(
                        $cve['published_date'],
                        $cve['fixed_version'],
                        $cve['plugin_slug'],
                        $cve['plugin_file']
                    );

                    if ( $patch_time !== null ) {
                        $all_patch_times[] = $patch_time;
                        $plugin_debug[ $plugin_slug ]['cves_with_timestamp']++;
                    }
                }
            }

            if ( empty( $all_patch_times ) ) {
                continue;
            }

            sort( $all_patch_times );
            $count = count( $all_patch_times );
            $median = $count % 2 === 0
                ? ( $all_patch_times[ (int) ( $count / 2 ) - 1 ] + $all_patch_times[ (int) ( $count / 2 ) ] ) / 2
                : $all_patch_times[ (int) floor( $count / 2 ) ];
            $max = max( $all_patch_times );
            $trend = $this->calculate_trend( $all_patch_times );

            $this->scores[ $vendor_slug ] = array(
                'vendor'        => $vendor_slug,
                'cves_analyzed' => count( $all_patch_times ),
                'median_hours'  => round( $median, 1 ),
                'max_hours'     => round( $max, 1 ),
                'last_updated'  => time(),
                'trend'         => $trend,
                'cves_recorded' => array_sum( array_column( $plugin_debug, 'cves_recorded' ) ),
                'cves_with_timestamp' => count( $all_patch_times ),
                'plugins'       => array_keys( $plugins ),
            );
        }

        update_option( 'wpids_patch_velocity', $this->scores );

        return $this->scores;
    }

    public function get_scores(): array {
        return $this->scores;
    }

    public function get_vendor_for_plugin( string $plugin_slug ): ?string {
        if ( isset( $this->scores[ $plugin_slug ] ) ) {
            return $plugin_slug;
        }

        foreach ( $this->scores as $vendor => $data ) {
            if ( isset( $data['plugin_slugs'] ) && in_array( $plugin_slug, $data['plugin_slugs'], true ) ) {
                return $vendor;
            }
        }

        return null;
    }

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

        $github_ts = $this->try_github_release_timestamp( $plugin_file, $version );
        if ( $github_ts !== null ) {
            return $github_ts;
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

    private function try_github_release_timestamp( string $plugin_file, string $version ): ?int {
        if ( empty( $plugin_file ) ) {
            error_log( '[wpids-velocity] try_github_release_timestamp: empty plugin_file for version ' . $version );
            return null;
        }

        $repo = $this->resolve_github_repo( $plugin_file );
        if ( empty( $repo ) ) {
            error_log( '[wpids-velocity] try_github_release_timestamp: no github repo for plugin_file=' . $plugin_file . ' version=' . $version );
            return null;
        }

        $cache_key = 'wpids_gh_release_' . md5( $repo . '|' . $version );
        $cached = get_transient( $cache_key );
        if ( $cached !== false ) {
            return (int) $cached;
        }

        $url = 'https://api.github.com/repos/' . rawurlencode( $repo ) . '/releases/tags/' . rawurlencode( $version );

        $response = wp_remote_get( $url, array(
            'timeout' => 10,
            'headers' => array(
                'Accept'     => 'application/vnd.github+json',
                'User-Agent' => 'wp-insecure-dependency-scanner',
            ),
        ) );

        if ( is_wp_error( $response ) ) {
            error_log( '[wpids-velocity] try_github_release_timestamp wp_error for ' . $repo . '@' . $version . ': ' . $response->get_error_message() );
            return null;
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code !== 200 ) {
            error_log( '[wpids-velocity] try_github_release_timestamp http ' . $code . ' for ' . $repo . '@' . $version . ' url=' . $url );
            return null;
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );

        if ( ! is_array( $data ) || empty( $data['published_at'] ) ) {
            error_log( '[wpids-velocity] try_github_release_timestamp missing published_at for ' . $repo . '@' . $version . ' keys=' . implode( ',', array_keys( is_array( $data ) ? $data : array() ) ) );
            return null;
        }

        $ts = strtotime( $data['published_at'] );
        if ( $ts === false ) {
            return null;
        }

        set_transient( $cache_key, $ts, self::CACHE_TTL );

        return (int) $ts;
    }

    private function resolve_github_repo( string $plugin_file ): ?string {
        $plugins = get_plugins();
        if ( empty( $plugins[ $plugin_file ]['PluginURI'] ?? '' ) ) {
            return null;
        }

        $uri = preg_replace( '#\#.*$#', '', $plugins[ $plugin_file ]['PluginURI'] );
        $uri = rtrim( $uri, '/' );

        if ( ! preg_match( '#^https?://github\.com/([^/]+/[^/]+)(?:/|$)#i', $uri, $m ) ) {
            return null;
        }

        return $m[1];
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

    public function populate_from_plugin_slugs( array $plugin_slugs ): void {
        foreach ( $plugin_slugs as $slug ) {
            if ( empty( $slug ) ) {
                continue;
            }

            $vulnerabilities = $this->fetch_plugin_vulnerabilities( $slug );
            foreach ( $vulnerabilities as $vuln ) {
                $this->record_cve(
                    $slug,
                    $vuln['cve_id'],
                    $vuln['published_date'],
                    $vuln['fixed_version'],
                    $vuln['plugin_file'] ?? ''
                );
            }
        }
    }

    private function fetch_plugin_vulnerabilities( string $plugin_slug ): array {
        $url = self::WPVULN_API_URL . rawurlencode( $plugin_slug );

        $response = wp_remote_get( $url, array(
            'timeout' => 15,
            'headers' => array(
                'User-Agent' => 'wp-insecure-dependency-scanner',
            ),
        ) );

        if ( is_wp_error( $response ) ) {
            return array();
        }

        $code = wp_remote_retrieve_response_code( $response );
        if ( $code !== 200 ) {
            return array();
        }

        $body = wp_remote_retrieve_body( $response );
        $data = json_decode( $body, true );
        if ( ! is_array( $data ) ) {
            return array();
        }

        return $this->parse_vulnerability_response( $data );
    }

    private function parse_vulnerability_response( array $data ): array {
        $vulnerabilities = array();
        $entries = array();

        if ( isset( $data['vulnerabilities'] ) && is_array( $data['vulnerabilities'] ) ) {
            $entries = $data['vulnerabilities'];
        } elseif ( isset( $data['data'] ) && is_array( $data['data'] ) ) {
            $entries = $data['data'];
        } elseif ( ! empty( $data ) ) {
            $entries = is_array( $data ) ? $data : array();
        }

        foreach ( $entries as $entry ) {
            if ( ! is_array( $entry ) ) {
                continue;
            }

            $cve_id = $this->extract_cve_id_from_entry( $entry );
            $published_date = $this->extract_published_date_from_entry( $entry );
            $fixed_version = $this->extract_fixed_version_from_entry( $entry );

            if ( $cve_id && $published_date && $fixed_version ) {
                $vulnerabilities[] = array(
                    'cve_id'         => $cve_id,
                    'published_date' => $published_date,
                    'fixed_version'  => $fixed_version,
                    'plugin_file'    => $entry['plugin_file'] ?? '',
                );
            }
        }

        return $vulnerabilities;
    }

    private function extract_cve_id_from_entry( array $entry ): string {
        if ( ! empty( $entry['cve']['id'] ) ) {
            return $entry['cve']['id'];
        }
        if ( ! empty( $entry['cve_id'] ) ) {
            return $entry['cve_id'];
        }
        if ( ! empty( $entry['id'] ) && strpos( $entry['id'], 'CVE-' ) === 0 ) {
            return $entry['id'];
        }
        if ( ! empty( $entry['cve'] ) && is_string( $entry['cve'] ) && strpos( $entry['cve'], 'CVE-' ) === 0 ) {
            return $entry['cve'];
        }
        return '';
    }

    private function extract_published_date_from_entry( array $entry ): string {
        if ( ! empty( $entry['published'] ) ) {
            return $entry['published'];
        }
        if ( ! empty( $entry['date'] ) ) {
            return $entry['date'];
        }
        if ( ! empty( $entry['disclosureDate'] ) ) {
            return $entry['disclosureDate'];
        }
        if ( ! empty( $entry['disclosure_date'] ) ) {
            return $entry['disclosure_date'];
        }
        if ( ! empty( $entry['cve']['published'] ) ) {
            return $entry['cve']['published'];
        }
        return '';
    }

    private function extract_fixed_version_from_entry( array $entry ): string {
        if ( ! empty( $entry['fixed_in'] ) ) {
            return $entry['fixed_in'];
        }
        if ( ! empty( $entry['patchedIn'] ) ) {
            return $entry['patchedIn'];
        }
        if ( ! empty( $entry['fixed'] ) ) {
            return $entry['fixed'];
        }
        if ( ! empty( $entry['affected_in'] ) ) {
            return preg_replace( '/^[<>=]+\s*/', '', $entry['affected_in'] );
        }
        return '';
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
