<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Patch_Velocity {

    const CACHE_TTL = DAY_IN_SECONDS;
    const WP_API_URL = 'https://api.wordpress.org/plugins/info/1.0/';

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
        string $fixed_version
    ): void {
        $this->records[] = array(
            'plugin_slug'    => $plugin_slug,
            'cve_id'         => $cve_id,
            'published_date' => $published_date,
            'fixed_version'  => $fixed_version,
        );
    }

    public function calculate_scores(): array {
        $vendor_groups = $this->group_by_vendor();

        foreach ( $vendor_groups as $vendor_slug => $plugins ) {
            $all_patch_times = array();

            foreach ( $plugins as $plugin_slug => $cves ) {
                foreach ( $cves as $cve ) {
                    $patch_time = $this->calculate_patch_time(
                        $cve['published_date'],
                        $cve['fixed_version'],
                        $plugin_slug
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
                'label' => __( 'No data', 'wp-insecure-dependency-scanner' ),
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
                    __( 'Median patch time: %1$s hours', 'wp-insecure-dependency-scanner' ),
                    $hours
                ),
            );
        }

        if ( $hours <= $thresholds['yellow'] ) {
            return array(
                'color' => 'yellow',
                'label' => sprintf(
                    __( '~%1$s days', 'wp-insecure-dependency-scanner' ),
                    round( $hours / 24, 1 )
                ),
                'title' => sprintf(
                    __( 'Median patch time: %1$s hours (%2$s days)', 'wp-insecure-dependency-scanner' ),
                    $hours,
                    round( $hours / 24, 1 )
                ),
            );
        }

        return array(
            'color' => 'red',
            'label' => sprintf(
                __( '~%1$s days', 'wp-insecure-dependency-scanner' ),
                round( $hours / 24, 1 )
            ),
            'title' => sprintf(
                __( 'Median patch time: %1$s hours (%2$s days) — consider replacing', 'wp-insecure-dependency-scanner' ),
                $hours,
                round( $hours / 24, 1 )
            ),
        );
    }

    private function calculate_patch_time(
        string $published_date,
        string $fixed_version,
        string $plugin_slug
    ): ?float {
        $disclosure_ts = strtotime( $published_date );
        if ( $disclosure_ts === false ) {
            return null;
        }

        $fix_release_ts = $this->get_version_release_timestamp( $plugin_slug, $fixed_version );
        if ( $fix_release_ts === null ) {
            return null;
        }

        $diff_seconds = $fix_release_ts - $disclosure_ts;
        if ( $diff_seconds < 0 ) {
            $diff_seconds = 0;
        }

        return $diff_seconds / 3600;
    }

    private function get_version_release_timestamp( string $plugin_slug, string $version ): ?int {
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
