<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Opt-in client for community plugin security ratings:
 *   1. Submits anonymized per-plugin scan summaries to `ingest-plugin-scan` (non-blocking).
 *   2. Fetches batched plugin security ratings from `get-plugin-ratings` (short timeout, graceful fallback).
 *
 * Both operations are disabled by default until explicitly enabled in plugin settings
 * (WordPress.org Guidelines #6 and #7).
 *
 * @since 1.0.0
 */
class CMSS_Ratings_Client {

    const OPTION_SHARE_SUMMARIES = 'cmss_share_scan_summaries';
    const OPTION_RATINGS_ENABLED = 'cmss_community_ratings_enabled';

    const DEFAULT_API_BASE_URL = 'https://api.codemedic.dev/functions/v1';

    const MAX_INGEST_BATCH = 100;
    const MAX_LOOKUP_BATCH = 50;
    const INGEST_TIMEOUT   = 5;
    const LOOKUP_TIMEOUT   = 3;

    const ALLOWED_IMPACT_CATEGORIES = array(
        'account_access',
        'data_leak',
        'financial_theft',
        'ransomware',
        'outage',
        'defacement',
        'supply_chain',
    );

    /**
     * @var string
     */
    private $api_base_url;

    /**
     * @param string|null $api_base_url Optional override for the Supabase Edge Functions base URL.
     */
    public function __construct( $api_base_url = null ) {
        if ( $api_base_url !== null ) {
            $base = (string) $api_base_url;
        } elseif ( defined( 'CMSS_RATINGS_API_URL' ) && CMSS_RATINGS_API_URL ) {
            $base = (string) CMSS_RATINGS_API_URL;
        } else {
            $base = self::DEFAULT_API_BASE_URL;
        }

        if ( function_exists( 'apply_filters' ) ) {
            $base = (string) apply_filters( 'cmss_ratings_api_base_url', $base );
        }

        $this->api_base_url = rtrim( $base, '/' );
    }

    /**
     * Whether the site administrator has opted in to sharing anonymized scan summaries.
     *
     * @return bool
     */
    public function is_sharing_enabled(): bool {
        return (bool) get_option( self::OPTION_SHARE_SUMMARIES, false );
    }

    /**
     * Whether the site administrator has opted in to live community security ratings lookups.
     *
     * @return bool
     */
    public function is_ratings_enabled(): bool {
        return (bool) get_option( self::OPTION_RATINGS_ENABLED, false );
    }

    /**
     * @return string
     */
    public function get_ingest_url(): string {
        return $this->api_base_url !== '' ? $this->api_base_url . '/ingest-plugin-scan' : '';
    }

    /**
     * @return string
     */
    public function get_lookup_url(): string {
        return $this->api_base_url !== '' ? $this->api_base_url . '/get-plugin-ratings' : '';
    }

    /**
     * Normalize a WordPress plugin file path or slug to a lowercase plugin slug.
     *
     * @param string $plugin_file e.g. "akismet/akismet.php" or "akismet".
     * @return string
     */
    public static function normalize_slug( string $plugin_file ): string {
        $slug = dirname( $plugin_file );
        if ( $slug === '.' || $slug === '' || $slug === DIRECTORY_SEPARATOR ) {
            $slug = basename( $plugin_file, '.php' );
        }
        $slug = strtolower( trim( $slug ) );
        return preg_replace( '/[^a-z0-9._-]/', '', $slug );
    }

    /**
     * Sanitize a plugin version string.
     *
     * @param string $version Raw plugin version.
     * @return string
     */
    public static function sanitize_version( string $version ): string {
        $version = trim( $version );
        $version = preg_replace( '/[^a-zA-Z0-9._+\-]/', '', $version );
        return substr( $version, 0, 64 );
    }

    /**
     * Build an anonymized scan summary payload strictly free of URLs, file paths, and secrets.
     *
     * @param array $plugins         Active plugin entries from cmss_get_active_plugins().
     * @param array $classified      Classified Composer CVE findings.
     * @param array $source_findings PHP source findings.
     * @param array $ast_findings    AST scanner findings.
     * @param array $js_findings     JS library findings.
     * @return array
     */
    public function build_scan_payload(
        array $plugins,
        array $classified,
        array $source_findings,
        array $ast_findings,
        array $js_findings
    ): array {
        $by_slug = array();

        foreach ( $plugins as $plugin ) {
            $file = isset( $plugin['file'] ) ? (string) $plugin['file'] : '';
            $slug = $file !== '' ? self::normalize_slug( $file ) : '';
            if ( $slug === '' ) {
                continue;
            }

            $version = isset( $plugin['version'] ) ? self::sanitize_version( (string) $plugin['version'] ) : '';
            if ( $version === '' ) {
                continue;
            }

            $by_slug[ $slug ] = array(
                'plugin_slug'     => $slug,
                'plugin_version'  => $version,
                'critical_count'  => 0,
                'high_count'      => 0,
                'medium_count'    => 0,
                'low_count'       => 0,
                'cve_count'       => 0,
                'ast_count'       => 0,
                'source_count'    => 0,
                'js_count'        => 0,
                'category_counts' => array(),
            );
        }

        foreach ( $classified as $finding ) {
            $slug = $this->extract_finding_slug( $finding );
            if ( ! isset( $by_slug[ $slug ] ) ) {
                continue;
            }
            $by_slug[ $slug ]['cve_count']++;
            $this->tally_finding( $by_slug[ $slug ], $finding );
        }

        foreach ( $source_findings as $finding ) {
            $slug = $this->extract_finding_slug( $finding );
            if ( ! isset( $by_slug[ $slug ] ) ) {
                continue;
            }
            $by_slug[ $slug ]['source_count']++;
            $this->tally_finding( $by_slug[ $slug ], $finding );
        }

        foreach ( $ast_findings as $finding ) {
            $slug = $this->extract_finding_slug( $finding );
            if ( ! isset( $by_slug[ $slug ] ) ) {
                continue;
            }
            $by_slug[ $slug ]['ast_count']++;
            $this->tally_finding( $by_slug[ $slug ], $finding );
        }

        foreach ( $js_findings as $finding ) {
            $slug = $this->extract_finding_slug( $finding );
            if ( ! isset( $by_slug[ $slug ] ) ) {
                continue;
            }
            $by_slug[ $slug ]['js_count']++;
            $this->tally_finding( $by_slug[ $slug ], $finding );
        }

        $plugin_records = array();
        foreach ( $by_slug as $entry ) {
            $critical = $entry['critical_count'];
            $high     = $entry['high_count'];
            $medium   = $entry['medium_count'];
            $low      = $entry['low_count'];

            if ( $critical > 0 || $high > 0 ) {
                $risk_level = 'red';
            } elseif ( $medium > 0 || $low > 0 ) {
                $risk_level = 'yellow';
            } else {
                $risk_level = 'green';
            }

            $penalty = ( $critical * 30 ) + ( $high * 18 ) + ( $medium * 8 ) + ( $low * 3 );
            $score   = round( max( 0.0, min( 100.0, 100.0 - $penalty ) ), 2 );

            $cat_counts = $entry['category_counts'];
            arsort( $cat_counts, SORT_NUMERIC );
            $top_categories = array_slice( array_keys( $cat_counts ), 0, 3 );

            $plugin_records[] = array(
                'plugin_slug'           => $entry['plugin_slug'],
                'plugin_version'        => $entry['plugin_version'],
                'risk_level'            => $risk_level,
                'security_score'        => $score,
                'critical_count'        => $critical,
                'high_count'            => $high,
                'medium_count'          => $medium,
                'low_count'             => $low,
                'cve_count'             => $entry['cve_count'],
                'ast_count'             => $entry['ast_count'],
                'source_count'          => $entry['source_count'],
                'js_count'              => $entry['js_count'],
                'top_impact_categories' => $top_categories,
                'summary_payload'       => array(
                    'category_counts' => $cat_counts,
                ),
            );
        }

        $home = function_exists( 'home_url' ) ? home_url() : '';
        $wp_v = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'version' ) : '';

        return array(
            'site_env_hash'   => cmss_hash( (string) $home ),
            'scanner_version' => defined( 'CMSS_VERSION' ) ? CMSS_VERSION : '1.0.0',
            'wp_version'      => substr( $wp_v, 0, 16 ),
            'php_version'     => substr( PHP_VERSION, 0, 16 ),
            'plugins'         => $plugin_records,
        );
    }

    /**
     * Submit anonymized scan summaries asynchronously (non-blocking) when opted in.
     *
     * @param array $plugins
     * @param array $classified
     * @param array $source_findings
     * @param array $ast_findings
     * @param array $js_findings
     * @return bool True if at least one non-blocking request was dispatched.
     */
    public function submit_scan_summaries(
        array $plugins,
        array $classified,
        array $source_findings,
        array $ast_findings,
        array $js_findings
    ): bool {
        if ( ! $this->is_sharing_enabled() ) {
            return false;
        }

        $url = $this->get_ingest_url();
        if ( $url === '' ) {
            return false;
        }

        $payload = $this->build_scan_payload(
            $plugins,
            $classified,
            $source_findings,
            $ast_findings,
            $js_findings
        );

        if ( empty( $payload['plugins'] ) ) {
            return false;
        }

        $chunks = array_chunk( $payload['plugins'], self::MAX_INGEST_BATCH );
        foreach ( $chunks as $chunk ) {
            $batch = array(
                'site_env_hash'   => $payload['site_env_hash'],
                'scanner_version' => $payload['scanner_version'],
                'wp_version'      => $payload['wp_version'],
                'php_version'     => $payload['php_version'],
                'plugins'         => $chunk,
            );

            wp_remote_post( $url, array(
                'user-agent' => 'CodeMedic-SupplyScope/' . ( defined( 'CMSS_VERSION' ) ? CMSS_VERSION : '1.0.0' ),
                'headers'    => array(
                    'Content-Type' => 'application/json',
                ),
                'body'       => wp_json_encode( $batch ),
                'timeout'    => self::INGEST_TIMEOUT,
                'blocking'   => false,
            ) );
        }

        return true;
    }

    /**
     * Fetch batched security ratings for a list of plugins (up to 50 per request).
     * Degrades gracefully on network errors, timeouts, or 5xx responses by returning an empty array.
     *
     * @param array $plugins List of array( 'slug' => string, 'version' => string ).
     * @return array Map of slug => normalized rating summary array.
     */
    public function fetch_ratings( array $plugins ): array {
        if ( ! $this->is_ratings_enabled() ) {
            return array();
        }

        $url = $this->get_lookup_url();
        if ( $url === '' || empty( $plugins ) ) {
            return array();
        }

        $sanitized = array();
        foreach ( $plugins as $item ) {
            $slug = isset( $item['slug'] ) ? self::normalize_slug( (string) $item['slug'] ) : '';
            if ( $slug === '' ) {
                continue;
            }
            $version = isset( $item['version'] ) ? self::sanitize_version( (string) $item['version'] ) : '';
            $sanitized[ $slug ] = array(
                'slug'    => $slug,
                'version' => $version,
            );
        }

        if ( empty( $sanitized ) ) {
            return array();
        }

        $results = array();
        $chunks  = array_chunk( array_values( $sanitized ), self::MAX_LOOKUP_BATCH );

        foreach ( $chunks as $chunk ) {
            $response = wp_remote_post( $url, array(
                'user-agent' => 'CodeMedic-SupplyScope/' . ( defined( 'CMSS_VERSION' ) ? CMSS_VERSION : '1.0.0' ),
                'headers'    => array(
                    'Content-Type' => 'application/json',
                ),
                'body'       => wp_json_encode( array( 'plugins' => $chunk ) ),
                'timeout'    => self::LOOKUP_TIMEOUT,
            ) );

            if ( is_wp_error( $response ) ) {
                continue;
            }

            $code = (int) wp_remote_retrieve_response_code( $response );
            if ( $code < 200 || $code >= 300 ) {
                continue;
            }

            $raw_body = wp_remote_retrieve_body( $response );
            $decoded  = json_decode( (string) $raw_body, true );
            if ( ! is_array( $decoded ) || ! isset( $decoded['ratings'] ) || ! is_array( $decoded['ratings'] ) ) {
                continue;
            }

            foreach ( $decoded['ratings'] as $slug => $rating ) {
                if ( ! is_array( $rating ) ) {
                    continue;
                }
                $clean_slug = self::normalize_slug( (string) $slug );
                if ( $clean_slug === '' ) {
                    continue;
                }
                $results[ $clean_slug ] = $this->normalize_rating( $rating );
            }
        }

        return $results;
    }

    /**
     * Normalize a single rating response object from `get-plugin-ratings`.
     *
     * @param array $rating
     * @return array
     */
    private function normalize_rating( array $rating ): array {
        $match_type = isset( $rating['match_type'] ) ? (string) $rating['match_type'] : 'unscanned';
        if ( ! in_array( $match_type, array( 'exact', 'stale_version', 'unscanned' ), true ) ) {
            $match_type = 'unscanned';
        }

        $risk_level = isset( $rating['risk_level'] ) ? (string) $rating['risk_level'] : 'unknown';
        if ( ! in_array( $risk_level, array( 'green', 'yellow', 'red', 'unknown' ), true ) ) {
            $risk_level = 'unknown';
        }

        $counts_raw = isset( $rating['counts'] ) && is_array( $rating['counts'] ) ? $rating['counts'] : array();
        $counts     = array(
            'critical' => isset( $counts_raw['critical'] ) ? (float) $counts_raw['critical'] : 0.0,
            'high'     => isset( $counts_raw['high'] ) ? (float) $counts_raw['high'] : 0.0,
            'medium'   => isset( $counts_raw['medium'] ) ? (float) $counts_raw['medium'] : 0.0,
            'low'      => isset( $counts_raw['low'] ) ? (float) $counts_raw['low'] : 0.0,
            'cve'      => isset( $counts_raw['cve'] ) ? (float) $counts_raw['cve'] : 0.0,
            'ast'      => isset( $counts_raw['ast'] ) ? (float) $counts_raw['ast'] : 0.0,
            'source'   => isset( $counts_raw['source'] ) ? (float) $counts_raw['source'] : 0.0,
            'js'       => isset( $counts_raw['js'] ) ? (float) $counts_raw['js'] : 0.0,
        );

        $categories = array();
        if ( isset( $rating['top_impact_categories'] ) && is_array( $rating['top_impact_categories'] ) ) {
            foreach ( $rating['top_impact_categories'] as $cat ) {
                if ( is_string( $cat ) && in_array( $cat, self::ALLOWED_IMPACT_CATEGORIES, true ) ) {
                    $categories[] = $cat;
                }
            }
        }

        return array(
            'match_type'            => $match_type,
            'requested_version'     => isset( $rating['requested_version'] ) ? self::sanitize_version( (string) $rating['requested_version'] ) : '',
            'scanned_version'       => isset( $rating['scanned_version'] ) && $rating['scanned_version'] !== null
                ? self::sanitize_version( (string) $rating['scanned_version'] )
                : null,
            'risk_level'            => $risk_level,
            'avg_security_score'    => isset( $rating['avg_security_score'] ) && $rating['avg_security_score'] !== null
                ? (float) $rating['avg_security_score']
                : null,
            'counts'                => $counts,
            'top_impact_categories' => $categories,
            'scan_count'            => isset( $rating['scan_count'] ) ? max( 0, (int) $rating['scan_count'] ) : 0,
            'unique_sites'          => isset( $rating['unique_sites'] ) ? max( 0, (int) $rating['unique_sites'] ) : 0,
            'last_scanned_at'       => isset( $rating['last_scanned_at'] ) && is_string( $rating['last_scanned_at'] )
                ? $rating['last_scanned_at']
                : null,
        );
    }

    /**
     * Extract normalized plugin slug from a finding array.
     *
     * @param array $finding
     * @return string
     */
    private function extract_finding_slug( array $finding ): string {
        if ( isset( $finding['plugin'] ) && is_string( $finding['plugin'] ) ) {
            return self::normalize_slug( $finding['plugin'] );
        }
        return '';
    }

    /**
     * Increment severity and impact category counters for a finding.
     *
     * @param array $bucket
     * @param array $finding
     * @return void
     */
    private function tally_finding( array &$bucket, array $finding ): void {
        $bi   = isset( $finding['business_impact'] ) && is_array( $finding['business_impact'] ) ? $finding['business_impact'] : array();
        $risk = '';
        if ( isset( $finding['risk'] ) && is_string( $finding['risk'] ) && $finding['risk'] !== '' ) {
            $risk = strtolower( $finding['risk'] );
        } elseif ( isset( $bi['risk'] ) && is_string( $bi['risk'] ) && $bi['risk'] !== '' ) {
            $risk = strtolower( $bi['risk'] );
        } elseif ( isset( $finding['severity'] ) && is_string( $finding['severity'] ) && $finding['severity'] !== '' ) {
            $risk = strtolower( $finding['severity'] );
        }

        if ( $risk === 'critical' ) {
            $bucket['critical_count']++;
        } elseif ( $risk === 'high' ) {
            $bucket['high_count']++;
        } elseif ( $risk === 'medium' || $risk === 'moderate' ) {
            $bucket['medium_count']++;
        } else {
            $bucket['low_count']++;
        }

        $cats = array();
        if ( isset( $bi['categories'] ) && is_array( $bi['categories'] ) ) {
            $cats = $bi['categories'];
        } elseif ( isset( $finding['categories'] ) && is_array( $finding['categories'] ) ) {
            $cats = $finding['categories'];
        } elseif ( isset( $bi['top_category'] ) && is_string( $bi['top_category'] ) ) {
            $cats = array( $bi['top_category'] );
        }

        foreach ( $cats as $cat ) {
            if ( is_string( $cat ) && in_array( $cat, self::ALLOWED_IMPACT_CATEGORIES, true ) ) {
                if ( ! isset( $bucket['category_counts'][ $cat ] ) ) {
                    $bucket['category_counts'][ $cat ] = 0;
                }
                $bucket['category_counts'][ $cat ]++;
            }
        }
    }
}
