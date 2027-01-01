<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * Displays opt-in community security rating badges and accessible hover/focus
 * summary popups on the WordPress Add Plugins screen (`plugin-install.php`).
 *
 * WordPress.org compliance:
 * - Opt-in gated (off by default until enabled in plugin settings).
 * - Compact badges scoped strictly to `plugin-install.php`; never hides, filters,
 *   or reorders WordPress.org search results; no upsells or ads.
 * - Framed objectively as automated static/CVE scan summaries.
 * - Local CSS/JS assets only; all output escaped late.
 *
 * @since 1.0.0
 */
class CMSS_Plugin_Install_Ratings {

    const TRANSIENT_PREFIX    = 'cmss_rating_';
    const TTL_SCANNED         = 21600; // 6 hours
    const TTL_UNSCANNED       = 3600;  // 1 hour
    const SETTINGS_ACTION     = 'cmss_save_ratings_settings';
    const SETTINGS_NONCE      = 'cmss_save_ratings_settings_nonce';

    /**
     * @var CMSS_Ratings_Client
     */
    private $client;

    /**
     * In-memory cache for the current request: "slug|version" => rating array.
     *
     * @var array
     */
    private $request_cache = array();

    /**
     * @param CMSS_Ratings_Client|null $client Optional client instance for testing.
     */
    public function __construct( $client = null ) {
        $this->client = $client instanceof CMSS_Ratings_Client ? $client : new CMSS_Ratings_Client();
    }

    /**
     * Register WordPress hooks.
     *
     * @return void
     */
    public function register_hooks(): void {
        add_filter( 'plugins_api_result', array( $this, 'prefetch_ratings' ), 10, 3 );
        add_filter( 'plugin_install_action_links', array( $this, 'add_rating_badge' ), 20, 2 );
        add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
        add_action( 'admin_post_' . self::SETTINGS_ACTION, array( $this, 'handle_save_settings' ) );
    }

    /**
     * Build a safe, deterministic transient key for a (slug, version) pair.
     *
     * @param string $slug
     * @param string $version
     * @return string
     */
    public static function transient_key( string $slug, string $version ): string {
        $clean_slug    = CMSS_Ratings_Client::normalize_slug( $slug );
        $clean_version = CMSS_Ratings_Client::sanitize_version( $version );
        return self::TRANSIENT_PREFIX . md5( $clean_slug . '|' . $clean_version );
    }

    /**
     * Enqueue lightweight badge CSS/JS strictly on `plugin-install.php` when opted in.
     *
     * @param string $hook Current admin page hook suffix.
     * @return void
     */
    public function enqueue_assets( $hook ): void {
        if ( $hook !== 'plugin-install.php' ) {
            return;
        }

        if ( ! $this->client->is_ratings_enabled() ) {
            return;
        }

        wp_enqueue_style(
            'cmss-plugin-install-ratings',
            plugins_url( 'admin/css/plugin-install-ratings.css', CMSS_PLUGIN_FILE ),
            array( 'dashicons' ),
            CMSS_VERSION
        );

        wp_enqueue_script(
            'cmss-plugin-install-ratings',
            plugins_url( 'admin/js/plugin-install-ratings.js', CMSS_PLUGIN_FILE ),
            array(),
            CMSS_VERSION,
            true
        );
    }

    /**
     * Batch-prefetch ratings for all plugins returned by `query_plugins` on `plugin-install.php`.
     * Uses WordPress transients (6h scanned / 1h unscanned) and issues at most 1 HTTP call for misses.
     *
     * @param object|WP_Error $res    WordPress.org API response.
     * @param string          $action API action name.
     * @param object|array    $args   Query arguments.
     * @return object|WP_Error Unmodified $res.
     */
    public function prefetch_ratings( $res, $action, $args ) {
        if ( $action !== 'query_plugins' ) {
            return $res;
        }

        // Skip Block Directory searches and REST API calls that do not render plugin-install cards.
        if ( ( defined( 'REST_REQUEST' ) && REST_REQUEST )
            || ( is_object( $args ) && ! empty( $args->block ) )
            || ( is_array( $args ) && ! empty( $args['block'] ) ) ) {
            return $res;
        }

        if ( ! $this->client->is_ratings_enabled() ) {
            return $res;
        }

        if ( is_wp_error( $res ) || ! is_object( $res ) || empty( $res->plugins ) || ! is_array( $res->plugins ) ) {
            return $res;
        }

        $misses = array();
        foreach ( $res->plugins as $plugin ) {
            $slug    = '';
            $version = '';

            if ( is_array( $plugin ) ) {
                $slug    = isset( $plugin['slug'] ) ? CMSS_Ratings_Client::normalize_slug( (string) $plugin['slug'] ) : '';
                $version = isset( $plugin['version'] ) ? CMSS_Ratings_Client::sanitize_version( (string) $plugin['version'] ) : '';
            } elseif ( is_object( $plugin ) ) {
                $slug    = isset( $plugin->slug ) ? CMSS_Ratings_Client::normalize_slug( (string) $plugin->slug ) : '';
                $version = isset( $plugin->version ) ? CMSS_Ratings_Client::sanitize_version( (string) $plugin->version ) : '';
            }

            if ( $slug === '' ) {
                continue;
            }

            $mem_key = $slug . '|' . $version;
            if ( isset( $this->request_cache[ $mem_key ] ) ) {
                continue;
            }

            $cached = get_transient( self::transient_key( $slug, $version ) );
            if ( is_array( $cached ) && isset( $cached['match_type'] ) ) {
                $this->request_cache[ $mem_key ] = $cached;
                continue;
            }

            $misses[ $slug ] = array(
                'slug'    => $slug,
                'version' => $version,
            );
        }

        if ( empty( $misses ) ) {
            return $res;
        }

        $fetched = $this->client->fetch_ratings( array_values( $misses ) );
        if ( empty( $fetched ) ) {
            foreach ( $misses as $slug => $meta ) {
                $mem_key = $slug . '|' . $meta['version'];
                $this->request_cache[ $mem_key ] = array(
                    'match_type'            => 'unavailable',
                    'requested_version'     => $meta['version'],
                    'scanned_version'       => null,
                    'risk_level'            => 'unknown',
                    'avg_security_score'    => null,
                    'counts'                => array(),
                    'top_impact_categories' => array(),
                    'scan_count'            => 0,
                    'unique_sites'          => 0,
                    'last_scanned_at'       => null,
                );
            }
            return $res;
        }

        foreach ( $misses as $slug => $meta ) {
            if ( ! isset( $fetched[ $slug ] ) || ! is_array( $fetched[ $slug ] ) ) {
                continue;
            }

            $rating  = $fetched[ $slug ];
            $version = $meta['version'];
            $mem_key = $slug . '|' . $version;
            $ttl     = ( isset( $rating['match_type'] ) && $rating['match_type'] === 'unscanned' )
                ? self::TTL_UNSCANNED
                : self::TTL_SCANNED;

            $this->request_cache[ $mem_key ] = $rating;
            set_transient( self::transient_key( $slug, $version ), $rating, $ttl );
        }

        return $res;
    }

    /**
     * Append a compact security rating badge and accessible summary popup to each plugin card.
     *
     * @param array $action_links Existing plugin card action links.
     * @param array $plugin       Plugin data array from WP_Plugin_Install_List_Table.
     * @return array
     */
    public function add_rating_badge( $action_links, $plugin ) {
        if ( ! is_array( $action_links ) || ! is_array( $plugin ) ) {
            return $action_links;
        }

        if ( ! $this->client->is_ratings_enabled() ) {
            return $action_links;
        }

        $slug    = isset( $plugin['slug'] ) ? CMSS_Ratings_Client::normalize_slug( (string) $plugin['slug'] ) : '';
        $version = isset( $plugin['version'] ) ? CMSS_Ratings_Client::sanitize_version( (string) $plugin['version'] ) : '';

        if ( $slug === '' ) {
            return $action_links;
        }

        $rating = $this->get_cached_rating( $slug, $version );
        $action_links[] = $this->render_badge_html( $slug, $version, $rating );

        return $action_links;
    }

    /**
     * Retrieve a rating from the in-memory request cache or WordPress transient cache.
     *
     * @param string $slug
     * @param string $version
     * @return array
     */
    public function get_cached_rating( string $slug, string $version ): array {
        $mem_key = $slug . '|' . $version;
        if ( isset( $this->request_cache[ $mem_key ] ) ) {
            return $this->request_cache[ $mem_key ];
        }

        $cached = get_transient( self::transient_key( $slug, $version ) );
        if ( is_array( $cached ) && isset( $cached['match_type'] ) ) {
            $this->request_cache[ $mem_key ] = $cached;
            return $cached;
        }

        return array(
            'match_type'            => 'unscanned',
            'requested_version'     => $version,
            'scanned_version'       => null,
            'risk_level'            => 'unknown',
            'avg_security_score'    => null,
            'counts'                => array(
                'critical' => 0,
                'high'     => 0,
                'medium'   => 0,
                'low'      => 0,
                'cve'      => 0,
                'ast'      => 0,
                'source'   => 0,
                'js'       => 0,
            ),
            'top_impact_categories' => array(),
            'scan_count'            => 0,
            'unique_sites'          => 0,
            'last_scanned_at'       => null,
        );
    }

    /**
     * Render the escaped badge button and accessible tooltip popup markup.
     *
     * @param string $slug
     * @param string $version
     * @param array  $rating
     * @return string
     */
    public function render_badge_html( string $slug, string $version, array $rating ): string {
        $match_type = isset( $rating['match_type'] ) ? (string) $rating['match_type'] : 'unscanned';
        $risk_level = isset( $rating['risk_level'] ) ? (string) $rating['risk_level'] : 'unknown';

        if ( ! in_array( $risk_level, array( 'green', 'yellow', 'red', 'unknown' ), true ) ) {
            $risk_level = 'unknown';
        }

        $is_stale       = ( $match_type === 'stale_version' );
        $is_unavailable = ( $match_type === 'unavailable' );
        $is_unscanned   = ( $match_type === 'unscanned' || $is_unavailable || $risk_level === 'unknown' );

        $scanned_version   = isset( $rating['scanned_version'] ) && is_string( $rating['scanned_version'] ) ? $rating['scanned_version'] : '';
        $requested_version = $version !== '' ? $version : ( isset( $rating['requested_version'] ) ? (string) $rating['requested_version'] : '' );

        $risk_labels = array(
            'green'   => __( 'Clean', 'codemedic-supplyscope' ),
            'yellow'  => __( 'Medium Risk', 'codemedic-supplyscope' ),
            'red'     => __( 'High Risk', 'codemedic-supplyscope' ),
            'unknown' => __( 'Unscanned', 'codemedic-supplyscope' ),
        );

        $badge_label = $is_unscanned ? '?' : $risk_labels[ $risk_level ];
        $tooltip_id  = 'cmss-rating-tip-' . md5( $slug . '|' . $requested_version );

        $badge_classes = array(
            'cmss-rating-badge',
            'cmss-rating-badge--' . ( $is_unscanned ? 'unknown' : $risk_level ),
        );
        if ( $is_stale ) {
            $badge_classes[] = 'cmss-rating-badge--stale';
        }

        $stale_notice = '';
        if ( $is_stale && $scanned_version !== '' ) {
            if ( $requested_version !== '' ) {
                $stale_notice = sprintf(
                    /* translators: 1: scanned version, 2: current WP.org version */
                    __( 'Based on v%1$s — does not cover v%2$s yet', 'codemedic-supplyscope' ),
                    $scanned_version,
                    $requested_version
                );
            } else {
                $stale_notice = sprintf(
                    /* translators: %s: scanned version */
                    __( 'Based on older version v%s', 'codemedic-supplyscope' ),
                    $scanned_version
                );
            }
        }

        $aria_label = $is_unavailable
            ? __( 'Security scan summary: Rating service temporarily unavailable', 'codemedic-supplyscope' )
            : ( $is_unscanned
                ? __( 'Security scan summary: Not yet scanned', 'codemedic-supplyscope' )
                : sprintf(
                    /* translators: %s: risk level label */
                    __( 'Automated security scan summary: %s', 'codemedic-supplyscope' ),
                    $badge_label . ( $stale_notice !== '' ? ' (' . $stale_notice . ')' : '' )
                ) );

        $html  = '<span class="cmss-rating-wrap" data-cmss-slug="' . esc_attr( $slug ) . '">';
        $html .= '<button type="button" class="' . esc_attr( implode( ' ', $badge_classes ) ) . '"';
        $html .= ' aria-describedby="' . esc_attr( $tooltip_id ) . '"';
        $html .= ' aria-expanded="false"';
        $html .= ' aria-label="' . esc_attr( $aria_label ) . '">';
        $html .= '<span class="cmss-rating-dot" aria-hidden="true"></span>';
        $html .= '<span class="cmss-rating-text">' . esc_html( $badge_label ) . '</span>';
        if ( $is_stale ) {
            $html .= '<span class="dashicons dashicons-clock cmss-rating-stale-icon" aria-hidden="true" title="' . esc_attr( $stale_notice ) . '"></span>';
        }
        $html .= '</button>';

        if ( $is_stale && $stale_notice !== '' ) {
            $html .= '<span class="cmss-rating-stale-inline">' . esc_html( $stale_notice ) . '</span>';
        }

        $html .= $this->render_popup_html( $tooltip_id, $requested_version, $rating, $risk_labels, $stale_notice );
        $html .= '</span>';

        return $html;
    }

    /**
     * Render the accessible tooltip popup HTML.
     *
     * @param string $tooltip_id
     * @param string $requested_version
     * @param array  $rating
     * @param array  $risk_labels
     * @param string $stale_notice
     * @return string
     */
    private function render_popup_html(
        string $tooltip_id,
        string $requested_version,
        array $rating,
        array $risk_labels,
        string $stale_notice
    ): string {
        $match_type     = isset( $rating['match_type'] ) ? (string) $rating['match_type'] : 'unscanned';
        $risk_level     = isset( $rating['risk_level'] ) ? (string) $rating['risk_level'] : 'unknown';
        $is_unavailable = ( $match_type === 'unavailable' );
        $is_unscanned   = ( $match_type === 'unscanned' || $is_unavailable || $risk_level === 'unknown' );

        $html  = '<div id="' . esc_attr( $tooltip_id ) . '" class="cmss-rating-popup" role="tooltip" hidden>';
        $html .= '<div class="cmss-rating-popup__header">';
        $html .= '<strong>' . esc_html__( 'Automated Scan Summary', 'codemedic-supplyscope' ) . '</strong>';

        if ( ! $is_unscanned ) {
            $score_text = isset( $rating['avg_security_score'] ) && $rating['avg_security_score'] !== null
                ? sprintf( '%s/100', number_format( (float) $rating['avg_security_score'], 1 ) )
                : '';
            $label_text = isset( $risk_labels[ $risk_level ] ) ? $risk_labels[ $risk_level ] : $risk_labels['unknown'];
            $html .= '<span class="cmss-rating-popup__pill cmss-rating-popup__pill--' . esc_attr( $risk_level ) . '">';
            $html .= esc_html( $label_text . ( $score_text !== '' ? ' · ' . $score_text : '' ) );
            $html .= '</span>';
        }
        $html .= '</div>';

        if ( $is_unscanned ) {
            $html .= '<p class="cmss-rating-popup__empty">';
            if ( $is_unavailable ) {
                $html .= esc_html__( 'Security rating service is temporarily unavailable. Plugin search is unaffected; try again shortly.', 'codemedic-supplyscope' );
            } else {
                $html .= esc_html__( 'No automated scan data exists for this plugin yet. Ratings reflect community static analysis and CVE checks rather than a security guarantee.', 'codemedic-supplyscope' );
            }
            $html .= '</p>';
            $html .= '</div>';
            return $html;
        }

        // Version coverage line
        $scanned_version = isset( $rating['scanned_version'] ) && is_string( $rating['scanned_version'] ) ? $rating['scanned_version'] : '';
        if ( $match_type === 'stale_version' && $stale_notice !== '' ) {
            $html .= '<p class="cmss-rating-popup__version cmss-rating-popup__version--stale">';
            $html .= esc_html( $stale_notice );
            $html .= '</p>';
        } elseif ( $scanned_version !== '' ) {
            $html .= '<p class="cmss-rating-popup__version">';
            $html .= esc_html(
                sprintf(
                    /* translators: %s: plugin version */
                    __( 'Exact version match: v%s', 'codemedic-supplyscope' ),
                    $scanned_version
                )
            );
            $html .= '</p>';
        }

        $counts = isset( $rating['counts'] ) && is_array( $rating['counts'] ) ? $rating['counts'] : array();
        $html .= '<div class="cmss-rating-popup__section">';
        $html .= '<div class="cmss-rating-popup__section-title">' . esc_html__( 'Averaged Findings by Severity', 'codemedic-supplyscope' ) . '</div>';
        $html .= '<div class="cmss-rating-popup__grid">';
        $html .= '<span>' . esc_html__( 'Critical', 'codemedic-supplyscope' ) . ': <strong>' . esc_html( $this->format_avg( $counts['critical'] ?? 0 ) ) . '</strong></span>';
        $html .= '<span>' . esc_html__( 'High', 'codemedic-supplyscope' ) . ': <strong>' . esc_html( $this->format_avg( $counts['high'] ?? 0 ) ) . '</strong></span>';
        $html .= '<span>' . esc_html__( 'Medium', 'codemedic-supplyscope' ) . ': <strong>' . esc_html( $this->format_avg( $counts['medium'] ?? 0 ) ) . '</strong></span>';
        $html .= '<span>' . esc_html__( 'Low', 'codemedic-supplyscope' ) . ': <strong>' . esc_html( $this->format_avg( $counts['low'] ?? 0 ) ) . '</strong></span>';
        $html .= '</div>';
        $html .= '</div>';

        $html .= '<div class="cmss-rating-popup__section">';
        $html .= '<div class="cmss-rating-popup__section-title">' . esc_html__( 'Scanner Breakdown', 'codemedic-supplyscope' ) . '</div>';
        $html .= '<div class="cmss-rating-popup__grid">';
        $html .= '<span>' . esc_html__( 'Composer CVEs', 'codemedic-supplyscope' ) . ': <strong>' . esc_html( $this->format_avg( $counts['cve'] ?? 0 ) ) . '</strong></span>';
        $html .= '<span>' . esc_html__( 'AST', 'codemedic-supplyscope' ) . ': <strong>' . esc_html( $this->format_avg( $counts['ast'] ?? 0 ) ) . '</strong></span>';
        $html .= '<span>' . esc_html__( 'PHP Source', 'codemedic-supplyscope' ) . ': <strong>' . esc_html( $this->format_avg( $counts['source'] ?? 0 ) ) . '</strong></span>';
        $html .= '<span>' . esc_html__( 'JS', 'codemedic-supplyscope' ) . ': <strong>' . esc_html( $this->format_avg( $counts['js'] ?? 0 ) ) . '</strong></span>';
        $html .= '</div>';
        $html .= '</div>';

        $categories = isset( $rating['top_impact_categories'] ) && is_array( $rating['top_impact_categories'] )
            ? $rating['top_impact_categories']
            : array();
        if ( ! empty( $categories ) ) {
            $labels = array();
            foreach ( $categories as $cat ) {
                if ( class_exists( 'CMSS_Impact_Classifier' ) && isset( CMSS_Impact_Classifier::IMPACT_CATEGORIES[ $cat ]['label'] ) ) {
                    $labels[] = CMSS_Impact_Classifier::IMPACT_CATEGORIES[ $cat ]['label'];
                } else {
                    $labels[] = ucwords( str_replace( '_', ' ', (string) $cat ) );
                }
            }
            $html .= '<div class="cmss-rating-popup__section">';
            $html .= '<div class="cmss-rating-popup__section-title">' . esc_html__( 'Top Impact Categories', 'codemedic-supplyscope' ) . '</div>';
            $html .= '<div class="cmss-rating-popup__tags">';
            foreach ( $labels as $label ) {
                $html .= '<span class="cmss-rating-popup__tag">' . esc_html( $label ) . '</span>';
            }
            $html .= '</div>';
            $html .= '</div>';
        }

        $scan_count   = isset( $rating['scan_count'] ) ? (int) $rating['scan_count'] : 0;
        $unique_sites = isset( $rating['unique_sites'] ) ? (int) $rating['unique_sites'] : 0;
        $last_scanned = isset( $rating['last_scanned_at'] ) && is_string( $rating['last_scanned_at'] )
            ? substr( $rating['last_scanned_at'], 0, 10 )
            : __( 'Unknown', 'codemedic-supplyscope' );

        $html .= '<div class="cmss-rating-popup__footer">';
        $html .= esc_html(
            sprintf(
                /* translators: 1: scan count, 2: unique sites, 3: date string */
                __( '%1$d scans · %2$d sites · Last scanned %3$s', 'codemedic-supplyscope' ),
                $scan_count,
                $unique_sites,
                $last_scanned
            )
        );
        $html .= '<br>' . esc_html__( 'Automated static/CVE scan summary — not a security or compliance guarantee.', 'codemedic-supplyscope' );
        $html .= '</div>';

        $html .= '</div>';

        return $html;
    }

    /**
     * Format an averaged finding count cleanly (e.g. 0 -> "0", 1.5 -> "1.5").
     *
     * @param float|int $value
     * @return string
     */
    private function format_avg( $value ): string {
        $num = (float) $value;
        if ( abs( $num - round( $num ) ) < 0.005 ) {
            return (string) (int) round( $num );
        }
        return number_format( $num, 1 );
    }

    /**
     * Handle POST submission for the opt-in community ratings settings form.
     *
     * @return void
     */
    public function handle_save_settings(): void {
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( esc_html__( 'Insufficient permissions.', 'codemedic-supplyscope' ), 403 );
        }

        check_admin_referer( self::SETTINGS_ACTION, self::SETTINGS_NONCE );

        $ratings_enabled = ! empty( $_POST[ CMSS_Ratings_Client::OPTION_RATINGS_ENABLED ] ) ? 1 : 0;
        $share_summaries = ! empty( $_POST[ CMSS_Ratings_Client::OPTION_SHARE_SUMMARIES ] ) ? 1 : 0;

        update_option( CMSS_Ratings_Client::OPTION_RATINGS_ENABLED, $ratings_enabled );
        update_option( CMSS_Ratings_Client::OPTION_SHARE_SUMMARIES, $share_summaries );

        $redirect = add_query_arg(
            array(
                'page'                   => 'codemedic-supplyscope',
                'cmss_settings_updated'  => '1',
            ),
            admin_url( 'plugins.php' )
        );
        wp_safe_redirect( $redirect );
        exit;
    }

    /**
     * Render the opt-in Community Security Ratings settings card on the plugin admin screen.
     *
     * @return void
     */
    public static function render_settings_card(): void {
        $ratings_enabled = (bool) get_option( CMSS_Ratings_Client::OPTION_RATINGS_ENABLED, false );
        $share_summaries = (bool) get_option( CMSS_Ratings_Client::OPTION_SHARE_SUMMARIES, false );
        $updated         = isset( $_GET['cmss_settings_updated'] ) && $_GET['cmss_settings_updated'] === '1';
        ?>
        <div class="cmss-settings-card" style="margin-top:20px;padding:16px 20px;background:#fff;border:1px solid #c3c4c7;border-radius:4px;max-width:780px;">
            <h2 style="margin-top:0;"><?php esc_html_e( 'Community Security Ratings (Optional, Opt-In)', 'codemedic-supplyscope' ); ?></h2>
            <?php if ( $updated ) : ?>
                <div class="notice notice-success inline"><p><?php esc_html_e( 'Community security rating settings saved.', 'codemedic-supplyscope' ); ?></p></div>
            <?php endif; ?>
            <p class="description">
                <?php esc_html_e( 'Both options are disabled by default. Ratings represent automated static and CVE scan summaries, not security or compliance guarantees.', 'codemedic-supplyscope' ); ?>
            </p>
            <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                <input type="hidden" name="action" value="<?php echo esc_attr( self::SETTINGS_ACTION ); ?>">
                <?php wp_nonce_field( self::SETTINGS_ACTION, self::SETTINGS_NONCE ); ?>
                <p>
                    <label>
                        <input type="checkbox"
                               name="<?php echo esc_attr( CMSS_Ratings_Client::OPTION_RATINGS_ENABLED ); ?>"
                               value="1"
                               <?php checked( $ratings_enabled ); ?>>
                        <strong><?php esc_html_e( 'Show community security rating badges on Plugins > Add New', 'codemedic-supplyscope' ); ?></strong>
                    </label>
                    <br>
                    <span class="description">
                        <?php esc_html_e( 'Sends only the plugin slugs and version numbers displayed on the Add Plugins screen to fetch batched scan summaries.', 'codemedic-supplyscope' ); ?>
                    </span>
                </p>
                <p>
                    <label>
                        <input type="checkbox"
                               name="<?php echo esc_attr( CMSS_Ratings_Client::OPTION_SHARE_SUMMARIES ); ?>"
                               value="1"
                               <?php checked( $share_summaries ); ?>>
                        <strong><?php esc_html_e( 'Share anonymized plugin scan summaries after scans', 'codemedic-supplyscope' ); ?></strong>
                    </label>
                    <br>
                    <span class="description">
                        <?php esc_html_e( 'Submits anonymized finding counts and an irreversible site hash. Site URLs, file paths, and code or secret snippets are never sent.', 'codemedic-supplyscope' ); ?>
                    </span>
                </p>
                <p>
                    <button type="submit" class="button button-secondary">
                        <?php esc_html_e( 'Save Rating Settings', 'codemedic-supplyscope' ); ?>
                    </button>
                </p>
            </form>
        </div>
        <?php
    }
}
