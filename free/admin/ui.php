<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * CMSS_Admin class.
 *
 * @since 1.0.0
 */
class CMSS_Admin {

    private $available_patches = array();
    private $source_findings = array();
    private $js_findings = array();
    private $ast_findings = array();
    private $scan_log = array();
    private $plugin_data = array();

    /**
     * @since 1.0.0
     */
    public function __construct() {
        add_action( 'admin_menu', array( $this, 'add_menu_page' ) );
        add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
        add_action( 'wp_ajax_cmss_set_view', array( $this, 'ajax_set_view' ) );
        add_action( 'wp_ajax_cmss_scan_plugin', array( $this, 'ajax_scan_plugin' ) );
        add_action( 'wp_ajax_cmss_scan_status', array( $this, 'ajax_scan_status' ) );
        add_filter( 'plugin_action_links', array( $this, 'add_plugin_scan_link' ), 10, 2 );
        add_action( 'admin_notices', array( $this, 'render_scan_notice' ) );
    }

    private function load_scan_data() {
        if ( ! empty( $this->scan_log ) ) {
            return;
        }

        $this->available_patches = get_option( 'cmss_available_patches', array() );
        if ( ! is_array( $this->available_patches ) ) {
            $this->available_patches = array();
        }

        $this->source_findings = get_option( 'cmss_source_findings', array() );
        if ( ! is_array( $this->source_findings ) ) {
            $this->source_findings = array();
        }

        $this->ast_findings = get_option( 'cmss_ast_findings', array() );
        if ( ! is_array( $this->ast_findings ) ) {
            $this->ast_findings = array();
        }

        $this->js_findings = get_option( 'cmss_js_findings', array() );
        if ( ! is_array( $this->js_findings ) ) {
            $this->js_findings = array();
        }

        $this->scan_log = get_option( 'cmss_scan_log', array() );
        if ( ! is_array( $this->scan_log ) ) {
            $this->scan_log = array();
        }

        $this->plugin_data = array();
        if ( ! empty( $this->scan_log ) ) {
            $latest = end( $this->scan_log );
            $this->plugin_data = isset( $latest['plugins'] ) && is_array( $latest['plugins'] ) ? $latest['plugins'] : array();
        }
    }

    /**
     * Normalize a plugin file path to a slug.
     *
     * @since 1.0.0
     *
     * @param string $plugin_file Plugin file relative to plugins dir, e.g. "everest-forms/everest-forms.php".
     * @return string Plugin slug, e.g. "everest-forms".
     */
    private static function normalize_slug( string $plugin_file ): string {
        $slug = dirname( $plugin_file );
        if ( $slug === '.' || $slug === '' ) {
            return basename( $plugin_file, '.php' );
        }
        return $slug;
    }

    /**
     * @since 1.0.0
     */
    public function enqueue_assets( $hook ) {
        if ( $hook !== 'plugins_page_codemedic-supplyscope' ) {
            return;
        }

        wp_enqueue_style(
            'cmss-admin',
            plugins_url( 'admin/css/admin.css', CMSS_PLUGIN_FILE ),
            array(),
            CMSS_VERSION
        );

        wp_enqueue_script(
            'cmss-admin',
            plugins_url( 'admin/js/admin.js', CMSS_PLUGIN_FILE ),
            array( 'jquery' ),
            CMSS_VERSION,
            true
        );

        $current_view = get_user_meta( get_current_user_id(), 'cmss_view', true ) ?: 'technical';
        wp_localize_script( 'cmss-admin', 'cmssL10n', array(
            'noPatches'   => __( 'No vulnerabilities found. Your dependencies appear to be up to date.', 'codemedic-supplyscope' ),
            'currentView' => $current_view,
            'nonce'       => wp_create_nonce( 'cmss_set_view' ),
            'scanNonce'   => wp_create_nonce( 'cmss_scan_plugin' ),
            'statusNonce' => wp_create_nonce( 'cmss_scan_status' ),
        ) );
    }

    /**
     * @since 1.0.0
     */
    public function add_menu_page() {
        add_submenu_page(
            'plugins.php',
            __( 'Scan Plugin Vulnerabilities', 'codemedic-supplyscope' ),
            __( 'Scan Plugin Vulnerabilities', 'codemedic-supplyscope' ),
            'manage_options',
            'codemedic-supplyscope',
            array( $this, 'render_page' )
        );
    }

    /**
     * @since 1.0.0
     */
    public function add_plugin_scan_link( $actions, $plugin_file ) {
        if ( $plugin_file !== plugin_basename( CMSS_PLUGIN_FILE ) ) {
            return $actions;
        }

        $actions['cmss_scan'] = sprintf(
            '<a href="%s">%s</a>',
            admin_url( 'plugins.php?page=codemedic-supplyscope&scan=1' ),
            esc_html__( 'Scan', 'codemedic-supplyscope' )
        );

        return $actions;
    }

    /**
     * @since 1.0.0
     */
    public function ajax_scan_plugin() {
        check_ajax_referer( 'cmss_scan_plugin', '_wpnonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( array(
                'message' => __( 'Unauthorized.', 'codemedic-supplyscope' ),
            ) );
        }

        $result = cmss_do_discovery();

        if ( is_wp_error( $result ) ) {
            $type = $result->get_error_code() === 'no_vulnerabilities' ? 'success' : 'error';
            set_transient( 'cmss_scan_notice', array(
                'type'    => $type,
                'message' => $result->get_error_message(),
            ), 30 );

            wp_send_json_success( array(
                'message'  => $result->get_error_message(),
                'last_run' => time(),
                'notice'   => array(
                    'type'    => $type,
                    'message' => $result->get_error_message(),
                ),
            ) );
        }

        $count          = isset( $result['patches_count'] ) ? $result['patches_count'] : 0;
        $source_count   = isset( $result['source_count'] ) ? $result['source_count'] : 0;
        $ast_count      = isset( $result['ast_count'] ) ? $result['ast_count'] : 0;
        /* translators: %1$d = CVE count, %2$d = source finding count, %3$d = AST finding count */
        $message = sprintf(
            __( 'Scan complete. Found %1$d CVE(s), %2$d source finding(s), and %3$d AST finding(s).', 'codemedic-supplyscope' ),
            $count,
            $source_count,
            $ast_count
        );

        set_transient( 'cmss_scan_notice', array(
            'type'    => 'success',
            'message' => $message,
        ), 30 );

        wp_send_json_success( array(
            'message'  => $message,
            'last_run' => time(),
            'notice'   => array(
                'type'    => 'success',
                'message' => $message,
            ),
        ) );
    }

    /**
     * @since 1.0.0
     */
    public function render_scan_notice() {
        $screen = get_current_screen();
        if ( ! $screen || strpos( $screen->id, 'codemedic-supplyscope' ) === false ) {
            return;
        }

        $notice = get_transient( 'cmss_scan_notice' );
        if ( ! $notice || ! isset( $notice['type'], $notice['message'] ) ) {
            return;
        }
        delete_transient( 'cmss_scan_notice' );

        $class = $notice['type'] === 'error' ? 'notice-error' : 'notice-success';
        printf(
            '<div class="notice %s is-dismissible"><p><strong>%s</strong></p></div>',
            esc_attr( $class ),
            esc_html( $notice['message'] )
        );
    }

    /**
     * @since 1.0.0
     */
    public function ajax_set_view() {
        check_ajax_referer( 'cmss_set_view', '_wpnonce' );
        $view = isset( $_POST['view'] ) && $_POST['view'] === 'business' ? 'business' : 'technical';
        update_user_meta( get_current_user_id(), 'cmss_view', $view );
        wp_send_json_success();
    }

    /**
     * @since 1.0.0
     */
    public function ajax_scan_status() {
        check_ajax_referer( 'cmss_scan_status', '_wpnonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( array(
                'message' => __( 'Unauthorized.', 'codemedic-supplyscope' ),
            ) );
        }

        $status = get_transient( 'cmss_scan_status' );

        if ( ! $status || ! is_array( $status ) ) {
            wp_send_json_success( array(
                'status'  => 'idle',
                'message' => '',
            ) );
        }

        wp_send_json_success( array(
            'status'  => isset( $status['status'] ) ? $status['status'] : 'running',
            'message' => isset( $status['message'] ) ? $status['message'] : '',
        ) );
    }

    private function render_technical_table( array $items, string $type ) {
        if ( $type === 'cve' ) : ?>
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th><?php esc_html_e( 'CVE', 'codemedic-supplyscope' ); ?></th>
                        <th><?php esc_html_e( 'Library', 'codemedic-supplyscope' ); ?></th>
                        <th><?php esc_html_e( 'Plugin', 'codemedic-supplyscope' ); ?></th>
                        <th><?php esc_html_e( 'Severity', 'codemedic-supplyscope' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ( $items as $patch ) : ?>
                        <tr>
                            <td><?php echo esc_html( isset( $patch['cve_id'] ) ? $patch['cve_id'] : '' ); ?></td>
                            <td><?php echo esc_html( isset( $patch['library'] ) ? $patch['library'] : '' ); ?></td>
                            <td><?php echo esc_html( isset( $patch['plugin'] ) ? $patch['plugin'] : '' ); ?></td>
                            <td>
                                <?php
                                $severity = isset( $patch['severity'] ) ? $patch['severity'] : '';
                                if ( $severity ) {
                                    echo esc_html( ucfirst( $severity ) );
                                } else {
                                    echo '—';
                                }
                                ?>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php else : ?>
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th><?php esc_html_e( 'Type', 'codemedic-supplyscope' ); ?></th>
                        <th><?php esc_html_e( 'Description', 'codemedic-supplyscope' ); ?></th>
                        <th><?php esc_html_e( 'File', 'codemedic-supplyscope' ); ?></th>
                        <th><?php esc_html_e( 'Risk', 'codemedic-supplyscope' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ( $items as $f ) : ?>
                        <tr>
                            <td><?php echo esc_html( isset( $f['label'] ) ? $f['label'] : '' ); ?></td>
                            <td><?php echo esc_html( isset( $f['description'] ) ? $f['description'] : '' ); ?></td>
                            <td><code><?php echo esc_html( isset( $f['file'] ) ? $f['file'] : '' ); ?></code></td>
                            <td><?php echo esc_html( isset( $f['risk'] ) ? ucfirst( $f['risk'] ) : '—' ); ?></td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif;
    }

    private function render_business_impact_view( array $patches, array $source_findings ) {
        require_once CMSS_PLUGIN_DIR . 'includes/impact-classifier.php';
        $classifier  = new CMSS_Impact_Classifier();
        $categories  = CMSS_Impact_Classifier::IMPACT_CATEGORIES;
        $classified_patches = array_map( array( $classifier, 'classify_single' ), $patches );

        $all_findings = array_merge( $classified_patches, $source_findings );

        $js_findings = get_option( 'cmss_js_findings', array() );
        if ( ! is_array( $js_findings ) ) {
            $js_findings = array();
        }

        $ast_findings = get_option( 'cmss_ast_findings', array() );
        if ( ! is_array( $ast_findings ) ) {
            $ast_findings = array();
        }

        $logs = get_option( 'cmss_scan_log', array() );
        $plugin_data = array();
        if ( ! empty( $logs ) ) {
            $latest = end( $logs );
            $plugin_data = isset( $latest['plugins'] ) && is_array( $latest['plugins'] ) ? $latest['plugins'] : array();
        }

        $plugin_source = array();
        foreach ( $all_findings as $item ) {
            $slug = isset( $item['plugin'] ) ? $item['plugin'] : '';
            if ( $slug === '' ) {
                continue;
            }
            if ( ! isset( $plugin_source[ $slug ] ) ) {
                $plugin_source[ $slug ] = array();
            }
            $plugin_source[ $slug ][] = $item;
        }

        $plugin_js = array();
        foreach ( $js_findings as $f ) {
            $slug = isset( $f['plugin'] ) ? $f['plugin'] : '';
            if ( ! isset( $plugin_js[ $slug ] ) ) {
                $plugin_js[ $slug ] = array();
            }
            $plugin_js[ $slug ][] = $f;
        }

        $plugin_ast = array();
        foreach ( $ast_findings as $f ) {
            $slug = isset( $f['plugin'] ) ? $f['plugin'] : '';
            if ( ! isset( $plugin_ast[ $slug ] ) ) {
                $plugin_ast[ $slug ] = array();
            }
            $plugin_ast[ $slug ][] = $f;
        }

        if ( empty( $plugin_data ) ) {
            echo '<p>' . esc_html__( 'No business impact data available. Run a scan to generate a business impact assessment.', 'codemedic-supplyscope' ) . '</p>';
            return;
        }

        $business_descriptions = array(
            'account_access'    => __( 'Stolen passwords let hackers take over accounts.', 'codemedic-supplyscope' ),
            'data_leak'         => __( 'Customer data could be exposed publicly.', 'codemedic-supplyscope' ),
            'financial_theft'   => __( 'Payments and funds could be stolen.', 'codemedic-supplyscope' ),
            'ransomware'        => __( 'Your site could be locked and held for ransom.', 'codemedic-supplyscope' ),
            'outage'            => __( 'Your site could crash and go offline.', 'codemedic-supplyscope' ),
            'defacement'        => __( 'Hackers could vandalise your site and brand.', 'codemedic-supplyscope' ),
            'supply_chain'      => __( 'Vulnerable third-party libraries could compromise your site.', 'codemedic-supplyscope' ),
        );
        ?>
        <table class="wp-list-table widefat fixed striped">
            <thead>
                <tr>
                    <th><?php esc_html_e( 'Plugin', 'codemedic-supplyscope' ); ?></th>
                    <th><?php esc_html_e( 'Status', 'codemedic-supplyscope' ); ?></th>
                    <th><?php esc_html_e( 'Potential Risks', 'codemedic-supplyscope' ); ?></th>
                    <th><?php esc_html_e( 'What This Means', 'codemedic-supplyscope' ); ?></th>
                </tr>
            </thead>
            <tbody>
                <?php
                foreach ( $plugin_data as $plugin_file => $plugin_info ) :
                    if ( is_string( $plugin_info ) ) {
                        continue;
                    }

                    $name = isset( $plugin_info['name'] ) ? $plugin_info['name'] : $plugin_file;
                    $slug = self::normalize_slug( $plugin_file );
                    $plugin_cats = array();

                    $base_status = isset( $plugin_info['status'] ) ? $plugin_info['status'] : 'green';
                    $vulns = isset( $plugin_info['vulnerabilities'] ) ? $plugin_info['vulnerabilities'] : 0;

                    $composer_any = $vulns > 0;
                    $composer_high = $base_status === 'red';

                    $js_vulns = isset( $plugin_js[ $slug ] ) ? $plugin_js[ $slug ] : array();
                    $js_any = count( $js_vulns ) > 0;
                    $js_high = false;
                    foreach ( $js_vulns as $jv ) {
                        $r = isset( $jv['risk'] ) ? $jv['risk'] : '';
                        if ( $r === 'critical' || $r === 'high' ) {
                            $js_high = true;
                        }
                    }

                    $sources = isset( $plugin_source[ $slug ] ) ? $plugin_source[ $slug ] : array();
                    $source_any = count( $sources ) > 0;
                    $source_high = false;
                    foreach ( $sources as $sf ) {
                        $bi = isset( $sf['business_impact'] ) ? $sf['business_impact'] : array();
                        $r = isset( $sf['risk'] ) ? $sf['risk'] : ( isset( $bi['risk'] ) ? $bi['risk'] : '' );
                        if ( $r === 'critical' || $r === 'high' ) {
                            $source_high = true;
                        }
                    }

                    $ast_entries = isset( $plugin_ast[ $slug ] ) ? $plugin_ast[ $slug ] : array();
                    $ast_any = count( $ast_entries ) > 0;
                    $ast_high = false;
                    foreach ( $ast_entries as $af ) {
                        $bi = isset( $af['business_impact'] ) ? $af['business_impact'] : array();
                        $cats = isset( $bi['categories'] ) ? $bi['categories'] : ( isset( $af['categories'] ) ? $af['categories'] : array() );
                        foreach ( $cats as $cat ) {
                            $plugin_cats[ $cat ] = true;
                        }
                    }
                    foreach ( $ast_entries as $af ) {
                        $bi = isset( $af['business_impact'] ) ? $af['business_impact'] : array();
                        $cats = isset( $bi['categories'] ) ? $bi['categories'] : ( isset( $af['categories'] ) ? $af['categories'] : array() );
                        foreach ( $cats as $cat ) {
                            $plugin_cats[ $cat ] = true;
                        }
                    }

                    if ( $composer_high || $js_high || $source_high || $ast_high ) {
                        $status = 'red';
                    } elseif ( $composer_any || $js_any || $source_any || $ast_any || $base_status === 'yellow' || $base_status === 'red' ) {
                        $status = 'yellow';
                    } else {
                        $status = $base_status;
                    }

                    $label = $status === 'red'
                        ? __( 'High/Critical', 'codemedic-supplyscope' )
                        : ( $status === 'yellow' ? __( 'Medium/Low', 'codemedic-supplyscope' ) : __( 'Secure', 'codemedic-supplyscope' ) );

                    $risk_labels = array();
                    $desc_labels = array();
                    foreach ( array_keys( $plugin_cats ) as $cat_key ) {
                        if ( isset( $categories[ $cat_key ] ) ) {
                            $risk_labels[] = $categories[ $cat_key ]['label'];
                        }
                        if ( isset( $business_descriptions[ $cat_key ] ) ) {
                            $desc_labels[] = $business_descriptions[ $cat_key ];
                        }
                    }
                ?>
                    <tr>
                        <td><?php echo esc_html( $name ); ?></td>
                        <td>
                            <span class="cmss-plugin-status">
                                <span class="cmss-traffic-light cmss-light-<?php echo esc_attr( $status ); ?>"></span>
                                <?php echo esc_html( $label ); ?>
                            </span>
                        </td>
                        <td><?php echo ! empty( $risk_labels ) ? esc_html( implode( ', ', $risk_labels ) ) : '—'; ?></td>
                        <td><?php echo ! empty( $desc_labels ) ? esc_html( implode( ' ', $desc_labels ) ) : '—'; ?></td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
        <?php
    }

    private function calculate_highest_risk(): string {
        $plugin_source = array();
        foreach ( $this->source_findings as $f ) {
            $slug = isset( $f['plugin'] ) ? $f['plugin'] : '';
            if ( $slug === '' ) {
                continue;
            }
            $plugin_source[ $slug ][] = $f;
        }

        $plugin_js = array();
        foreach ( $this->js_findings as $f ) {
            $slug = isset( $f['plugin'] ) ? $f['plugin'] : '';
            if ( $slug === '' ) {
                continue;
            }
            $plugin_js[ $slug ][] = $f;
        }

        $plugin_ast = array();
        foreach ( $this->ast_findings as $f ) {
            $slug = isset( $f['plugin'] ) ? $f['plugin'] : '';
            if ( $slug === '' ) {
                continue;
            }
            $plugin_ast[ $slug ][] = $f;
        }

        $highest_risk = 'low';
        foreach ( $this->plugin_data as $plugin_file => $plugin_info ) {
            if ( is_string( $plugin_info ) ) {
                continue;
            }

            $ps = isset( $plugin_info['status'] ) ? $plugin_info['status'] : 'green';
            if ( $ps === 'red' ) {
                $highest_risk = 'critical';
            } elseif ( $ps === 'yellow' && $highest_risk !== 'critical' ) {
                $highest_risk = 'high';
            }

            $slug = self::normalize_slug( $plugin_file );
            foreach ( $plugin_source[ $slug ] ?? array() as $sf ) {
                $r = isset( $sf['risk'] ) ? $sf['risk'] : '';
                if ( $r === 'critical' ) {
                    $highest_risk = 'critical';
                } elseif ( $r === 'high' && $highest_risk !== 'critical' ) {
                    $highest_risk = 'high';
                } elseif ( $r === 'medium' && $highest_risk === 'low' ) {
                    $highest_risk = 'medium';
                }
            }

            foreach ( $plugin_js[ $slug ] ?? array() as $jv ) {
                $r = isset( $jv['risk'] ) ? $jv['risk'] : '';
                if ( $r === 'critical' ) {
                    $highest_risk = 'critical';
                } elseif ( $r === 'high' && $highest_risk !== 'critical' ) {
                    $highest_risk = 'high';
                } elseif ( $r === 'medium' && $highest_risk === 'low' ) {
                    $highest_risk = 'medium';
                }
            }

            foreach ( $plugin_ast[ $slug ] ?? array() as $af ) {
                $r = isset( $af['risk'] ) ? $af['risk'] : '';
                if ( $r === 'critical' ) {
                    $highest_risk = 'critical';
                } elseif ( $r === 'high' && $highest_risk !== 'critical' ) {
                    $highest_risk = 'high';
                } elseif ( $r === 'medium' && $highest_risk === 'low' ) {
                    $highest_risk = 'medium';
                }
            }
        }

        return $highest_risk;
    }

    /**
     * @since 1.0.0
     */
    public function render_page() {
        if ( isset( $_GET['scan'] ) && $_GET['scan'] === '1' ) {
            cmss_do_discovery();
        }

        $this->load_scan_data();

        $available       = $this->available_patches;
        $source_findings = $this->source_findings;

        $last_run    = get_option( 'cmss_last_run', 0 );
        $current_view = get_user_meta( get_current_user_id(), 'cmss_view', true ) ?: 'technical';
        $highest_risk = $this->calculate_highest_risk();
        ?>
        <div class="wrap cmss-wrap">
            <h1>
                <img src="<?php echo esc_url( plugins_url( 'assets/logo.png', CMSS_PLUGIN_FILE ) ); ?>" alt="<?php echo esc_attr( __( 'CodeMedic SupplyScope', 'codemedic-supplyscope' ) ); ?>" class="cmss-logo">
                <?php esc_html_e( 'CodeMedic SupplyScope', 'codemedic-supplyscope' ); ?>
            </h1>
            <p>
                <?php esc_html_e( 'Last scan:', 'codemedic-supplyscope' ); ?>
                <?php
                if ( $last_run ) {
                    echo esc_html( wp_date( 'Y-m-d H:i:s', $last_run ) );
                } else {
                    esc_html_e( 'Never', 'codemedic-supplyscope' );
                }
                ?>
                <button class="button cmss-scan-now" data-nonce="<?php echo esc_attr( wp_create_nonce( 'cmss_scan_plugin' ) ); ?>">
                    <span class="dashicons dashicons-update"></span>
                    <?php esc_html_e( 'Run Scan Now', 'codemedic-supplyscope' ); ?>
                </button>
                <span class="cmss-scan-spinner" style="display:none;"><?php esc_html_e( 'Scanning...', 'codemedic-supplyscope' ); ?></span>
                <span class="cmss-scan-progress" style="display:none;"></span>
            </p>

            <div class="cmss-impact-summary">
                <div class="cmss-impact-badge cmss-risk-<?php echo esc_attr( $highest_risk ); ?>">
                    <span class="cmss-risk-label"><?php esc_html_e( 'Overall Risk:', 'codemedic-supplyscope' ); ?></span>
                    <span class="cmss-risk-value"><?php echo esc_html( ucfirst( $highest_risk ) ); ?></span>
                </div>
            </div>

            <h2 class="nav-tab-wrapper cmss-view-tabs">
                <a href="#cmss-view-technical" class="nav-tab <?php echo $current_view === 'technical' ? 'nav-tab-active' : ''; ?>" data-view="technical">
                    <span class="dashicons dashicons-editor-code"></span>
                    <?php esc_html_e( 'Technical Details', 'codemedic-supplyscope' ); ?>
                </a>
                <a href="#cmss-view-business" class="nav-tab <?php echo $current_view === 'business' ? 'nav-tab-active' : ''; ?>" data-view="business">
                    <span class="dashicons dashicons-chart-area"></span>
                    <?php esc_html_e( 'Business Impact', 'codemedic-supplyscope' ); ?>
                </a>
            </h2>

            <!-- Technical Details View -->
            <div class="cmss-view-panel <?php echo $current_view === 'technical' ? '' : 'hidden'; ?>" id="cmss-view-technical">
                <h2><?php esc_html_e( 'Plugin Vulnerabilities', 'codemedic-supplyscope' ); ?></h2>
                <?php $this->render_plugin_vulnerabilities(); ?>
            </div>

            <!-- Business Impact View -->
            <?php if ( ! empty( $available ) || ! empty( $source_findings ) ) : ?>
                <div class="cmss-view-panel <?php echo $current_view === 'business' ? '' : 'hidden'; ?>" id="cmss-view-business">
                    <h2><?php esc_html_e( 'Business Impact Summary', 'codemedic-supplyscope' ); ?></h2>
                    <p><?php esc_html_e( 'Business impact risks per plugin.', 'codemedic-supplyscope' ); ?></p>

                    <?php $this->render_business_impact_view( $available, $source_findings ); ?>
                </div>
            <?php endif; ?>

            <details class="cmss-scan-log">
                <summary>
                    <?php esc_html_e( 'Scan Log', 'codemedic-supplyscope' ); ?>
                </summary>
                <?php $this->render_scan_log(); ?>
            </details>

            <?php
            if ( class_exists( 'CMSS_Plugin_Install_Ratings' ) ) {
                CMSS_Plugin_Install_Ratings::render_settings_card();
            }
            ?>
        </div>
        <?php
    }

    private function render_plugin_vulnerabilities() {
        $logs = get_option( 'cmss_scan_log', array() );
        if ( empty( $logs ) ) {
            echo '<p>' . esc_html__( 'No scan data yet. Run a scan to see plugin vulnerability status.', 'codemedic-supplyscope' ) . '</p>';
            return;
        }

        $latest = end( $logs );
        $plugin_data = isset( $latest['plugins'] ) && is_array( $latest['plugins'] ) ? $latest['plugins'] : array();
        if ( empty( $plugin_data ) ) {
            echo '<p>' . esc_html__( 'No plugins were scanned.', 'codemedic-supplyscope' ) . '</p>';
            return;
        }

        $js_findings = get_option( 'cmss_js_findings', array() );
        if ( ! is_array( $js_findings ) ) {
            $js_findings = array();
        }

        $source_findings = get_option( 'cmss_source_findings', array() );
        if ( ! is_array( $source_findings ) ) {
            $source_findings = array();
        }

        $ast_findings = get_option( 'cmss_ast_findings', array() );
        if ( ! is_array( $ast_findings ) ) {
            $ast_findings = array();
        }

        require_once CMSS_PLUGIN_DIR . 'includes/patch-velocity.php';
        $velocity = new CMSS_Patch_Velocity();

        $plugin_js_vulns = array();
        foreach ( $js_findings as $f ) {
            $plugin_slug = isset( $f['plugin'] ) ? $f['plugin'] : '';
            if ( ! isset( $plugin_js_vulns[ $plugin_slug ] ) ) {
                $plugin_js_vulns[ $plugin_slug ] = array();
            }
            $plugin_js_vulns[ $plugin_slug ][] = $f;
        }

        $plugin_source = array();
        foreach ( $source_findings as $f ) {
            $plugin_slug = isset( $f['plugin'] ) ? $f['plugin'] : '';
            if ( ! isset( $plugin_source[ $plugin_slug ] ) ) {
                $plugin_source[ $plugin_slug ] = array();
            }
            $plugin_source[ $plugin_slug ][] = $f;
        }

        $plugin_ast = array();
        foreach ( $ast_findings as $f ) {
            $plugin_slug = isset( $f['plugin'] ) ? $f['plugin'] : '';
            if ( ! isset( $plugin_ast[ $plugin_slug ] ) ) {
                $plugin_ast[ $plugin_slug ] = array();
            }
            $plugin_ast[ $plugin_slug ][] = $f;
        }
        ?>
        <table class="wp-list-table widefat fixed striped">
            <thead>
                <tr>
                    <th><?php esc_html_e( 'Plugin', 'codemedic-supplyscope' ); ?></th>
                    <th><?php esc_html_e( 'Status', 'codemedic-supplyscope' ); ?></th>
                    <th><?php esc_html_e( 'Patch Velocity', 'codemedic-supplyscope' ); ?></th>
                    <th><?php esc_html_e( 'Composer Vulns', 'codemedic-supplyscope' ); ?></th>
                    <th><?php esc_html_e( 'JS Vulns', 'codemedic-supplyscope' ); ?></th>
                    <th><?php esc_html_e( 'Source Findings', 'codemedic-supplyscope' ); ?></th>
                    <th><?php esc_html_e( 'AST Findings', 'codemedic-supplyscope' ); ?></th>
                </tr>
            </thead>
            <tbody>
                <?php
                $any_structured = false;
                foreach ( $plugin_data as $plugin_file => $plugin_info ) :
                    if ( is_string( $plugin_info ) ) {
                        continue;
                    }
                    $any_structured = true;
                    $name      = isset( $plugin_info['name'] ) ? $plugin_info['name'] : $plugin_file;
                    $base_status = isset( $plugin_info['status'] ) ? $plugin_info['status'] : 'green';
                    $errors    = isset( $plugin_info['errors'] ) ? $plugin_info['errors'] : array();
                    $vulns     = isset( $plugin_info['vulnerabilities'] ) ? $plugin_info['vulnerabilities'] : 0;
                    $has_composer = isset( $plugin_info['has_composer'] ) && $plugin_info['has_composer'];

                    $plugin_slug = self::normalize_slug( $plugin_file );
                    $js_vuln_count = isset( $plugin_js_vulns[ $plugin_slug ] ) ? count( $plugin_js_vulns[ $plugin_slug ] ) : 0;
                    $source_entries = isset( $plugin_source[ $plugin_slug ] ) ? $plugin_source[ $plugin_slug ] : array();
                    $source_count = count( $source_entries );

                    $col_colors = array(
                        'composer' => '',
                        'js'       => '',
                        'source'   => '',
                    );

                    $composer_high = false;
                    $composer_any  = $vulns > 0;
                    if ( $base_status === 'red' ) {
                        $composer_high = true;
                    }

                    $js_high = false;
                    $js_any  = $js_vuln_count > 0;
                    foreach ( ( $plugin_js_vulns[ $plugin_slug ] ?? array() ) as $jv ) {
                        $r = isset( $jv['risk'] ) ? $jv['risk'] : '';
                        if ( $r === 'critical' || $r === 'high' ) {
                            $js_high = true;
                        }
                    }

                    $source_high = false;
                    $source_any  = $source_count > 0;
                    foreach ( $source_entries as $sf ) {
                        $r = isset( $sf['risk'] ) ? $sf['risk'] : '';
                        if ( $r === 'critical' || $r === 'high' ) {
                            $source_high = true;
                        }
                    }

                    $ast_entries = isset( $plugin_ast[ $plugin_slug ] ) ? $plugin_ast[ $plugin_slug ] : array();
                    $ast_count = count( $ast_entries );
                    $ast_high = false;
                    $ast_any  = $ast_count > 0;
                    foreach ( $ast_entries as $af ) {
                        $r = isset( $af['risk'] ) ? $af['risk'] : '';
                        if ( $r === 'critical' || $r === 'high' ) {
                            $ast_high = true;
                        }
                    }

                    $col_colors['composer'] = $composer_high ? 'red' : ( $composer_any ? 'yellow' : '' );
                    $col_colors['js']       = $js_high       ? 'red' : ( $js_any       ? 'yellow' : '' );
                    $col_colors['source']   = $source_high   ? 'red' : ( $source_any   ? 'yellow' : '' );
                    $col_colors['ast']      = $ast_high      ? 'red' : ( $ast_any      ? 'yellow' : '' );

                    if ( $composer_high || $js_high || $source_high || $ast_high ) {
                        $status = 'red';
                    } elseif ( $composer_any || $js_any || $source_any || $ast_any || $base_status === 'yellow' || $base_status === 'red' ) {
                        $status = 'yellow';
                    } else {
                        $status = $base_status;
                    }

                    $label     = $status === 'red'
                        ? __( 'High/Critical', 'codemedic-supplyscope' )
                        : ( $status === 'yellow' ? __( 'Medium/Low', 'codemedic-supplyscope' ) : __( 'Secure', 'codemedic-supplyscope' ) );

                    $risk_map = array( 'red' => '#d63638', 'yellow' => '#f0ad4e' );

                    $velocity_badge = $velocity->get_velocity_badge( $plugin_slug );
                ?>
                    <tr>
                        <td>
                            <?php echo esc_html( $name ); ?>
                        </td>
                        <td>
                            <span class="cmss-plugin-status">
                                <span class="cmss-traffic-light cmss-light-<?php echo esc_attr( $status ); ?>"></span>
                                <?php echo esc_html( $label ); ?>
                            </span>
                        </td>
                        <td>
                            <span class="cmss-velocity-badge cmss-velocity-<?php echo esc_attr( $velocity_badge['color'] ); ?>"
                                  title="<?php echo esc_attr( $velocity_badge['title'] ); ?>">
                                <?php echo esc_html( $velocity_badge['label'] ); ?>
                            </span>
                        </td>
                        <td style="<?php echo $col_colors['composer'] ? esc_attr( sprintf( 'font-weight:700;color:%s;', $risk_map[ $col_colors['composer'] ] ) ) : ''; ?>"><?php echo $composer_any ? esc_html( $vulns ) : '—'; ?></td>
                        <td style="<?php echo $col_colors['js'] ? esc_attr( sprintf( 'font-weight:700;color:%s;', $risk_map[ $col_colors['js'] ] ) ) : ''; ?>">
                            <?php if ( $js_any ) : ?>
                                <details class="cmss-inline-details">
                                    <summary style="cursor:pointer;display:inline-flex;align-items:center;gap:4px;">
                                        <span class="dashicons dashicons-arrow-right-alt2" style="font-size:16px;"></span>
                                        <?php echo esc_html( $js_vuln_count ); ?>
                                    </summary>
                                    <ul style="margin:4px 0 4px 20px;list-style:disc;">
                                        <?php foreach ( ( $plugin_js_vulns[ $plugin_slug ] ?? array() ) as $jv ) : ?>
                                            <li>
                                                <?php
                                                $risk  = isset( $jv['risk'] ) ? $jv['risk'] : '';
                                                $label = isset( $jv['label'] ) ? $jv['label'] : '';
                                                $cve   = isset( $jv['cve_id'] ) ? $jv['cve_id'] : '';
                                                ?>
                                                <strong>[<?php echo esc_html( ucfirst( $risk ) ); ?>]</strong>
                                                <?php echo esc_html( $label ); ?>
                                                <?php if ( $cve ) : ?>
                                                    <code><?php echo esc_html( $cve ); ?></code>
                                                <?php endif; ?>
                                            </li>
                                        <?php endforeach; ?>
                                    </ul>
                                </details>
                            <?php else : ?>
                                —
                            <?php endif; ?>
                        </td>
                        <td style="<?php echo $col_colors['source'] ? esc_attr( sprintf( 'font-weight:700;color:%s;', $risk_map[ $col_colors['source'] ] ) ) : ''; ?>">
                            <?php if ( $source_any ) : ?>
                                <details class="cmss-inline-details">
                                    <summary style="cursor:pointer;display:inline-flex;align-items:center;gap:4px;">
                                        <span class="dashicons dashicons-arrow-right-alt2" style="font-size:16px;"></span>
                                        <?php echo esc_html( $source_count ); ?>
                                    </summary>
                                    <ul style="margin:4px 0 4px 20px;list-style:disc;">
                                        <?php foreach ( $source_entries as $sf ) : ?>
                                            <li>
                                                <?php
                                                $risk  = isset( $sf['risk'] ) ? $sf['risk'] : '';
                                                $desc  = isset( $sf['description'] ) ? $sf['description'] : '';
                                                $file  = isset( $sf['file'] ) ? $sf['file'] : '';
                                                ?>
                                                <strong>[<?php echo esc_html( ucfirst( $risk ) ); ?>]</strong>
                                                <?php echo esc_html( $desc ); ?>
                                            </li>
                                        <?php endforeach; ?>
                                    </ul>
                                </details>
                            <?php else : ?>
                                —
                            <?php endif; ?>
                        </td>
                        <td style="<?php echo $col_colors['ast'] ? esc_attr( sprintf( 'font-weight:700;color:%s;', $risk_map[ $col_colors['ast'] ] ) ) : ''; ?>">
                            <?php if ( $ast_any ) : ?>
                                <details class="cmss-inline-details">
                                    <summary style="cursor:pointer;display:inline-flex;align-items:center;gap:4px;">
                                        <span class="dashicons dashicons-arrow-right-alt2" style="font-size:16px;"></span>
                                        <?php echo esc_html( $ast_count ); ?>
                                    </summary>
                                    <ul style="margin:4px 0 4px 20px;list-style:disc;">
                                        <?php foreach ( $ast_entries as $af ) : ?>
                                            <li>
                                                <?php
                                                $risk  = isset( $af['risk'] ) ? $af['risk'] : '';
                                                $label = isset( $af['label'] ) ? $af['label'] : '';
                                                $file  = isset( $af['file'] ) ? $af['file'] : '';
                                                $line  = isset( $af['line'] ) ? $af['line'] : 0;
                                                $desc  = isset( $af['description'] ) ? $af['description'] : '';
                                                ?>
                                                <strong>[<?php echo esc_html( ucfirst( $risk ) ); ?>] <?php echo esc_html( $label ); ?></strong>
                                                <?php if ( $line ) : ?>
                                                    <code><?php echo esc_html( $file . ':' . $line ); ?></code>
                                                <?php else : ?>
                                                    <code><?php echo esc_html( $file ); ?></code>
                                                <?php endif; ?>
                                                <br><small><?php echo esc_html( $desc ); ?></small>
                                            </li>
                                        <?php endforeach; ?>
                                    </ul>
                                </details>
                            <?php else : ?>
                                —
                            <?php endif; ?>
                        </td>
                    </tr>
                <?php endforeach; ?>
                <?php if ( ! $any_structured ) : ?>
                    <tr>
                        <td colspan="7"><?php esc_html_e( 'No plugin status data available.', 'codemedic-supplyscope' ); ?></td>
                    </tr>
                <?php endif; ?>
            </tbody>
        </table>
        <?php
    }

    private function render_scan_log() {
        $logs = get_option( 'cmss_scan_log', array() );
        if ( empty( $logs ) ) {
            echo '<p>' . esc_html__( 'No scan logs yet.', 'codemedic-supplyscope' ) . '</p>';
            return;
        }

        ?>
        <div class="cmss-debug-log">
            <?php foreach ( array_reverse( $logs ) as $i => $entry ) : ?>
                <details <?php echo $i === 0 ? 'open' : ''; ?>>
                    <summary>
                        <?php echo esc_html( wp_date( 'Y-m-d H:i:s', $entry['timestamp'] ) ); ?>
                        &mdash;
                        <?php echo isset( $entry['duration'] ) ? esc_html( number_format( $entry['duration'], 2 ) . 's' ) : '—'; ?>
                        &mdash;
                        <?php echo esc_html( count( $entry['plugins'] ) . ' plugin(s), ' . count( $entry['packages'] ) . ' package(s)' ); ?>
                        <?php if ( isset( $entry['vulnerabilities'] ) && $entry['vulnerabilities'] > 0 ) : ?>
                            &mdash; <strong><?php echo esc_html( $entry['vulnerabilities'] . ' vuln(s)' ); ?></strong>
                        <?php endif; ?>
                    </summary>
                    <pre class="cmss-debug-pre">
<?php
$out = '';

// -- Header --
$out .= "=== SCAN SUMMARY ===\n";
$out .= "Timestamp:    " . wp_date( 'Y-m-d H:i:s', $entry['timestamp'] ) . "\n";
$out .= "Total Time:   " . ( isset( $entry['duration'] ) ? number_format( $entry['duration'], 2 ) . 's' : '—' ) . "\n";
$out .= "Memory Peak:  " . ( isset( $entry['memory_peak'] ) ? size_format( $entry['memory_peak'] ) : '—' ) . "\n";

// -- Patch Velocity --
if ( ! empty( $entry['patch_velocity'] ) ) {
    $pv = $entry['patch_velocity'];
    $out .= "\n--- PATCH VELOCITY ---\n";
    $out .= "  Classified Patches: " . ( isset( $entry['vulnerabilities'] ) ? $entry['vulnerabilities'] : count( $entry['classification'] ) ) . "\n";
    $out .= "  OSV Results:        " . ( isset( $entry['osv_results'] ) ? $entry['osv_results'] : 0 ) . "\n";
    $out .= "  Eligible:     " . ( isset( $pv['eligible'] ) ? $pv['eligible'] : 0 ) . "\n";
    if ( ! empty( $pv['skipped'] ) ) {
        $out .= "  Skipped:      " . implode( ', ', array_map( function( $k, $v ) { return "{$k}:{$v}"; }, array_keys( $pv['skipped'] ), $pv['skipped'] ) ) . "\n";
    }
    $out .= "  Plugins:      " . ( isset( $pv['plugins'] ) ? $pv['plugins'] : 0 ) . "\n";
    $out .= "  CVE Analyzed: " . ( isset( $pv['cves_analyzed'] ) ? $pv['cves_analyzed'] : 0 ) . "\n";
}

// -- Classification Detail --
if ( ! empty( $entry['classification'] ) ) {
    $out .= "\n--- CLASSIFICATION (" . count( $entry['classification'] ) . " patches) ---\n";
    foreach ( $entry['classification'] as $line ) {
        $out .= "  " . $line . "\n";
    }
}

// -- Environment --
if ( ! empty( $entry['env'] ) ) {
    $out .= "\n--- ENVIRONMENT ---\n";
    foreach ( $entry['env'] as $key => $val ) {
        $out .= "  " . str_pad( $key, 20 ) . $val . "\n";
    }
}

// -- Plugins --
$out .= "\n--- PLUGINS (" . count( $entry['plugins'] ) . ") ---\n";
foreach ( $entry['plugins'] as $plugin_file => $plugin_info ) {
    if ( is_string( $plugin_info ) ) {
        $out .= "  " . $plugin_info . "\n";
        continue;
    }
                    $name   = isset( $plugin_info['name'] ) ? $plugin_info['name'] : $plugin_file;
                    $composer_status = isset( $plugin_info['status'] ) ? $plugin_info['status'] : 'green';
                    $cve_vulns  = isset( $plugin_info['vulnerabilities'] ) ? $plugin_info['vulnerabilities'] : 0;
                    $composer = isset( $plugin_info['has_composer'] ) ? ( $plugin_info['has_composer'] ? 'yes' : 'no' ) : '—';

                    $source_detail = isset( $entry['source_scan_detail'][ $plugin_file ]['findings'] ) ? $entry['source_scan_detail'][ $plugin_file ]['findings'] : array();
                    $ast_detail    = isset( $entry['ast_scan_detail'][ $plugin_file ]['findings'] ) ? $entry['ast_scan_detail'][ $plugin_file ]['findings'] : array();
                    $js_detail     = isset( $entry['js_scan_detail'][ $plugin_file ]['findings'] ) ? $entry['js_scan_detail'][ $plugin_file ]['findings'] : array();

                    $source_count = count( $source_detail );
                    $ast_count    = count( $ast_detail );
                    $js_count     = count( $js_detail );
                    $total_vulns  = $cve_vulns + $source_count + $ast_count + $js_count;

                    $source_high = false;
                    foreach ( $source_detail as $f ) {
                        $r = isset( $f['risk'] ) ? $f['risk'] : '';
                        if ( $r === 'critical' || $r === 'high' ) {
                            $source_high = true;
                        }
                    }
                    $ast_high = false;
                    foreach ( $ast_detail as $f ) {
                        $r = isset( $f['risk'] ) ? $f['risk'] : '';
                        if ( $r === 'critical' || $r === 'high' ) {
                            $ast_high = true;
                        }
                    }
                    $js_high = false;
                    foreach ( $js_detail as $f ) {
                        $r = isset( $f['risk'] ) ? $f['risk'] : '';
                        if ( $r === 'critical' || $r === 'high' ) {
                            $js_high = true;
                        }
                    }

                    if ( $ast_high || $source_high || $js_high || $composer_status === 'red' ) {
                        $status = 'RED';
                    } elseif ( $ast_count > 0 || $source_count > 0 || $js_count > 0 || $cve_vulns > 0 || $composer_status === 'yellow' ) {
                        $status = 'YELLOW';
                    } else {
                        $status = strtoupper( $composer_status );
                    }

                    $out .= "  [{$status}] {$name}\n";
                    $out .= "    File:           {$plugin_file}\n";
                    $out .= "    Composer:       {$composer}\n";
                    if ( ! empty( $plugin_info['composer_file'] ) ) {
                        $out .= "    Source:         " . $plugin_info['composer_file'] . "\n";
                    }
                    $out .= "    Vulns:          {$total_vulns} (CVE:{$cve_vulns} Source:{$source_count} AST:{$ast_count} JS:{$js_count})\n";
                    if ( ! empty( $plugin_info['errors'] ) ) {
                        $out .= "    Errors:         " . implode( '; ', $plugin_info['errors'] ) . "\n";
                    }
}

// -- Packages --
$out .= "\n--- PACKAGES (" . count( $entry['packages'] ) . ") ---\n";
if ( ! empty( $entry['packages'] ) ) {
    foreach ( $entry['packages'] as $pkg ) {
        $out .= "  " . $pkg . "\n";
    }
} else {
    $out .= "  (none)\n";
}

// -- OSV Request --
if ( ! empty( $entry['osv_request'] ) ) {
    $out .= "\n--- OSV.dev REQUEST BODY ---\n";
    $req = json_decode( $entry['osv_request'], true );
    if ( isset( $req['queries'] ) ) {
        foreach ( $req['queries'] as $q ) {
            $name    = isset( $q['package']['name'] ) ? $q['package']['name'] : '?';
            $version = isset( $q['version'] ) ? $q['version'] : '?';
            $out .= "  Query: {$name}@{$version}\n";
        }
    }
}

// -- OSV Response --
if ( ! empty( $entry['osv_response'] ) ) {
    $out .= "\n--- OSV.dev VULNERABILITIES BY PACKAGE ---\n";
    $total_vulns = 0;
    foreach ( $entry['osv_response'] as $lib => $vulns ) {
        $out .= "  {$lib}:\n";
        foreach ( $vulns as $v ) {
            $out .= "    - {$v}\n";
            $total_vulns++;
        }
    }
    if ( $total_vulns === 0 ) {
        $out .= "  (no vulnerabilities found)\n";
    }
}

// -- OSV Raw Response --
if ( ! empty( $entry['osv_raw_response'] ) ) {
    $out .= "\n--- OSV.dev RAW RESPONSE ---\n";
    $decoded = json_decode( $entry['osv_raw_response'], true );
    if ( json_last_error() === JSON_ERROR_NONE ) {
        $out .= json_encode( $decoded, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ) . "\n";
    } else {
        $out .= $entry['osv_raw_response'] . "\n";
    }
}

// -- Classification --
if ( ! empty( $entry['classification'] ) ) {
    $out .= "\n--- CLASSIFICATION (" . count( $entry['classification'] ) . " patches) ---\n";
    foreach ( $entry['classification'] as $line ) {
        $out .= "  " . $line . "\n";
    }
}

// -- Source Scan Detail --
if ( ! empty( $entry['source_scan_detail'] ) ) {
    $out .= "\n--- SOURCE CODE SCAN ---\n";
    foreach ( $entry['source_scan_detail'] as $plugin_file => $detail ) {
        $name = isset( $detail['name'] ) ? $detail['name'] : $plugin_file;
        $dir  = isset( $detail['dir'] ) ? $detail['dir'] : '?';
        $findings = isset( $detail['findings'] ) ? $detail['findings'] : array();
        $out .= "  Plugin: {$name}\n";
        $out .= "    Dir:   {$dir}\n";
        if ( ! empty( $findings ) ) {
            foreach ( $findings as $f ) {
                $label = isset( $f['label'] ) ? $f['label'] : '';
                $file  = isset( $f['file'] ) ? $f['file'] : '';
                $risk  = isset( $f['risk'] ) ? $f['risk'] : '';
                $out .= "    [" . strtoupper( $risk ) . "] {$label} in {$file}\n";
            }
        } else {
            $out .= "    (no findings)\n";
        }
    }
}

// -- JS Scan Detail --
if ( ! empty( $entry['js_scan_detail'] ) ) {
    $out .= "\n--- JS SCAN ---\n";
    foreach ( $entry['js_scan_detail'] as $plugin_file => $detail ) {
        $name = isset( $detail['name'] ) ? $detail['name'] : $plugin_file;
        $dir  = isset( $detail['dir'] ) ? $detail['dir'] : '?';
        $libraries = isset( $detail['libraries'] ) ? $detail['libraries'] : array();
        $findings  = isset( $detail['findings'] ) ? $detail['findings'] : array();
        $out .= "  Plugin: {$name}\n";
        $out .= "    Dir:   {$dir}\n";
        if ( ! empty( $libraries ) ) {
            $out .= "    Libraries:\n";
            foreach ( $libraries as $lib ) {
                $out .= "      - {$lib}\n";
            }
        }
        if ( ! empty( $findings ) ) {
            $out .= "    Findings:\n";
            foreach ( $findings as $f ) {
                $label = isset( $f['label'] ) ? $f['label'] : '';
                $cve   = isset( $f['cve'] ) ? $f['cve'] : '';
                $risk  = isset( $f['risk'] ) ? $f['risk'] : '';
                $out .= "      [" . strtoupper( $risk ) . "] {$label}";
                if ( $cve ) {
                    $out .= " ({$cve})";
                }
                $out .= "\n";
            }
        } else {
            $out .= "    (no findings)\n";
        }
    }
} elseif ( ! empty( $entry['js_findings'] ) ) {
    $out .= "\n--- JS VULNERABILITIES (" . count( $entry['js_findings'] ) . ") ---\n";
    foreach ( $entry['js_findings'] as $f ) {
        $lib  = isset( $f['library'] ) ? $f['library'] : '';
        $ver  = isset( $f['version'] ) ? $f['version'] : '';
        $cve  = isset( $f['cve_id'] ) ? $f['cve_id'] : '';
        $risk = isset( $f['risk'] ) ? $f['risk'] : '';
        $out .= "  {$lib}@{$ver} [" . strtoupper( $risk ) . "] {$cve}\n";
    }
}

// -- AST Scan Detail --
if ( ! empty( $entry['ast_scan_detail'] ) ) {
    $out .= "\n--- AST SCAN ---\n";
    foreach ( $entry['ast_scan_detail'] as $plugin_file => $detail ) {
        $name = isset( $detail['name'] ) ? $detail['name'] : $plugin_file;
        $dir  = isset( $detail['dir'] ) ? $detail['dir'] : '?';
        $findings = isset( $detail['findings'] ) ? $detail['findings'] : array();
        $out .= "  Plugin: {$name}\n";
        $out .= "    Dir:   {$dir}\n";
        if ( ! empty( $findings ) ) {
            foreach ( $findings as $f ) {
                $label  = isset( $f['label'] ) ? $f['label'] : '';
                $file   = isset( $f['file'] ) ? $f['file'] : '';
                $risk   = isset( $f['risk'] ) ? $f['risk'] : '';
                $line   = isset( $f['line'] ) ? $f['line'] : 0;
                $cat    = isset( $f['ast_cat'] ) ? $f['ast_cat'] : '';
                $out .= "    [" . strtoupper( $risk ) . "][{$cat}] {$label} in {$file}:{$line}\n";
            }
        } else {
            $out .= "    (no findings)\n";
        }
    }
}

// -- JS Libraries --
if ( ! empty( $entry['js_libraries'] ) ) {
    $out .= "\n--- JS LIBRARIES (" . count( $entry['js_libraries'] ) . ") ---\n";
    foreach ( $entry['js_libraries'] as $lib ) {
        $name    = isset( $lib['name'] ) ? $lib['name'] : '';
        $version = isset( $lib['version'] ) ? $lib['version'] : '';
        $source  = isset( $lib['source'] ) ? $lib['source'] : '';
        $file    = isset( $lib['file'] ) ? $lib['file'] : '';
        $detected = isset( $lib['detected'] ) ? $lib['detected'] : '';
        $out .= "  {$name}@{$version} ({$source}, {$detected}) in {$file}\n";
    }
}

// -- Errors --
$out .= "\n--- ERRORS ---\n";
if ( ! empty( $entry['errors'] ) ) {
    foreach ( $entry['errors'] as $err ) {
        $out .= "  " . $err . "\n";
    }
} else {
    $out .= "  (none)\n";
}

echo esc_html( $out );
?>
                    </pre>
                </details>
            <?php endforeach; ?>
        </div>
        <?php
    }

}
