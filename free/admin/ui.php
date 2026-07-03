<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Admin {

    public function __construct() {
        add_action( 'admin_menu', array( $this, 'add_menu_page' ) );
        add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
        add_action( 'wp_ajax_wpids_set_view', array( $this, 'ajax_set_view' ) );
        add_action( 'wp_ajax_wpids_scan_plugin', array( $this, 'ajax_scan_plugin' ) );
        add_filter( 'plugin_action_links', array( $this, 'add_plugin_scan_link' ), 10, 2 );
        add_action( 'admin_notices', array( $this, 'render_scan_notice' ) );
    }

    public function enqueue_assets( $hook ) {
        if ( $hook !== 'plugins_page_wp-insecure-dependency-scanner' ) {
            return;
        }

        wp_enqueue_style(
            'wpids-admin',
            plugins_url( 'admin/css/admin.css', WPIDS_PLUGIN_FILE ),
            array(),
            WPIDS_VERSION
        );

        wp_enqueue_script(
            'wpids-admin',
            plugins_url( 'admin/js/admin.js', WPIDS_PLUGIN_FILE ),
            array( 'jquery' ),
            WPIDS_VERSION,
            true
        );

        $current_view = get_user_meta( get_current_user_id(), 'wpids_view', true ) ?: 'technical';
        wp_localize_script( 'wpids-admin', 'wpidsL10n', array(
            'noPatches'   => __( 'No vulnerabilities found. Your dependencies appear to be up to date.', 'wp-insecure-dependency-scanner' ),
            'currentView' => $current_view,
            'nonce'       => wp_create_nonce( 'wpids_set_view' ),
            'scanNonce'   => wp_create_nonce( 'wpids_scan_plugin' ),
        ) );
    }

    public function add_menu_page() {
        add_submenu_page(
            'plugins.php',
            __( 'Scan Plugin Vulnerabilities', 'wp-insecure-dependency-scanner' ),
            __( 'Scan Plugin Vulnerabilities', 'wp-insecure-dependency-scanner' ),
            'manage_options',
            'wp-insecure-dependency-scanner',
            array( $this, 'render_page' )
        );
    }

    public function add_plugin_scan_link( $actions, $plugin_file ) {
        if ( $plugin_file !== plugin_basename( WPIDS_PLUGIN_FILE ) ) {
            return $actions;
        }

        $actions['wpids_scan'] = sprintf(
            '<a href="%s">%s</a>',
            admin_url( 'plugins.php?page=wp-insecure-dependency-scanner&scan=1' ),
            esc_html__( 'Scan', 'wp-insecure-dependency-scanner' )
        );

        return $actions;
    }

    public function ajax_scan_plugin() {
        check_ajax_referer( 'wpids_scan_plugin', '_wpnonce' );

        if ( ! current_user_can( 'manage_options' ) ) {
            wp_send_json_error( array(
                'message' => __( 'Unauthorized.', 'wp-insecure-dependency-scanner' ),
            ) );
        }

        $result = wpids_do_discovery();

        if ( is_wp_error( $result ) ) {
            $type = $result->get_error_code() === 'no_vulnerabilities' ? 'success' : 'error';
            set_transient( 'wpids_scan_notice', array(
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
        $message = sprintf(
            __( 'Scan complete. Found %d vulnerability(ies) and %d source finding(s).', 'wp-insecure-dependency-scanner' ),
            $count,
            $source_count
        );

        set_transient( 'wpids_scan_notice', array(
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

    public function render_scan_notice() {
        $screen = get_current_screen();
        if ( ! $screen || strpos( $screen->id, 'wp-insecure-dependency-scanner' ) === false ) {
            return;
        }

        $notice = get_transient( 'wpids_scan_notice' );
        if ( ! $notice || ! isset( $notice['type'], $notice['message'] ) ) {
            return;
        }
        delete_transient( 'wpids_scan_notice' );

        $class = $notice['type'] === 'error' ? 'notice-error' : 'notice-success';
        printf(
            '<div class="notice %s is-dismissible"><p><strong>%s</strong></p></div>',
            esc_attr( $class ),
            esc_html( $notice['message'] )
        );
    }

    public function ajax_set_view() {
        check_ajax_referer( 'wpids_set_view', '_wpnonce' );
        $view = isset( $_POST['view'] ) && $_POST['view'] === 'business' ? 'business' : 'technical';
        update_user_meta( get_current_user_id(), 'wpids_view', $view );
        wp_send_json_success();
    }

    private function render_technical_table( array $items, string $type ) {
        if ( $type === 'cve' ) : ?>
            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th><?php esc_html_e( 'CVE', 'wp-insecure-dependency-scanner' ); ?></th>
                        <th><?php esc_html_e( 'Library', 'wp-insecure-dependency-scanner' ); ?></th>
                        <th><?php esc_html_e( 'Plugin', 'wp-insecure-dependency-scanner' ); ?></th>
                        <th><?php esc_html_e( 'Severity', 'wp-insecure-dependency-scanner' ); ?></th>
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
                        <th><?php esc_html_e( 'Type', 'wp-insecure-dependency-scanner' ); ?></th>
                        <th><?php esc_html_e( 'Description', 'wp-insecure-dependency-scanner' ); ?></th>
                        <th><?php esc_html_e( 'File', 'wp-insecure-dependency-scanner' ); ?></th>
                        <th><?php esc_html_e( 'Risk', 'wp-insecure-dependency-scanner' ); ?></th>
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
        $classifier  = new WPIDS_Impact_Classifier();
        $categories  = WPIDS_Impact_Classifier::IMPACT_CATEGORIES;
        $all_findings = array_merge(
            array_map( array( $classifier, 'classify_single' ), $patches ),
            $source_findings
        );

        $grouped = array();
        foreach ( $categories as $cat_key => $cat_info ) {
            $grouped[ $cat_key ] = array(
                'info'  => $cat_info,
                'items' => array(),
            );
        }

        $highest_risk = 'low';
        foreach ( $all_findings as $item ) {
            $bi = isset( $item['business_impact'] ) ? $item['business_impact'] : array( 'top_category' => 'data_leak', 'risk' => 'medium' );
            $top_cat = $bi['top_category'];
            $risk    = $bi['risk'];
            if ( isset( $grouped[ $top_cat ] ) ) {
                $grouped[ $top_cat ]['items'][] = $item;
            }
            if ( $risk === 'critical' ) {
                $highest_risk = 'critical';
            } elseif ( $risk === 'high' && $highest_risk !== 'critical' ) {
                $highest_risk = 'high';
            } elseif ( $risk === 'medium' && $highest_risk === 'low' ) {
                $highest_risk = 'medium';
            }
        }

        $risk_colors = array(
            'critical' => '#d63638',
            'high'     => '#f0ad4e',
            'medium'   => '#f0ad4e',
            'low'      => '#46b450',
        );

        ?>
        <div class="wpids-impact-summary">
            <div class="wpids-impact-badge wpids-risk-<?php echo esc_attr( $highest_risk ); ?>">
                <span class="wpids-risk-label"><?php esc_html_e( 'Overall Risk:', 'wp-insecure-dependency-scanner' ); ?></span>
                <span class="wpids-risk-value"><?php echo esc_html( ucfirst( $highest_risk ) ); ?></span>
            </div>
        </div>

        <?php foreach ( $grouped as $cat_key => $group ) : ?>
            <?php if ( empty( $group['items'] ) ) continue; ?>
            <div class="wpids-impact-category">
                <div class="wpids-cat-header">
                    <span class="dashicons <?php echo esc_attr( $group['info']['icon'] ); ?>"></span>
                    <strong><?php echo esc_html( $group['info']['label'] ); ?></strong>
                    <span class="wpids-cat-count"><?php echo count( $group['items'] ); ?> <?php esc_html_e( 'finding(s)', 'wp-insecure-dependency-scanner' ); ?></span>
                </div>

                <p class="wpids-cat-description"><?php echo esc_html( $group['info']['description'] ); ?></p>

                <table class="wp-list-table widefat fixed striped">
                    <thead>
                        <tr>
                            <?php if ( isset( $group['items'][0]['cve_id'] ) ) : ?>
                                <th><?php esc_html_e( 'CVE', 'wp-insecure-dependency-scanner' ); ?></th>
                                <th><?php esc_html_e( 'Library', 'wp-insecure-dependency-scanner' ); ?></th>
                            <?php else : ?>
                                <th><?php esc_html_e( 'Type', 'wp-insecure-dependency-scanner' ); ?></th>
                                <th><?php esc_html_e( 'Description', 'wp-insecure-dependency-scanner' ); ?></th>
                            <?php endif; ?>
                            <th><?php esc_html_e( 'Risk', 'wp-insecure-dependency-scanner' ); ?></th>
                            <th><?php esc_html_e( 'Plugin', 'wp-insecure-dependency-scanner' ); ?></th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ( $group['items'] as $item ) : ?>
                            <tr>
                                <?php if ( isset( $item['cve_id'] ) ) : ?>
                                    <td><?php echo esc_html( $item['cve_id'] ); ?></td>
                                    <td><?php echo esc_html( isset( $item['library'] ) ? $item['library'] : '' ); ?></td>
                                <?php else : ?>
                                    <td><?php echo esc_html( isset( $item['label'] ) ? $item['label'] : '' ); ?></td>
                                    <td><?php echo esc_html( isset( $item['description'] ) ? $item['description'] : '' ); ?></td>
                                <?php endif; ?>
                                <td>
                                    <?php
                                    $bi = isset( $item['business_impact'] ) ? $item['business_impact'] : array( 'risk' => 'medium' );
                                    $risk = isset( $bi['risk'] ) ? $bi['risk'] : 'medium';
                                    $color = isset( $risk_colors[ $risk ] ) ? $risk_colors[ $risk ] : '#777';
                                    ?>
                                    <span style="color:<?php echo esc_attr( $color ); ?>;font-weight:600;"><?php echo esc_html( ucfirst( $risk ) ); ?></span>
                                </td>
                                <td><?php echo esc_html( isset( $item['plugin'] ) ? $item['plugin'] : '—' ); ?></td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
        <?php endforeach;

        if ( empty( $all_findings ) ) {
            echo '<p>' . esc_html__( 'No business impact data available. Run a scan to generate a business impact assessment.', 'wp-insecure-dependency-scanner' ) . '</p>';
        }
    }

    public function render_page() {
        if ( isset( $_GET['scan'] ) && $_GET['scan'] === '1' ) {
            wpids_do_discovery();
        }

        $available = get_option( 'wpids_available_patches', array() );
        if ( ! is_array( $available ) ) {
            $available = array();
        }

        $source_findings = get_option( 'wpids_source_findings', array() );
        if ( ! is_array( $source_findings ) ) {
            $source_findings = array();
        }

        $log = get_option( 'wpids_patch_log', array() );
        if ( ! is_array( $log ) ) {
            $log = array();
        }

        $last_run    = get_option( 'wpids_last_run', 0 );
        $current_view = get_user_meta( get_current_user_id(), 'wpids_view', true ) ?: 'technical';
        ?>
        <div class="wrap wpids-wrap">
            <h1><?php esc_html_e( 'WP Insecure Dependency Scanner', 'wp-insecure-dependency-scanner' ); ?></h1>
            <p>
                <?php esc_html_e( 'Last scan:', 'wp-insecure-dependency-scanner' ); ?>
                <?php
                if ( $last_run ) {
                    echo esc_html( wp_date( 'Y-m-d H:i:s', $last_run ) );
                } else {
                    esc_html_e( 'Never', 'wp-insecure-dependency-scanner' );
                }
                ?>
                <button class="button wpids-scan-now" data-nonce="<?php echo esc_attr( wp_create_nonce( 'wpids_scan_plugin' ) ); ?>">
                    <span class="dashicons dashicons-update"></span>
                    <?php esc_html_e( 'Run Scan Now', 'wp-insecure-dependency-scanner' ); ?>
                </button>
                <span class="wpids-scan-spinner" style="display:none;"><?php esc_html_e( 'Scanning...', 'wp-insecure-dependency-scanner' ); ?></span>
            </p>

            <h2 class="nav-tab-wrapper wpids-view-tabs">
                <a href="#wpids-view-technical" class="nav-tab <?php echo $current_view === 'technical' ? 'nav-tab-active' : ''; ?>" data-view="technical">
                    <span class="dashicons dashicons-editor-code"></span>
                    <?php esc_html_e( 'Technical Details', 'wp-insecure-dependency-scanner' ); ?>
                </a>
                <a href="#wpids-view-business" class="nav-tab <?php echo $current_view === 'business' ? 'nav-tab-active' : ''; ?>" data-view="business">
                    <span class="dashicons dashicons-chart-area"></span>
                    <?php esc_html_e( 'Business Impact', 'wp-insecure-dependency-scanner' ); ?>
                </a>
            </h2>

            <!-- Business Impact View -->
            <?php if ( ! empty( $available ) || ! empty( $source_findings ) ) : ?>
                <div class="wpids-view-panel <?php echo $current_view === 'business' ? '' : 'hidden'; ?>" id="wpids-view-business">
                    <h2><?php esc_html_e( 'Business Impact Summary', 'wp-insecure-dependency-scanner' ); ?></h2>
                    <p><?php esc_html_e( 'Vulnerabilities grouped by the type of business risk they pose to your site.', 'wp-insecure-dependency-scanner' ); ?></p>

                    <?php $this->render_business_impact_view( $available, $source_findings ); ?>
                </div>
            <?php endif; ?>

            <h2><?php esc_html_e( 'Plugin Vulnerabilities', 'wp-insecure-dependency-scanner' ); ?></h2>

            <?php $this->render_plugin_vulnerabilities(); ?>

            <details class="wpids-scan-log">
                <summary>
                    <?php esc_html_e( 'Scan Log', 'wp-insecure-dependency-scanner' ); ?>
                </summary>
                <?php $this->render_scan_log(); ?>
            </details>
        </div>
        <?php
    }

    private function render_plugin_vulnerabilities() {
        $logs = get_option( 'wpids_scan_log', array() );
        if ( empty( $logs ) ) {
            echo '<p>' . esc_html__( 'No scan data yet. Run a scan to see plugin vulnerability status.', 'wp-insecure-dependency-scanner' ) . '</p>';
            return;
        }

        $latest = end( $logs );
        $plugin_data = isset( $latest['plugins'] ) && is_array( $latest['plugins'] ) ? $latest['plugins'] : array();
        if ( empty( $plugin_data ) ) {
            echo '<p>' . esc_html__( 'No plugins were scanned.', 'wp-insecure-dependency-scanner' ) . '</p>';
            return;
        }

        $js_findings = get_option( 'wpids_js_findings', array() );
        if ( ! is_array( $js_findings ) ) {
            $js_findings = array();
        }

        $source_findings = get_option( 'wpids_source_findings', array() );
        if ( ! is_array( $source_findings ) ) {
            $source_findings = array();
        }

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

        $highest_risk = 'low';
        foreach ( $plugin_data as $plugin_file => $plugin_info ) {
            if ( is_string( $plugin_info ) ) {
                continue;
            }
            $ps = isset( $plugin_info['status'] ) ? $plugin_info['status'] : 'green';
            if ( $ps === 'red' ) {
                $highest_risk = 'critical';
            } elseif ( $ps === 'yellow' && $highest_risk !== 'critical' ) {
                $highest_risk = 'high';
            }
            $slug = dirname( $plugin_file );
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
            foreach ( $plugin_js_vulns[ $slug ] ?? array() as $jv ) {
                $r = isset( $jv['risk'] ) ? $jv['risk'] : '';
                if ( $r === 'critical' ) {
                    $highest_risk = 'critical';
                } elseif ( $r === 'high' && $highest_risk !== 'critical' ) {
                    $highest_risk = 'high';
                } elseif ( $r === 'medium' && $highest_risk === 'low' ) {
                    $highest_risk = 'medium';
                }
            }
        }

        $risk_colors = array(
            'critical' => '#d63638',
            'high'     => '#f0ad4e',
            'medium'   => '#f0ad4e',
            'low'      => '#46b450',
        );
        ?>
        <div class="wpids-impact-summary">
            <div class="wpids-impact-badge wpids-risk-<?php echo esc_attr( $highest_risk ); ?>">
                <span class="wpids-risk-label"><?php esc_html_e( 'Overall Risk:', 'wp-insecure-dependency-scanner' ); ?></span>
                <span class="wpids-risk-value"><?php echo esc_html( ucfirst( $highest_risk ) ); ?></span>
            </div>
        </div>

        <table class="wp-list-table widefat fixed striped">
            <thead>
                <tr>
                    <th><?php esc_html_e( 'Plugin', 'wp-insecure-dependency-scanner' ); ?></th>
                    <th><?php esc_html_e( 'Status', 'wp-insecure-dependency-scanner' ); ?></th>
                    <th><?php esc_html_e( 'Composer Vulns', 'wp-insecure-dependency-scanner' ); ?></th>
                    <th><?php esc_html_e( 'JS Vulns', 'wp-insecure-dependency-scanner' ); ?></th>
                    <th><?php esc_html_e( 'Source Findings', 'wp-insecure-dependency-scanner' ); ?></th>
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

                    $plugin_slug = dirname( $plugin_file );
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

                    $col_colors['composer'] = $composer_high ? 'red' : ( $composer_any ? 'yellow' : '' );
                    $col_colors['js']       = $js_high       ? 'red' : ( $js_any       ? 'yellow' : '' );
                    $col_colors['source']   = $source_high   ? 'red' : ( $source_any   ? 'yellow' : '' );

                    if ( $composer_high || $js_high || $source_high ) {
                        $status = 'red';
                    } elseif ( $composer_any || $js_any || $source_any || $base_status === 'yellow' || $base_status === 'red' ) {
                        $status = 'yellow';
                    } else {
                        $status = $base_status;
                    }

                    $label     = $status === 'red'
                        ? __( 'High/Critical', 'wp-insecure-dependency-scanner' )
                        : ( $status === 'yellow' ? __( 'Medium/Low', 'wp-insecure-dependency-scanner' ) : __( 'Secure', 'wp-insecure-dependency-scanner' ) );

                    $risk_map = array( 'red' => '#d63638', 'yellow' => '#f0ad4e' );
                ?>
                    <tr>
                        <td><?php echo esc_html( $name ); ?></td>
                        <td>
                            <span class="wpids-plugin-status">
                                <span class="wpids-traffic-light wpids-light-<?php echo esc_attr( $status ); ?>"></span>
                                <?php echo esc_html( $label ); ?>
                            </span>
                        </td>
                        <td style="<?php echo $col_colors['composer'] ? sprintf( 'font-weight:700;color:%s;', $risk_map[ $col_colors['composer'] ] ) : ''; ?>"><?php echo $composer_any ? esc_html( $vulns ) : '—'; ?></td>
                        <td style="<?php echo $col_colors['js'] ? sprintf( 'font-weight:700;color:%s;', $risk_map[ $col_colors['js'] ] ) : ''; ?>"><?php echo $js_any ? esc_html( $js_vuln_count ) : '—'; ?></td>
                        <td style="<?php echo $col_colors['source'] ? sprintf( 'font-weight:700;color:%s;', $risk_map[ $col_colors['source'] ] ) : ''; ?>"><?php echo $source_any ? esc_html( $source_count ) : '—'; ?></td>
                    </tr>
                    <?php if ( ! empty( $source_entries ) ) : ?>
                    <tr>
                        <td colspan="5" style="padding:0;">
                            <details style="padding:4px 8px 4px 32px;">
                                <summary style="cursor:pointer;font-weight:600;"><?php esc_html_e( 'Source Code Findings', 'wp-insecure-dependency-scanner' ); ?></summary>
                                <ul style="margin:4px 0 4px 16px;list-style:disc;">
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
                        </td>
                    </tr>
                    <?php endif; ?>
                <?php endforeach; ?>
                <?php if ( ! $any_structured ) : ?>
                    <tr>
                        <td colspan="5"><?php esc_html_e( 'No plugin status data available.', 'wp-insecure-dependency-scanner' ); ?></td>
                    </tr>
                <?php endif; ?>
            </tbody>
        </table>
        <?php
    }

    private function render_scan_log() {
        $logs = get_option( 'wpids_scan_log', array() );
        if ( empty( $logs ) ) {
            echo '<p>' . esc_html__( 'No scan logs yet.', 'wp-insecure-dependency-scanner' ) . '</p>';
            return;
        }

        ?>
        <div class="wpids-debug-log">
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
                    <pre class="wpids-debug-pre">
<?php
$out = '';

// -- Header --
$out .= "=== SCAN SUMMARY ===\n";
$out .= "Timestamp:    " . wp_date( 'Y-m-d H:i:s', $entry['timestamp'] ) . "\n";
$out .= "Total Time:   " . ( isset( $entry['duration'] ) ? number_format( $entry['duration'], 2 ) . 's' : '—' ) . "\n";
$out .= "Memory Peak:  " . ( isset( $entry['memory_peak'] ) ? size_format( $entry['memory_peak'] ) : '—' ) . "\n";

// -- Step Timing --
if ( ! empty( $entry['step_timing'] ) ) {
    $out .= "\n--- STEP TIMING ---\n";
    foreach ( $entry['step_timing'] as $step => $secs ) {
        $out .= "  " . str_pad( $step, 30 ) . number_format( $secs, 4 ) . "s\n";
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
    $status = isset( $plugin_info['status'] ) ? strtoupper( $plugin_info['status'] ) : 'GREEN';
    $vulns  = isset( $plugin_info['vulnerabilities'] ) ? $plugin_info['vulnerabilities'] : 0;
    $composer = isset( $plugin_info['has_composer'] ) ? ( $plugin_info['has_composer'] ? 'yes' : 'no' ) : '—';
    $out .= "  [{$status}] {$name}\n";
    $out .= "    File:       {$plugin_file}\n";
    $out .= "    Composer:   {$composer}\n";
    if ( ! empty( $plugin_info['composer_file'] ) ) {
        $out .= "    Source:     " . $plugin_info['composer_file'] . "\n";
    }
    $out .= "    Vulns:      {$vulns}\n";
    if ( ! empty( $plugin_info['errors'] ) ) {
        $out .= "    Errors:     " . implode( '; ', $plugin_info['errors'] ) . "\n";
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
