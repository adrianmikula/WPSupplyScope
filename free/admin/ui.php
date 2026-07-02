<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Admin {

    public function __construct() {
        add_action( 'admin_menu', array( $this, 'add_menu_page' ) );
        add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
        add_action( 'wp_ajax_wpids_set_view', array( $this, 'ajax_set_view' ) );
    }

    public function enqueue_assets( $hook ) {
        if ( $hook !== 'tools_page_wp-insecure-dependency-scanner' ) {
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
        ) );
    }

    public function add_menu_page() {
        add_management_page(
            __( 'Dependency Scanner', 'wp-insecure-dependency-scanner' ),
            __( 'Dep Scanner', 'wp-insecure-dependency-scanner' ),
            'manage_options',
            'wp-insecure-dependency-scanner',
            array( $this, 'render_page' )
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

    private function render_api_config_notice() {
        if ( defined( 'WPIDS_CVE_API_URL' ) ) {
            return;
        }

        $message = __( 'WP Insecure Dependency Scanner: WPIDS_CVE_API_URL must be defined in wp-config.php for the plugin to function.', 'wp-insecure-dependency-scanner' );
        printf( '<div class="notice notice-error"><p><strong>%s</strong></p></div>', esc_html( $message ) );
    }

    public function render_page() {
        $this->render_api_config_notice();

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

            <?php if ( ! empty( $available ) || ! empty( $source_findings ) ) : ?>
                <!-- Technical Details View -->
                <div class="wpids-view-panel <?php echo $current_view === 'technical' ? '' : 'hidden'; ?>" id="wpids-view-technical">
                    <h2><?php esc_html_e( 'Vulnerable Dependencies', 'wp-insecure-dependency-scanner' ); ?></h2>
                    <p><?php esc_html_e( 'The following vulnerabilities were detected in your plugin dependencies. Automated patching is available in the premium version.', 'wp-insecure-dependency-scanner' ); ?> <a href="https://codemedicconsulting.netlify.app/?panel=services&item=web-security-pipelines" target="_blank" rel="noopener"><?php esc_html_e( 'Learn more', 'wp-insecure-dependency-scanner' ); ?></a></p>

                    <?php $this->render_technical_table( $available, 'cve' ); ?>

                    <?php if ( ! empty( $source_findings ) ) : ?>
                        <h2><?php esc_html_e( 'Source Code Findings', 'wp-insecure-dependency-scanner' ); ?></h2>
                        <p><?php esc_html_e( 'The following security concerns were detected through additional source code analysis.', 'wp-insecure-dependency-scanner' ); ?></p>
                        <?php $this->render_technical_table( $source_findings, 'source' ); ?>
                    <?php endif; ?>
                </div>

                <!-- Business Impact View -->
                <div class="wpids-view-panel <?php echo $current_view === 'business' ? '' : 'hidden'; ?>" id="wpids-view-business">
                    <h2><?php esc_html_e( 'Business Impact Summary', 'wp-insecure-dependency-scanner' ); ?></h2>
                    <p><?php esc_html_e( 'Vulnerabilities grouped by the type of business risk they pose to your site.', 'wp-insecure-dependency-scanner' ); ?></p>

                    <?php $this->render_business_impact_view( $available, $source_findings ); ?>
                </div>

                <br>
            <?php endif; ?>

            <h2><?php esc_html_e( 'Patch Log', 'wp-insecure-dependency-scanner' ); ?></h2>

            <table class="wp-list-table widefat fixed striped">
                <thead>
                    <tr>
                        <th><?php esc_html_e( 'CVE', 'wp-insecure-dependency-scanner' ); ?></th>
                        <th><?php esc_html_e( 'Library', 'wp-insecure-dependency-scanner' ); ?></th>
                        <th><?php esc_html_e( 'Plugin', 'wp-insecure-dependency-scanner' ); ?></th>
                        <th><?php esc_html_e( 'Date', 'wp-insecure-dependency-scanner' ); ?></th>
                        <th><?php esc_html_e( 'Status', 'wp-insecure-dependency-scanner' ); ?></th>
                        </tr>
                    </thead>
                <tbody>
                    <?php if ( empty( $log ) ) : ?>
                        <tr>
                            <td colspan="5">
                                <?php esc_html_e( 'No patches have been applied yet.', 'wp-insecure-dependency-scanner' ); ?>
                            </td>
                        </tr>
                    <?php else : ?>
                        <?php foreach ( array_reverse( $log ) as $entry ) : ?>
                            <tr>
                                <td><?php echo esc_html( isset( $entry['cve_id'] ) ? $entry['cve_id'] : '' ); ?></td>
                                <td><?php echo esc_html( isset( $entry['library'] ) ? $entry['library'] : '' ); ?></td>
                                <td><?php echo esc_html( isset( $entry['plugin'] ) ? $entry['plugin'] : '' ); ?></td>
                                <td>
                                    <?php
                                    echo isset( $entry['timestamp'] )
                                        ? esc_html( wp_date( 'Y-m-d H:i:s', $entry['timestamp'] ) )
                                        : '—';
                                    ?>
                                </td>
                                <td>
                                    <?php
                                    $status = isset( $entry['status'] ) ? $entry['status'] : 'unknown';
                                    echo esc_html( $status );
                                    if ( ! empty( $entry['error'] ) ) {
                                        echo '<br><small>' . esc_html( $entry['error'] ) . '</small>';
                                    }
                                    ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
        <?php
    }


}
