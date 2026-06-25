<?php
if ( ! defined( 'ABSPATH' ) ) exit;

class WPIDS_Admin {

    public function __construct() {
        add_action( 'admin_menu', array( $this, 'add_menu_page' ) );
        add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
        add_action( 'admin_post_wpids_rollback', array( $this, 'handle_rollback' ) );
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

    private function render_api_config_notice() {
        $missing = array();

        if ( ! defined( 'WPIDS_CVE_API_URL' ) ) {
            $missing[] = 'WPIDS_CVE_API_URL';
        }

        if ( defined( 'WPIDS_PREMIUM_VERSION' ) && ! defined( 'WPIDS_PREMIUM_API_URL' ) ) {
            $missing[] = 'WPIDS_PREMIUM_API_URL';
        }

        if ( empty( $missing ) ) {
            return;
        }

        $message = sprintf(
            __( 'WP Insecure Dependency Scanner: %s must be defined in wp-config.php for the plugin to function.', 'wp-insecure-dependency-scanner' ),
            implode( ' and ', $missing )
        );
        printf( '<div class="notice notice-error"><p><strong>%s</strong></p></div>', esc_html( $message ) );
    }

    public function render_page() {
        $this->render_api_config_notice();

        $available = get_option( 'wpids_available_patches', array() );
        if ( ! is_array( $available ) ) {
            $available = array();
        }

        $log = get_option( 'wpids_patch_log', array() );
        if ( ! is_array( $log ) ) {
            $log = array();
        }

        $last_run = get_option( 'wpids_last_run', 0 );

        $applied_patch_ids = array();
        foreach ( $log as $entry ) {
            if ( isset( $entry['patch_id'], $entry['status'] ) && $entry['status'] === 'applied' ) {
                $applied_patch_ids[ $entry['patch_id'] ] = true;
            }
        }
        ?>
        <div class="wrap">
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

            <?php if ( ! empty( $available ) ) : ?>
                <h2><?php esc_html_e( 'Available Patches', 'wp-insecure-dependency-scanner' ); ?></h2>
                <p><?php esc_html_e( 'Review and apply security patches for vulnerable libraries discovered in your plugins.', 'wp-insecure-dependency-scanner' ); ?></p>

                <table class="wp-list-table widefat fixed striped">
                    <thead>
                        <tr>
                            <th><?php esc_html_e( 'CVE', 'wp-insecure-dependency-scanner' ); ?></th>
                            <th><?php esc_html_e( 'Library', 'wp-insecure-dependency-scanner' ); ?></th>
                            <th><?php esc_html_e( 'Plugin', 'wp-insecure-dependency-scanner' ); ?></th>
                            <th><?php esc_html_e( 'Severity', 'wp-insecure-dependency-scanner' ); ?></th>
                            <th><?php esc_html_e( 'Actions', 'wp-insecure-dependency-scanner' ); ?></th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ( $available as $patch ) : ?>
                            <?php
                            $patch_id = isset( $patch['patch_id'] ) ? $patch['patch_id'] : '';
                            $already  = isset( $applied_patch_ids[ $patch_id ] );
                            ?>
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
                                <td>
                                    <?php if ( $already ) : ?>
                                        <span class="description"><?php esc_html_e( 'Already applied', 'wp-insecure-dependency-scanner' ); ?></span>
                                    <?php else : ?>
                                        <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                                            <input type="hidden" name="action" value="wpids_apply">
                                            <input type="hidden" name="patch_id" value="<?php echo esc_attr( $patch_id ); ?>">
                                            <?php wp_nonce_field( 'wpids_apply_' . $patch_id ); ?>
                                            <button type="submit" class="button button-primary button-small wpids-apply">
                                                <?php esc_html_e( 'Apply', 'wp-insecure-dependency-scanner' ); ?>
                                            </button>
                                        </form>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>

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
                        <th><?php esc_html_e( 'Actions', 'wp-insecure-dependency-scanner' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php if ( empty( $log ) ) : ?>
                        <tr>
                            <td colspan="6">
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
                                <td>
                                    <?php if ( $status === 'applied' && ! empty( $entry['patch_id'] ) ) : ?>
                                        <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                                            <input type="hidden" name="action" value="wpids_rollback">
                                            <input type="hidden" name="patch_id" value="<?php echo esc_attr( $entry['patch_id'] ); ?>">
                                            <input type="hidden" name="plugin" value="<?php echo esc_attr( $entry['plugin'] ); ?>">
                                            <?php wp_nonce_field( 'wpids_rollback_' . $entry['patch_id'] ); ?>
                                            <button type="submit" class="button button-small">
                                                <?php esc_html_e( 'Rollback', 'wp-insecure-dependency-scanner' ); ?>
                                            </button>
                                        </form>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    <?php endif; ?>
                </tbody>
            </table>
        </div>
        <?php
    }

    public function handle_rollback() {
        if ( ! current_user_can( 'manage_options' ) ) {
            wp_die( esc_html__( 'Unauthorized', 'wp-insecure-dependency-scanner' ) );
        }

        $patch_id = isset( $_POST['patch_id'] ) ? sanitize_text_field( wp_unslash( $_POST['patch_id'] ) ) : '';
        $plugin   = isset( $_POST['plugin'] ) ? sanitize_text_field( wp_unslash( $_POST['plugin'] ) ) : '';

        if ( empty( $patch_id ) || empty( $plugin ) ) {
            wp_die( esc_html__( 'Missing parameters', 'wp-insecure-dependency-scanner' ) );
        }

        check_admin_referer( 'wpids_rollback_' . $patch_id );

        $available = get_option( 'wpids_available_patches', array() );
        $patch     = null;
        foreach ( $available as $p ) {
            if ( isset( $p['patch_id'] ) && $p['patch_id'] === $patch_id ) {
                $patch = $p;
                break;
            }
        }

        $plugin_slug = dirname( $plugin );
        $log = get_option( 'wpids_patch_log', array() );

        if ( ! is_array( $log ) ) {
            $log = array();
        }

        if ( $patch && isset( $patch['remediation_type'] ) && $patch['remediation_type'] === 'vendor_replace_archive' ) {
            $upgrade      = isset( $patch['upgrade_metadata'] ) ? $patch['upgrade_metadata'] : array();
            $package_name = isset( $upgrade['package_name'] ) ? $upgrade['package_name'] : '';
            $package_path = '';

            if ( ! empty( $package_name ) ) {
                $parts = explode( '/', $package_name, 2 );
                if ( count( $parts ) === 2 ) {
                    $package_path = 'vendor/' . $parts[0] . '/' . $parts[1];
                }
            }

            if ( ! empty( $package_path ) ) {
                if ( ! class_exists( 'WPIDS_Package_Patcher' ) ) {
                    require_once WPIDS_PLUGIN_DIR . 'includes/package-patcher.php';
                }
                $pp          = new WPIDS_Package_Patcher();
                $restored    = $pp->restore_package_archive( $plugin_slug, $package_name, WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $package_path );
                $restore_msg = $restored ? 'Package subtree restored from archive.' : 'Package archive restore failed.';
            } else {
                $restore_msg = 'Could not resolve package path for restore.';
            }
        } else {
            $rollback = new WPIDS_Rollback();
            $store    = $rollback->get_rollback_data( $patch_id );

            foreach ( $store as $key => $data ) {
                $parts = explode( ':', $key );
                if ( count( $parts ) >= 2 ) {
                    $rollback->restore( $parts[0], $parts[1], $patch_id );
                }
            }

            $restore_msg = 'Files restored from backup.';
        }

        foreach ( $log as &$entry ) {
            if ( isset( $entry['patch_id'] ) && $entry['patch_id'] === $patch_id ) {
                $entry['status'] = 'manually_rolled_back';
                break;
            }
        }
        update_option( 'wpids_patch_log', $log );

        wp_redirect(
            admin_url( 'tools.php?page=wp-insecure-dependency-scanner' )
        );
        exit;
    }
}
