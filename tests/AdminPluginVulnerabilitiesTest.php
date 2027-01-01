<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class AdminPluginVulnerabilitiesTest extends PHPUnit\Framework\TestCase
{
    private $option_store = array();
    private static $loaded = false;

    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        $this->option_store = array();

        if ( ! self::$loaded ) {
            if ( ! class_exists( 'CMSS_Admin' ) ) {
                require_once dirname( __DIR__ ) . '/free/admin/ui.php';
            }
            self::$loaded = true;
        }

        Functions\when( 'get_option' )->alias( function ( $key, $default = false ) {
            return $this->option_store[ $key ] ?? $default;
        } );
        Functions\when( 'update_option' )->alias( function ( $key, $value ) {
            $this->option_store[ $key ] = $value;
            return true;
        } );
        Functions\when( '__' )->alias( function ( $text ) {
            return $text;
        } );
        Functions\when( 'esc_html__' )->alias( function ( $text ) {
            return $text;
        } );
        Functions\when( 'esc_html' )->alias( function ( $text ) {
            return $text;
        } );
        Functions\when( 'esc_attr' )->alias( function ( $text ) {
            return $text;
        } );
        Functions\when( 'wp_date' )->alias( function ( $format, $timestamp = null ) {
            return date( $format, $timestamp ?? time() );
        } );
        Functions\when( 'apply_filters' )->alias( function ( $hook, $value ) {
            return $value;
        } );
        Functions\when( 'wp_create_nonce' )->justReturn( 'test_nonce' );
        Functions\when( 'esc_html_e' )->alias( function ( $text ) {
            echo $text;
        } );
        Functions\when( 'get_user_meta' )->alias( function ( $user_id, $key, $single = false ) {
            return 'technical';
        } );
        Functions\when( 'get_current_user_id' )->justReturn( 1 );
        Functions\when( 'size_format' )->alias( function ( $bytes ) {
            return $bytes . ' bytes';
        } );
        Functions\when( 'esc_url' )->alias( function ( $url ) {
            return $url;
        } );
        Functions\when( 'plugins_url' )->alias( function ( $path = '', $plugin = '' ) {
            return 'https://example.com/wp-content/plugins/' . $path;
        } );
    }

    protected function tearDown(): void
    {
        $ob_level = ob_get_level();
        Monkey\tearDown();
        while ( ob_get_level() > $ob_level ) {
            ob_end_clean();
        }
        parent::tearDown();
    }

    public function test_ast_findings_make_plugin_high_critical_in_technical_table(): void
    {
        $plugin_file = 'ultimate-auction/ultimate-auction.php';
        $plugin_slug = 'ultimate-auction';

        $this->option_store['cmss_scan_log'] = array(
            array(
                'timestamp'        => time(),
                'duration'         => 1.0,
                'plugins'          => array(
                    $plugin_file => array(
                        'name'            => 'Ultimate WordPress Auction Plugin',
                        'status'          => 'green',
                        'errors'          => array(),
                        'vulnerabilities' => 0,
                        'has_composer'    => false,
                        'composer_file'   => '',
                    ),
                ),
                'packages'         => array(),
                'packages_by_plugin' => array(),
                'vulnerabilities'  => 0,
                'source_findings'  => 0,
                'ast_findings'     => 6,
                'source_scan_detail' => array(),
                'ast_scan_detail'  => array(
                    $plugin_file => array(
                        'name'     => 'Ultimate WordPress Auction Plugin',
                        'dir'      => '/test/wp-content/plugins/ultimate-auction/',
                        'findings' => array(
                            array( 'label' => 'Missing Authorization Check', 'file' => 'ultimate-auction.php', 'risk' => 'high', 'line' => 479, 'ast_cat' => 'auth_missing' ),
                            array( 'label' => 'Missing Authorization Check', 'file' => 'ultimate-auction.php', 'risk' => 'high', 'line' => 696, 'ast_cat' => 'auth_missing' ),
                            array( 'label' => 'Authentication Bypass', 'file' => 'ultimate-auction.php', 'risk' => 'critical', 'line' => 696, 'ast_cat' => 'auth_bypass' ),
                            array( 'label' => 'Missing Authorization Check', 'file' => 'ultimate-auction.php', 'risk' => 'high', 'line' => 786, 'ast_cat' => 'auth_missing' ),
                            array( 'label' => 'Authentication Bypass', 'file' => 'ultimate-auction.php', 'risk' => 'critical', 'line' => 786, 'ast_cat' => 'auth_bypass' ),
                            array( 'label' => 'Reflected XSS', 'file' => 'ultimate-auction.php', 'risk' => 'high', 'line' => 849, 'ast_cat' => 'xss' ),
                        ),
                    ),
                ),
                'js_scan_detail'   => array(),
                'errors'           => array(),
            ),
        );

        $this->option_store['cmss_ast_findings'] = array(
            array(
                'type'         => 'ast_auth_missing',
                'ast_category' => 'auth_missing',
                'label'        => 'Missing Authorization Check',
                'file'         => 'ultimate-auction.php',
                'line'         => 479,
                'risk'         => 'high',
                'categories'   => array( 'account_access' ),
                'description'  => 'Potential privilege escalation in AJAX handler',
                'remediation'  => 'AJAX handler missing current_user_can()/user_can() capability check',
                'source'       => true,
                'ast'          => true,
                'plugin'       => $plugin_slug,
            ),
            array(
                'type'         => 'ast_auth_missing',
                'ast_category' => 'auth_missing',
                'label'        => 'Missing Authorization Check',
                'file'         => 'ultimate-auction.php',
                'line'         => 696,
                'risk'         => 'high',
                'categories'   => array( 'account_access' ),
                'description'  => 'Potential privilege escalation in AJAX handler',
                'remediation'  => 'AJAX handler missing current_user_can()/user_can() capability check',
                'source'       => true,
                'ast'          => true,
                'plugin'       => $plugin_slug,
            ),
            array(
                'type'         => 'ast_auth_bypass',
                'ast_category' => 'auth_bypass',
                'label'        => 'Authentication Bypass',
                'file'         => 'ultimate-auction.php',
                'line'         => 696,
                'risk'         => 'critical',
                'categories'   => array( 'account_access' ),
                'description'  => 'Potential auth bypass in nopriv AJAX handler',
                'remediation'  => 'wp_ajax_nopriv_* handler without is_user_logged_in() check',
                'source'       => true,
                'ast'          => true,
                'plugin'       => $plugin_slug,
            ),
            array(
                'type'         => 'ast_auth_missing',
                'ast_category' => 'auth_missing',
                'label'        => 'Missing Authorization Check',
                'file'         => 'ultimate-auction.php',
                'line'         => 786,
                'risk'         => 'high',
                'categories'   => array( 'account_access' ),
                'description'  => 'Potential privilege escalation in AJAX handler',
                'remediation'  => 'AJAX handler missing current_user_can()/user_can() capability check',
                'source'       => true,
                'ast'          => true,
                'plugin'       => $plugin_slug,
            ),
            array(
                'type'         => 'ast_auth_bypass',
                'ast_category' => 'auth_bypass',
                'label'        => 'Authentication Bypass',
                'file'         => 'ultimate-auction.php',
                'line'         => 786,
                'risk'         => 'critical',
                'categories'   => array( 'account_access' ),
                'description'  => 'Potential auth bypass in nopriv AJAX handler',
                'remediation'  => 'wp_ajax_nopriv_* handler without is_user_logged_in() check',
                'source'       => true,
                'ast'          => true,
                'plugin'       => $plugin_slug,
            ),
            array(
                'type'         => 'ast_xss',
                'ast_category' => 'xss',
                'label'        => 'Reflected XSS',
                'file'         => 'ultimate-auction.php',
                'line'         => 849,
                'risk'         => 'high',
                'categories'   => array( 'defacement' ),
                'description'  => 'Potential XSS in function(): user input reaches output without sanitization',
                'remediation'  => '$_GET/$_POST/$_REQUEST reaches echo/print without esc_html()/esc_attr()/wp_kses()',
                'source'       => true,
                'ast'          => true,
                'plugin'       => $plugin_slug,
            ),
        );

        $this->option_store['cmss_js_findings'] = array();
        $this->option_store['cmss_source_findings'] = array();
        $this->option_store['cmss_available_patches'] = array();
        $this->option_store['cmss_patch_velocity'] = array();

        $admin = new CMSS_Admin();
        $ref_method = new ReflectionMethod( $admin, 'render_plugin_vulnerabilities' );
        $ref_method->setAccessible( true );

        ob_start();
        $ref_method->invoke( $admin );
        $output = ob_get_clean();

        $this->assertStringContainsString(
            'High/Critical',
            $output,
            'Plugin with AST findings should show "High/Critical" status in the technical details table'
        );

        $this->assertStringContainsString(
            '6',
            $output,
            'Plugin with 6 AST findings should show count 6 in the AST findings column'
        );

        $this->assertStringNotContainsString(
            'Secure',
            $output,
            'Plugin with HIGH/CRITICAL AST findings should NOT show "Secure"'
        );
    }

    public function test_ast_only_plugin_not_affected_by_empty_composer_or_source(): void
    {
        $plugin_file = 'download-manager/download-manager.php';
        $plugin_slug = 'download-manager';

        $this->option_store['cmss_scan_log'] = array(
            array(
                'timestamp'        => time(),
                'duration'         => 1.0,
                'plugins'          => array(
                    $plugin_file => array(
                        'name'            => 'Download Manager',
                        'status'          => 'green',
                        'errors'          => array(),
                        'vulnerabilities' => 0,
                        'has_composer'    => false,
                        'composer_file'   => '',
                    ),
                ),
                'packages'         => array(),
                'vulnerabilities'  => 0,
                'source_findings'  => 0,
                'ast_findings'     => 11,
                'source_scan_detail' => array(),
                'ast_scan_detail'  => array(),
                'js_scan_detail'   => array(),
                'errors'           => array(),
            ),
        );

        $this->option_store['cmss_ast_findings'] = array(
            array(
                'type'         => 'ast_sqli',
                'ast_category' => 'sqli',
                'label'        => 'SQL Injection',
                'file'         => 'User.php',
                'line'         => 183,
                'risk'         => 'critical',
                'categories'   => array( 'ransomware', 'data_leak' ),
                'description'  => 'Potential SQLi: $wpdb->query() called without $wpdb->prepare()',
                'remediation'  => '$wpdb->query()/get_results() called with user-supplied input without $wpdb->prepare()',
                'source'       => true,
                'ast'          => true,
                'plugin'       => $plugin_slug,
            ),
            array(
                'type'         => 'ast_xss',
                'ast_category' => 'xss',
                'label'        => 'Reflected XSS',
                'file'         => 'User.php',
                'line'         => 183,
                'risk'         => 'high',
                'categories'   => array( 'defacement', 'account_access' ),
                'description'  => 'Potential XSS: user input reaches output without sanitization',
                'remediation'  => '$_GET/$_POST/$_REQUEST reaches echo/print without esc_html()/esc_attr()/wp_kses()',
                'source'       => true,
                'ast'          => true,
                'plugin'       => $plugin_slug,
            ),
        );

        $this->option_store['cmss_js_findings'] = array();
        $this->option_store['cmss_source_findings'] = array();
        $this->option_store['cmss_available_patches'] = array();
        $this->option_store['cmss_patch_velocity'] = array();

        $admin = new CMSS_Admin();
        $ref_method = new ReflectionMethod( $admin, 'render_plugin_vulnerabilities' );
        $ref_method->setAccessible( true );

        ob_start();
        $ref_method->invoke( $admin );
        $output = ob_get_clean();

        $this->assertStringContainsString(
            'High/Critical',
            $output,
            'Plugin with CRITICAL/HIGH AST findings and no other findings should show High/Critical'
        );

        $this->assertStringContainsString(
            '2',
            $output,
            'Plugin with 2 AST findings should show count 2 in AST column'
        );
    }

    public function test_plugin_with_no_findings_shows_secure(): void
    {
        $plugin_file = 'safe-plugin/safe-plugin.php';
        $plugin_slug = 'safe-plugin';

        $this->option_store['cmss_scan_log'] = array(
            array(
                'timestamp'        => time(),
                'duration'         => 1.0,
                'plugins'          => array(
                    $plugin_file => array(
                        'name'            => 'Safe Plugin',
                        'status'          => 'green',
                        'errors'          => array(),
                        'vulnerabilities' => 0,
                        'has_composer'    => false,
                        'composer_file'   => '',
                    ),
                ),
                'packages'         => array(),
                'vulnerabilities'  => 0,
                'source_findings'  => 0,
                'ast_findings'     => 0,
                'source_scan_detail' => array(),
                'ast_scan_detail'  => array(),
                'js_scan_detail'   => array(),
                'errors'           => array(),
            ),
        );

        $this->option_store['cmss_ast_findings'] = array();
        $this->option_store['cmss_js_findings'] = array();
        $this->option_store['cmss_source_findings'] = array();
        $this->option_store['cmss_available_patches'] = array();
        $this->option_store['cmss_patch_velocity'] = array();

        $admin = new CMSS_Admin();
        $ref_method = new ReflectionMethod( $admin, 'render_plugin_vulnerabilities' );
        $ref_method->setAccessible( true );

        ob_start();
        $ref_method->invoke( $admin );
        $output = ob_get_clean();

        $this->assertStringContainsString(
            'Secure',
            $output,
            'Plugin with no findings should show "Secure"'
        );
    }

    public function test_multiple_plugins_with_different_ast_counts(): void
    {
        $this->option_store['cmss_scan_log'] = array(
            array(
                'timestamp'        => time(),
                'duration'         => 1.0,
                'plugins'          => array(
                    'plugin-a/plugin-a.php' => array(
                        'name'            => 'Plugin A',
                        'status'          => 'green',
                        'errors'          => array(),
                        'vulnerabilities' => 0,
                        'has_composer'    => false,
                        'composer_file'   => '',
                    ),
                    'plugin-b/plugin-b.php' => array(
                        'name'            => 'Plugin B',
                        'status'          => 'green',
                        'errors'          => array(),
                        'vulnerabilities' => 0,
                        'has_composer'    => false,
                        'composer_file'   => '',
                    ),
                ),
                'packages'         => array(),
                'vulnerabilities'  => 0,
                'source_findings'  => 0,
                'ast_findings'     => 3,
                'source_scan_detail' => array(),
                'ast_scan_detail'  => array(),
                'js_scan_detail'   => array(),
                'errors'           => array(),
            ),
        );

        $this->option_store['cmss_ast_findings'] = array(
            array(
                'type'   => 'ast_xss',
                'ast_category' => 'xss',
                'label'  => 'XSS 1',
                'file'   => 'a.php',
                'line'   => 1,
                'risk'   => 'high',
                'categories' => array( 'defacement' ),
                'description' => 'XSS',
                'remediation' => 'Fix',
                'source' => true,
                'ast'    => true,
                'plugin' => 'plugin-a',
            ),
            array(
                'type'   => 'ast_xss',
                'ast_category' => 'xss',
                'label'  => 'XSS 2',
                'file'   => 'a.php',
                'line'   => 2,
                'risk'   => 'medium',
                'categories' => array( 'defacement' ),
                'description' => 'XSS',
                'remediation' => 'Fix',
                'source' => true,
                'ast'    => true,
                'plugin' => 'plugin-a',
            ),
            array(
                'type'   => 'ast_xss',
                'ast_category' => 'xss',
                'label'  => 'XSS 3',
                'file'   => 'b.php',
                'line'   => 1,
                'risk'   => 'high',
                'categories' => array( 'defacement' ),
                'description' => 'XSS',
                'remediation' => 'Fix',
                'source' => true,
                'ast'    => true,
                'plugin' => 'plugin-b',
            ),
        );

        $this->option_store['cmss_js_findings'] = array();
        $this->option_store['cmss_source_findings'] = array();
        $this->option_store['cmss_available_patches'] = array();
        $this->option_store['cmss_patch_velocity'] = array();

        $admin = new CMSS_Admin();
        $ref_method = new ReflectionMethod( $admin, 'render_plugin_vulnerabilities' );
        $ref_method->setAccessible( true );

        ob_start();
        $ref_method->invoke( $admin );
        $output = ob_get_clean();

        $this->assertStringContainsString( 'Plugin A', $output );
        $this->assertStringContainsString( 'Plugin B', $output );
        $this->assertStringContainsString( 'High/Critical', $output );
        $this->assertStringNotContainsString( 'Secure', $output );
    }

    public function test_mixed_findings_all_contribute_to_status(): void
    {
        $this->option_store['cmss_scan_log'] = array(
            array(
                'timestamp'        => time(),
                'duration'         => 1.0,
                'plugins'          => array(
                    'mixed-plugin/mixed-plugin.php' => array(
                        'name'            => 'Mixed Plugin',
                        'status'          => 'green',
                        'errors'          => array(),
                        'vulnerabilities' => 0,
                        'has_composer'    => false,
                        'composer_file'   => '',
                    ),
                ),
                'packages'         => array(),
                'vulnerabilities'  => 0,
                'source_findings'  => 0,
                'ast_findings'     => 1,
                'source_scan_detail' => array(),
                'ast_scan_detail'  => array(),
                'js_scan_detail'   => array(),
                'errors'           => array(),
            ),
        );

        $this->option_store['cmss_ast_findings'] = array(
            array(
                'type'   => 'ast_xss',
                'ast_category' => 'xss',
                'label'  => 'Reflected XSS',
                'file'   => 'test.php',
                'line'   => 10,
                'risk'   => 'medium',
                'categories' => array( 'defacement' ),
                'description' => 'XSS',
                'remediation' => 'Fix',
                'source' => true,
                'ast'    => true,
                'plugin' => 'mixed-plugin',
            ),
        );

        $this->option_store['cmss_js_findings'] = array();
        $this->option_store['cmss_source_findings'] = array();
        $this->option_store['cmss_available_patches'] = array();
        $this->option_store['cmss_patch_velocity'] = array();

        $admin = new CMSS_Admin();
        $ref_method = new ReflectionMethod( $admin, 'render_plugin_vulnerabilities' );
        $ref_method->setAccessible( true );

        ob_start();
        $ref_method->invoke( $admin );
        $output = ob_get_clean();

        $this->assertStringContainsString(
            'Medium/Low',
            $output,
            'Plugin with medium-risk AST findings should show Medium/Low status'
        );
    }

    public function test_slug_mismatch_does_not_cause_false_negative(): void
    {
        $plugin_file_with_subdir = 'vendor/plugin/plugin.php';
        $plugin_slug = 'vendor/plugin';

        $this->option_store['cmss_scan_log'] = array(
            array(
                'timestamp'        => time(),
                'duration'         => 1.0,
                'plugins'          => array(
                    $plugin_file_with_subdir => array(
                        'name'            => 'Vendor Plugin',
                        'status'          => 'green',
                        'errors'          => array(),
                        'vulnerabilities' => 0,
                        'has_composer'    => false,
                        'composer_file'   => '',
                    ),
                ),
                'packages'         => array(),
                'vulnerabilities'  => 0,
                'source_findings'  => 0,
                'ast_findings'     => 1,
                'source_scan_detail' => array(),
                'ast_scan_detail'  => array(),
                'js_scan_detail'   => array(),
                'errors'           => array(),
            ),
        );

        $this->option_store['cmss_ast_findings'] = array(
            array(
                'type'   => 'ast_xss',
                'ast_category' => 'xss',
                'label'  => 'Reflected XSS',
                'file'   => 'test.php',
                'line'   => 10,
                'risk'   => 'critical',
                'categories' => array( 'defacement' ),
                'description' => 'XSS',
                'remediation' => 'Fix',
                'source' => true,
                'ast'    => true,
                'plugin' => $plugin_slug,
            ),
        );

        $this->option_store['cmss_js_findings'] = array();
        $this->option_store['cmss_source_findings'] = array();
        $this->option_store['cmss_available_patches'] = array();
        $this->option_store['cmss_patch_velocity'] = array();

        $admin = new CMSS_Admin();
        $ref_method = new ReflectionMethod( $admin, 'render_plugin_vulnerabilities' );
        $ref_method->setAccessible( true );

        ob_start();
        $ref_method->invoke( $admin );
        $output = ob_get_clean();

        $this->assertStringContainsString(
            'High/Critical',
            $output,
            'Plugin with subdirectory path in plugin file should still match AST findings by slug'
        );
    }

    public function test_highest_risk_badge_reflects_ast_findings(): void
    {
        $plugin_file = 'vuln-plugin/vuln-plugin.php';
        $plugin_slug = 'vuln-plugin';

        $this->option_store['cmss_scan_log'] = array(
            array(
                'timestamp'        => time(),
                'duration'         => 1.0,
                'plugins'          => array(
                    $plugin_file => array(
                        'name'            => 'Vulnerable Plugin',
                        'status'          => 'green',
                        'errors'          => array(),
                        'vulnerabilities' => 0,
                        'has_composer'    => false,
                        'composer_file'   => '',
                    ),
                ),
                'packages'         => array(),
                'vulnerabilities'  => 0,
                'source_findings'  => 0,
                'ast_findings'     => 1,
                'source_scan_detail' => array(),
                'ast_scan_detail'  => array(),
                'js_scan_detail'   => array(),
                'errors'           => array(),
            ),
        );

        $this->option_store['cmss_ast_findings'] = array(
            array(
                'type'   => 'ast_xss',
                'ast_category' => 'xss',
                'label'  => 'Reflected XSS',
                'file'   => 'test.php',
                'line'   => 10,
                'risk'   => 'critical',
                'categories' => array( 'defacement' ),
                'description' => 'XSS',
                'remediation' => 'Fix',
                'source' => true,
                'ast'    => true,
                'plugin' => $plugin_slug,
            ),
        );

        $this->option_store['cmss_js_findings'] = array();
        $this->option_store['cmss_source_findings'] = array();
        $this->option_store['cmss_available_patches'] = array();
        $this->option_store['cmss_patch_velocity'] = array();

        $admin = new CMSS_Admin();
        $ref_method = new ReflectionMethod( $admin, 'render_page' );
        $ref_method->setAccessible( true );

        ob_start();
        $ref_method->invoke( $admin );
        $output = ob_get_clean();

        $this->assertStringContainsString(
            'critical',
            strtolower( $output ),
            'Overall risk badge should reflect critical AST findings'
        );
    }
}
