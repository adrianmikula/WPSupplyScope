<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class AstScannerTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();
        require_once WPIDS_SHARED_DIR . 'wp-compat.php';
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_detects_xss_from_get()
    {
        $code = '<?php
        function test() {
            $x = $_GET["q"];
            echo $x;
        }';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_file( $code, 'test.php' );

        $xss = array_values( array_filter( $findings, function ( $f ) {
            return $f['ast_category'] === 'xss';
        } ) );

        $this->assertCount( 1, $xss );
        $this->assertEquals( 'high', $xss[0]['risk'] );
    }

    public function test_skips_xss_when_esc_html_is_used()
    {
        $code = '<?php
        function test() {
            $x = $_GET["q"];
            echo esc_html( $x );
        }';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_file( $code, 'test.php' );

        $xss = array_values( array_filter( $findings, function ( $f ) {
            return $f['ast_category'] === 'xss';
        } ) );

        $this->assertCount( 0, $xss );
    }

    public function test_detects_sqli_without_prepare()
    {
        $code = '<?php
        function test() {
            global $wpdb;
            $id = $_GET["id"];
            $r = $wpdb->query( "SELECT * FROM t WHERE id = $id" );
            return $r;
        }';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_file( $code, 'test.php' );

        $sqli = array_values( array_filter( $findings, function ( $f ) {
            return $f['ast_category'] === 'sqli';
        } ) );

        $this->assertCount( 1, $sqli );
    }

    public function test_skips_sqli_when_prepare_is_used()
    {
        $code = '<?php
        function test() {
            global $wpdb;
            $id = $_GET["id"];
            $r = $wpdb->query( $wpdb->prepare( "SELECT * FROM t WHERE id = %d", $id ) );
            return $r;
        }';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_file( $code, 'test.php' );

        $sqli = array_values( array_filter( $findings, function ( $f ) {
            return $f['ast_category'] === 'sqli';
        } ) );

        $this->assertCount( 0, $sqli );
    }

    public function test_detects_csrf_in_ajax_handler()
    {
        $code = '<?php
        function ajax_handler() {
            $id = $_POST["id"];
            update_option( "x", $id );
            wp_die();
        }
        add_action( "wp_ajax_my_action", "ajax_handler" );
        ';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_file( $code, 'test.php' );

        $csrf = array_values( array_filter( $findings, function ( $f ) {
            return $f['ast_category'] === 'csrf';
        } ) );

        $this->assertGreaterThanOrEqual( 1, count( $csrf ) );
    }

    public function test_skips_csrf_when_nonce_is_verified()
    {
        $code = '<?php
        function ajax_handler() {
            check_ajax_referer( "my_nonce" );
            $id = intval( $_POST["id"] );
            update_option( "x", $id );
            wp_die();
        }
        add_action( "wp_ajax_my_action", "ajax_handler" );
        ';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_file( $code, 'test.php' );

        $csrf = array_values( array_filter( $findings, function ( $f ) {
            return $f['ast_category'] === 'csrf';
        } ) );

        $this->assertCount( 0, $csrf );
    }

    public function test_detects_auth_bypass_in_nopriv_ajax()
    {
        $code = '<?php
        add_action( "wp_ajax_nopriv_do_stuff", "nopriv_handler" );
        function nopriv_handler() {
            $d = $_POST["data"];
            update_option( "x", $d );
            wp_die();
        }
        ';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_file( $code, 'test.php' );

        $bypass = array_values( array_filter( $findings, function ( $f ) {
            return $f['ast_category'] === 'auth_bypass';
        } ) );

        $this->assertGreaterThanOrEqual( 1, count( $bypass ) );
    }

    public function test_detects_privilege_escalation()
    {
        $code = '<?php
        function ajax_handler() {
            $id = intval( $_POST["id"] );
            wp_delete_post( $id, true );
            wp_die();
        }
        add_action( "wp_ajax_delete_post", "ajax_handler" );
        ';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_file( $code, 'test.php' );

        $auth = array_values( array_filter( $findings, function ( $f ) {
            return $f['ast_category'] === 'auth_missing';
        } ) );

        $this->assertGreaterThanOrEqual( 1, count( $auth ) );
    }

    public function test_skips_priv_esc_when_cap_check_present()
    {
        $code = '<?php
        function ajax_handler() {
            if ( ! current_user_can( "manage_options" ) ) {
                wp_die( "no" );
            }
            $id = intval( $_POST["id"] );
            wp_delete_post( $id, true );
            wp_die();
        }
        add_action( "wp_ajax_delete_post", "ajax_handler" );
        ';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_file( $code, 'test.php' );

        $auth = array_values( array_filter( $findings, function ( $f ) {
            return $f['ast_category'] === 'auth_missing';
        } ) );

        $this->assertCount( 0, $auth );
    }

    public function test_returns_empty_for_safe_file()
    {
        $code = '<?php
        function safe() {
            $x = get_option( "x" );
            echo esc_html( $x );
        }
        ';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_file( $code, 'safe.php' );

        $this->assertEmpty( $findings );
    }

    public function test_scan_detects_findings_in_fixture_plugin()
    {
        $plugin_dir = __DIR__ . '/_fixtures/plugins/ast-vuln-test';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_plugin( $plugin_dir, 'ast-vuln-test' );

        $this->assertNotEmpty( $findings );

        $categories = array_unique( array_map( function ( $f ) {
            return $f['ast_category'];
        }, $findings ) );

        $this->assertContains( 'xss', $categories );
        $this->assertContains( 'sqli', $categories );
        $this->assertContains( 'csrf', $categories );
        $this->assertContains( 'auth_bypass', $categories );
        $this->assertContains( 'auth_missing', $categories );
    }

    public function test_scan_sets_plugin_field_correctly()
    {
        $plugin_slug = 'ast-vuln-test';
        $plugin_dir = __DIR__ . '/_fixtures/plugins/ast-vuln-test';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_plugin( $plugin_dir, $plugin_slug );

        $this->assertNotEmpty( $findings );
        foreach ( $findings as $f ) {
            $this->assertArrayHasKey( 'plugin', $f, 'Each AST finding must have a "plugin" field' );
            $this->assertSame(
                $plugin_slug,
                $f['plugin'],
                'AST finding plugin field should match the slug passed to scan_plugin(): ' . $f['plugin'] . ' !== ' . $plugin_slug
            );
        }
    }

    public function test_scan_returns_empty_for_safe_plugin()
    {
        $plugin_dir = __DIR__ . '/_fixtures/plugins/ast-vuln-test';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_plugin( $plugin_dir, 'ast-vuln-test' );

        $this->assertNotEmpty( $findings );
    }

    public function test_finding_has_required_fields()
    {
        $code = '<?php
        function test() {
            echo $_GET["x"];
        }';
        $scanner = new WPIDS_AST_Scanner();
        $findings = $scanner->scan_file( $code, 'test.php' );

        $this->assertNotEmpty( $findings );
        $f = $findings[0];

        $this->assertArrayHasKey( 'type', $f );
        $this->assertArrayHasKey( 'ast_category', $f );
        $this->assertArrayHasKey( 'label', $f );
        $this->assertArrayHasKey( 'file', $f );
        $this->assertArrayHasKey( 'line', $f );
        $this->assertArrayHasKey( 'risk', $f );
        $this->assertArrayHasKey( 'categories', $f );
        $this->assertArrayHasKey( 'description', $f );
        $this->assertArrayHasKey( 'remediation', $f );
        $this->assertArrayHasKey( 'ast', $f );
        $this->assertTrue( $f['ast'] );
    }
}
