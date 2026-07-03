<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class AdminTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_constructor_registers_hooks()
    {
        $hooks = [];
        Functions\when('add_action')->alias(function ($hook, $cb) use (&$hooks) {
            $hooks[] = ['hook' => $hook, 'cb' => $cb];
        });
        Functions\when('add_submenu_page')->justReturn('');

        new WPIDS_Admin();

        $this->assertCount(5, $hooks);
        $this->assertSame('admin_menu', $hooks[0]['hook']);
        $this->assertSame('admin_enqueue_scripts', $hooks[1]['hook']);
        $this->assertSame('wp_ajax_wpids_set_view', $hooks[2]['hook']);
        $this->assertSame('wp_ajax_wpids_scan_plugin', $hooks[3]['hook']);
        $this->assertSame('admin_notices', $hooks[4]['hook']);
    }

    public function test_add_menu_page_registers_plugins_submenu()
    {
        $captured = null;
        Functions\when('add_action')->alias(function ($hook, $cb) {
        });
        Functions\when('add_filter')->alias(function ($hook, $cb) {
        });
        Functions\when('__')->alias(function ($text) {
            return $text;
        });
        Functions\when('add_submenu_page')->alias(function ($parent, $title, $menu, $cap, $slug) use (&$captured) {
            $captured = compact('parent', 'title', 'menu', 'cap', 'slug');
        });

        $admin = new WPIDS_Admin();
        $admin->add_menu_page();

        $this->assertNotNull($captured);
        $this->assertSame('plugins.php', $captured['parent']);
        $this->assertSame('Scan Plugin Vulnerabilities', $captured['title']);
        $this->assertSame('Scan Plugin Vulnerabilities', $captured['menu']);
        $this->assertSame('manage_options', $captured['cap']);
        $this->assertSame('wp-insecure-dependency-scanner', $captured['slug']);
    }

    public function test_enqueue_assets_skips_other_pages()
    {
        Functions\when('add_action')->alias(function ($hook, $cb) {
        });
        Functions\when('add_submenu_page')->justReturn('');

        $admin = new WPIDS_Admin();

        $enqueued = [];
        Functions\when('wp_enqueue_style')->alias(function ($h, $s, $d, $v) use (&$enqueued) {
            $enqueued[] = 'style:' . $h;
        });
        Functions\when('wp_enqueue_script')->alias(function ($h, $s, $d, $v, $f) use (&$enqueued) {
            $enqueued[] = 'script:' . $h;
        });
        Functions\when('plugins_url')->justReturn('/url');

        $admin->enqueue_assets('edit.php');
        $this->assertEmpty($enqueued);
    }

    public function test_enqueue_assets_loads_on_own_page()
    {
        Functions\when('add_action')->alias(function ($hook, $cb) {
        });
        Functions\when('add_submenu_page')->justReturn('');

        $admin = new WPIDS_Admin();

        $enqueued = [];
        Functions\when('wp_enqueue_style')->alias(function ($h, $s, $d, $v) use (&$enqueued) {
            $enqueued[] = 'style:' . $h;
        });
        Functions\when('wp_enqueue_script')->alias(function ($h, $s, $d, $v, $f) use (&$enqueued) {
            $enqueued[] = 'script:' . $h;
        });
        Functions\when('plugins_url')->justReturn('/url');
        Functions\when('__')->alias(function ($text) {
            return $text;
        });
        Functions\when('wp_localize_script')->alias(function () {
        });
        Functions\when('get_user_meta')->justReturn('technical');
        Functions\when('get_current_user_id')->justReturn(1);
        Functions\when('wp_create_nonce')->justReturn('test_nonce');

        $admin->enqueue_assets('plugins_page_wp-insecure-dependency-scanner');

        $this->assertCount(2, $enqueued);
        $this->assertSame('style:wpids-admin', $enqueued[0]);
        $this->assertSame('script:wpids-admin', $enqueued[1]);
    }

    public function test_add_plugin_scan_link_only_for_own_plugin()
    {
        Functions\when('add_action')->alias(function ($hook, $cb) {
        });
        Functions\when('add_submenu_page')->justReturn('');
        Functions\when('plugin_basename')->alias(function ($file) {
            return 'wp-insecure-dependency-scanner/wp-insecure-dependency-scanner.php';
        });
        Functions\when('admin_url')->justReturn('/wp-admin/');
        Functions\when('esc_html__')->alias(function ($text) {
            return $text;
        });

        $admin = new WPIDS_Admin();

        $actions = $admin->add_plugin_scan_link( array(), 'some-other-plugin/plugin.php' );
        $this->assertArrayNotHasKey( 'wpids_scan', $actions );

        $actions = $admin->add_plugin_scan_link( array(), 'wp-insecure-dependency-scanner/wp-insecure-dependency-scanner.php' );
        $this->assertArrayHasKey( 'wpids_scan', $actions );
        $this->assertStringContainsString( 'Scan', $actions['wpids_scan'] );
    }
}
