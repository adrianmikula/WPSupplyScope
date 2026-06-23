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
        Functions\when('add_management_page')->justReturn('');

        new WPIDS_Admin();

        $this->assertCount(3, $hooks);
        $this->assertSame('admin_menu', $hooks[0]['hook']);
        $this->assertSame('admin_enqueue_scripts', $hooks[1]['hook']);
        $this->assertSame('admin_post_wpids_rollback', $hooks[2]['hook']);
    }

    public function test_add_menu_page_registers_tools_page()
    {
        $captured = null;
        Functions\when('add_action')->alias(function ($hook, $cb) {
        });
        Functions\when('__')->alias(function ($text) {
            return $text;
        });
        Functions\when('add_management_page')->alias(function ($title, $menu, $cap, $slug) use (&$captured) {
            $captured = compact('title', 'menu', 'cap', 'slug');
        });

        $admin = new WPIDS_Admin();
        $admin->add_menu_page();

        $this->assertNotNull($captured);
        $this->assertSame('Dependency Scanner', $captured['title']);
        $this->assertSame('Dep Scanner', $captured['menu']);
        $this->assertSame('manage_options', $captured['cap']);
        $this->assertSame('wp-insecure-dependency-scanner', $captured['slug']);
    }

    public function test_enqueue_assets_skips_other_pages()
    {
        Functions\when('add_action')->alias(function ($hook, $cb) {
        });
        Functions\when('add_management_page')->justReturn('');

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
        Functions\when('add_management_page')->justReturn('');

        $admin = new WPIDS_Admin();

        $enqueued = [];
        Functions\when('wp_enqueue_style')->alias(function ($h, $s, $d, $v) use (&$enqueued) {
            $enqueued[] = 'style:' . $h;
        });
        Functions\when('wp_enqueue_script')->alias(function ($h, $s, $d, $v, $f) use (&$enqueued) {
            $enqueued[] = 'script:' . $h;
        });
        Functions\when('plugins_url')->justReturn('/url');

        $admin->enqueue_assets('tools_page_wp-insecure-dependency-scanner');

        $this->assertCount(2, $enqueued);
        $this->assertSame('style:wpids-admin', $enqueued[0]);
        $this->assertSame('script:wpids-admin', $enqueued[1]);
    }

    private function mock_rollback_common()
    {
        Functions\when('add_action')->alias(function ($hook, $cb) {
        });
        Functions\when('add_management_page')->justReturn('');
        Functions\when('esc_html__')->alias(function ($text) {
            return $text;
        });
        Functions\when('__')->alias(function ($text) {
            return $text;
        });
    }

    public function test_handle_rollback_dies_on_unauthorized()
    {
        $this->mock_rollback_common();
        Functions\when('current_user_can')->justReturn(false);
        Functions\when('wp_die')->alias(function ($msg) {
            throw new RuntimeException($msg);
        });

        $admin = new WPIDS_Admin();

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Unauthorized');

        $admin->handle_rollback();
    }

    public function test_handle_rollback_dies_on_missing_params()
    {
        $_POST['patch_id'] = '';
        $_POST['plugin']   = '';

        $this->mock_rollback_common();
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('sanitize_text_field')->alias(function ($v) {
            return $v;
        });
        Functions\when('wp_die')->alias(function ($msg) {
            throw new RuntimeException($msg);
        });

        $admin = new WPIDS_Admin();

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Missing parameters');

        $admin->handle_rollback();
    }

    public function test_handle_rollback_redirects_on_success()
    {
        $_POST['patch_id'] = 'test-patch-1';
        $_POST['plugin']   = 'test-plugin/test-plugin.php';

        $option_store = [
            'wpids_rollback_store' => [
                'test-plugin:vendor/file.php:test-patch-1' => [
                    'sha256'    => hash('sha256', 'original'),
                    'content'   => 'original',
                    'timestamp' => time(),
                ],
            ],
            'wpids_patch_log' => [
                ['patch_id' => 'test-patch-1', 'status' => 'applied'],
            ],
        ];

        $this->mock_rollback_common();
        Functions\when('current_user_can')->justReturn(true);
        Functions\when('sanitize_text_field')->alias(function ($v) {
            return $v;
        });
        Functions\when('check_admin_referer')->justReturn(true);
        Functions\when('get_option')->alias(function ($key, $default = false) use (&$option_store) {
            return $option_store[$key] ?? $default;
        });
        Functions\when('update_option')->alias(function ($key, $value) use (&$option_store) {
            $option_store[$key] = $value;
            return true;
        });
        Functions\when('wp_redirect')->alias(function ($url) {
            throw new RuntimeException('redirect:' . $url);
        });
        Functions\when('admin_url')->alias(function ($path) {
            return '/wp-admin/' . $path;
        });
        Functions\when('wp_mkdir_p')->alias(function ($path) {
            if (!is_dir($path)) {
                mkdir($path, 0777, true);
            }
            return true;
        });

        $dir = WP_PLUGIN_DIR . '/test-plugin';
        $vendor_dir = $dir . '/vendor';
        if (!is_dir($vendor_dir)) {
            mkdir($vendor_dir, 0777, true);
        }
        file_put_contents($vendor_dir . '/file.php', 'original');

        $admin = new WPIDS_Admin();

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('redirect:/wp-admin/tools.php?page=wp-insecure-dependency-scanner');

        $admin->handle_rollback();

        $this->assertSame('original', file_get_contents($vendor_dir . '/file.php'));
        $this->assertSame('manually_rolled_back', $option_store['wpids_patch_log'][0]['status']);

        unlink($vendor_dir . '/file.php');
        rmdir($vendor_dir);
        rmdir($dir);
    }

    public function test_handle_rollback_unslashes_post_values_before_sanitizing()
    {
        $source = file_get_contents(dirname(__DIR__) . '/free/admin/ui.php');

        $this->assertStringContainsString('sanitize_text_field( wp_unslash( $_POST[\'patch_id\'] ) )', $source);
        $this->assertStringContainsString('sanitize_text_field( wp_unslash( $_POST[\'plugin\'] ) )', $source);
    }
}
