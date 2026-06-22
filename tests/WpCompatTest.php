<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class WpCompatTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();
        require dirname(__DIR__) . '/shared/wp-compat.php';
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_get_active_plugins_returns_empty_when_none_active()
    {
        Functions\when('get_plugins')->justReturn([
            'hello.php' => ['Name' => 'Hello Dolly'],
        ]);
        Functions\when('get_option')->alias(function ($key, $default = false) {
            return [];
        });
        Functions\when('is_multisite')->justReturn(false);
        Functions\when('trailingslashit')->alias(function ($path) {
            return rtrim($path, '/') . '/';
        });

        $result = wpids_get_active_plugins();
        $this->assertIsArray($result);
        $this->assertCount(0, $result);
    }

    public function test_get_active_plugins_returns_active_plugins()
    {
        Functions\when('get_plugins')->justReturn([
            'akismet/akismet.php'        => ['Name' => 'Akismet'],
            'hello.php'                  => ['Name' => 'Hello Dolly'],
            'woocommerce/woocommerce.php' => ['Name' => 'WooCommerce'],
        ]);
        Functions\when('get_option')->alias(function ($key, $default = false) {
            if ($key === 'active_plugins') {
                return ['akismet/akismet.php', 'woocommerce/woocommerce.php'];
            }
            return $default;
        });
        Functions\when('is_multisite')->justReturn(false);
        Functions\when('trailingslashit')->alias(function ($path) {
            return rtrim($path, '/') . '/';
        });

        $result = wpids_get_active_plugins();
        $this->assertCount(2, $result);
        $this->assertSame('akismet/akismet.php', $result[0]['file']);
        $this->assertSame('WooCommerce', $result[1]['name']);
    }

    public function test_get_active_plugins_skips_self()
    {
        Functions\when('get_plugins')->justReturn([
            'wp-insecure-dependency-scanner/wp-insecure-dependency-scanner.php' => ['Name' => 'WP Insecure Dependency Scanner'],
            'akismet/akismet.php'                                               => ['Name' => 'Akismet'],
        ]);
        Functions\when('get_option')->alias(function ($key, $default = false) {
            if ($key === 'active_plugins') {
                return [
                    'wp-insecure-dependency-scanner/wp-insecure-dependency-scanner.php',
                    'akismet/akismet.php',
                ];
            }
            return $default;
        });
        Functions\when('is_multisite')->justReturn(false);
        Functions\when('trailingslashit')->alias(function ($path) {
            return rtrim($path, '/') . '/';
        });

        $result = wpids_get_active_plugins();
        $this->assertCount(1, $result);
        $this->assertSame('akismet/akismet.php', $result[0]['file']);
    }

    public function test_get_active_plugins_includes_sitewide_plugins_on_multisite()
    {
        Functions\when('get_plugins')->justReturn([
            'akismet/akismet.php'        => ['Name' => 'Akismet'],
            'woocommerce/woocommerce.php' => ['Name' => 'WooCommerce'],
            'buddypress/bp-loader.php'    => ['Name' => 'BuddyPress'],
        ]);
        Functions\when('get_option')->alias(function ($key, $default = false) {
            if ($key === 'active_plugins') {
                return ['akismet/akismet.php'];
            }
            return $default;
        });
        Functions\when('is_multisite')->justReturn(true);
        Functions\when('get_site_option')->alias(function ($key, $default = false) {
            if ($key === 'active_sitewide_plugins') {
                return ['woocommerce/woocommerce.php' => 1];
            }
            return $default;
        });
        Functions\when('trailingslashit')->alias(function ($path) {
            return rtrim($path, '/') . '/';
        });

        $result = wpids_get_active_plugins();
        $this->assertCount(2, $result);
        $files = array_column($result, 'file');
        $this->assertContains('akismet/akismet.php', $files);
        $this->assertContains('woocommerce/woocommerce.php', $files);
    }

    public function test_get_active_plugins_returns_correct_structure()
    {
        Functions\when('get_plugins')->justReturn([
            'akismet/akismet.php' => ['Name' => 'Akismet'],
        ]);
        Functions\when('get_option')->alias(function ($key, $default = false) {
            if ($key === 'active_plugins') {
                return ['akismet/akismet.php'];
            }
            return $default;
        });
        Functions\when('is_multisite')->justReturn(false);
        Functions\when('trailingslashit')->alias(function ($path) {
            return rtrim($path, '/') . '/';
        });

        $result = wpids_get_active_plugins();
        $plugin = $result[0];

        $this->assertArrayHasKey('file', $plugin);
        $this->assertArrayHasKey('dir', $plugin);
        $this->assertArrayHasKey('name', $plugin);
        $this->assertSame('akismet/akismet.php', $plugin['file']);
        $this->assertSame('Akismet', $plugin['name']);
        $this->assertStringEndsWith('/akismet/', $plugin['dir']);
    }
}
