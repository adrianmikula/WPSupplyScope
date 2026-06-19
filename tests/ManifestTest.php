<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class ManifestTest extends PHPUnit\Framework\TestCase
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

    public function test_get_packages_returns_empty_array_when_no_active_plugins()
    {
        Functions\when('wpids_get_active_plugins')->justReturn([]);

        $manifest = new WPIDS_Manifest();
        $packages = $manifest->get_packages();

        $this->assertIsArray($packages);
        $this->assertCount(0, $packages);
    }

    public function test_get_packages_returns_packages_from_installed_json()
    {
        $fixture_dir = __DIR__ . '/_fixtures/plugins/sample-plugin';

        Functions\when('wpids_get_active_plugins')->justReturn([
            [
                'file' => 'sample-plugin/sample-plugin.php',
                'dir'  => $fixture_dir . '/',
                'name' => 'Sample Plugin',
            ],
        ]);

        $manifest = new WPIDS_Manifest();
        $packages = $manifest->get_packages();

        $this->assertIsArray($packages);
        $this->assertCount(2, $packages);

        $names = array_column($packages, 'name');
        $this->assertContains('guzzlehttp/guzzle', $names);
        $this->assertContains('monolog/monolog', $names);
        $this->assertNotContains('wp-insecure-dependency-scanner/test-dep', $names);
    }

    public function test_get_packages_skips_plugins_without_installed_json()
    {
        Functions\when('wpids_get_active_plugins')->justReturn([
            [
                'file' => 'no-vendor/no-vendor.php',
                'dir'  => __DIR__ . '/_fixtures/plugins/no-vendor/',
                'name' => 'No Vendor',
            ],
        ]);

        $manifest = new WPIDS_Manifest();
        $packages = $manifest->get_packages();

        $this->assertIsArray($packages);
        $this->assertCount(0, $packages);
    }

    public function test_get_packages_excludes_own_plugin()
    {
        Functions\when('wpids_get_active_plugins')->justReturn([
            [
                'file' => 'wp-insecure-dependency-scanner/wp-insecure-dependency-scanner.php',
                'dir'  => '/plugins/wp-insecure-dependency-scanner/',
                'name' => 'WP Insecure Dependency Scanner',
            ],
            [
                'file' => 'sample-plugin/sample-plugin.php',
                'dir'  => __DIR__ . '/_fixtures/plugins/sample-plugin/',
                'name' => 'Sample Plugin',
            ],
        ]);

        $manifest = new WPIDS_Manifest();
        $packages = $manifest->get_packages();

        $this->assertCount(2, $packages);
        foreach ($packages as $pkg) {
            $this->assertNotNull($pkg['plugin']);
            $this->assertNotNull($pkg['name']);
            $this->assertNotNull($pkg['version']);
        }
    }

    public function test_package_has_expected_structure()
    {
        Functions\when('wpids_get_active_plugins')->justReturn([
            [
                'file' => 'sample-plugin/sample-plugin.php',
                'dir'  => __DIR__ . '/_fixtures/plugins/sample-plugin/',
                'name' => 'Sample Plugin',
            ],
        ]);

        $manifest = new WPIDS_Manifest();
        $packages = $manifest->get_packages();
        $package = $packages[0];

        $this->assertArrayHasKey('name', $package);
        $this->assertArrayHasKey('version', $package);
        $this->assertArrayHasKey('plugin', $package);
        $this->assertEquals('sample-plugin/sample-plugin.php', $package['plugin']);
    }
}
