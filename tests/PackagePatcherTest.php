<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class PackagePatcherTest extends PHPUnit\Framework\TestCase
{
    private $test_plugin_dir;
    private $test_plugin_no_vendor_dir;

    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        $this->test_plugin_dir = __DIR__ . '/_fixtures/plugins/sample-plugin';
        $this->test_plugin_no_vendor_dir = __DIR__ . '/_fixtures/plugins/sample-no-vendor';
        mkdir( $this->test_plugin_dir . '/vendor/guzzlehttp/guzzle', 0777, true );
        file_put_contents( $this->test_plugin_dir . '/vendor/guzzlehttp/guzzle/Client.php', '<?php class Client {}' );
        mkdir( $this->test_plugin_no_vendor_dir, 0777, true );
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_resolve_package_path_returns_vendor_path()
    {
        if ( ! class_exists( 'WPIDS_Manifest' ) ) {
            require_once __DIR__ . '/../free/includes/manifest.php';
        }
        if ( ! class_exists( 'WPIDS_Package_Patcher' ) ) {
            require_once __DIR__ . '/../premium/includes/package-patcher.php';
        }

        $patcher = new WPIDS_Package_Patcher();
        $path = $patcher->resolve_package_path( 'sample-plugin', 'guzzlehttp/guzzle' );

        $this->assertEquals( 'vendor/guzzlehttp/guzzle', $path );
    }

    public function test_resolve_package_path_returns_empty_for_invalid_package()
    {
        if ( ! class_exists( 'WPIDS_Manifest' ) ) {
            require_once __DIR__ . '/../free/includes/manifest.php';
        }
        if ( ! class_exists( 'WPIDS_Package_Patcher' ) ) {
            require_once __DIR__ . '/../premium/includes/package-patcher.php';
        }

        $patcher = new WPIDS_Package_Patcher();
        $path = $patcher->resolve_package_path( 'sample-plugin', 'invalidpackage' );

        $this->assertEquals( '', $path );
    }

    public function test_apply_vendor_replace_archive_fails_without_dist_url()
    {
        if ( ! class_exists( 'WPIDS_Manifest' ) ) {
            require_once __DIR__ . '/../free/includes/manifest.php';
        }
        if ( ! class_exists( 'WPIDS_Package_Patcher' ) ) {
            require_once __DIR__ . '/../premium/includes/package-patcher.php';
        }

        $patcher = new WPIDS_Package_Patcher();

        $patch = [
            'patch_id'          => 'test-CVE-2024-0101',
            'remediation_type'  => 'vendor_replace_archive',
            'upgrade_metadata'  => [
                'package_name' => 'guzzlehttp/guzzle',
                'new_version'  => '7.4.3',
            ],
            'files'             => [],
        ];

        $result = $patcher->apply_vendor_replace_archive( $patch, 'sample-plugin' );

        $this->assertEquals( 'failed', $result['status'] );
        $this->assertStringContainsString( 'missing dist_url', $result['error'] );
    }

    public function test_apply_vendor_replace_archive_fails_when_subtree_missing()
    {
        if ( ! class_exists( 'WPIDS_Manifest' ) ) {
            require_once __DIR__ . '/../free/includes/manifest.php';
        }
        if ( ! class_exists( 'WPIDS_Package_Patcher' ) ) {
            require_once __DIR__ . '/../premium/includes/package-patcher.php';
        }

        $patcher = new WPIDS_Package_Patcher();

        $patch = [
            'patch_id'          => 'test-CVE-2024-0102',
            'remediation_type'  => 'vendor_replace_archive',
            'upgrade_metadata'  => [
                'package_name' => 'nonexistent/package',
                'dist_url'     => 'http://example.com/archive.tar.gz',
            ],
            'files'             => [],
        ];

        $result = $patcher->apply_vendor_replace_archive( $patch, 'sample-no-vendor' );

        $this->assertEquals( 'failed', $result['status'] );
        $this->assertStringContainsString( 'expected subtree not found', $result['error'] );
    }

    public function test_refresh_autoload_files_strips_checksums()
    {
        $tmp_plugin = sys_get_temp_dir() . '/wpids_pkg_test_' . uniqid();
        mkdir( $tmp_plugin, 0777, true );
        mkdir( $tmp_plugin . '/vendor/composer', 0777, true );
        $content = "<?php return ['autoload' => ['abc1234567890abcdef1234567890abcdef1234567890abcdef1234567890abc' => []]];";
        file_put_contents( $tmp_plugin . '/vendor/composer/autoload_static.php', $content );
        file_put_contents( $tmp_plugin . '/vendor/composer/autoload_psr4.php', $content );

        if ( ! class_exists( 'WPIDS_Manifest' ) ) {
            require_once __DIR__ . '/../free/includes/manifest.php';
        }
        if ( ! class_exists( 'WPIDS_Package_Patcher' ) ) {
            require_once __DIR__ . '/../premium/includes/package-patcher.php';
        }

        $patcher = new WPIDS_Package_Patcher();

        $ref = new ReflectionMethod( $patcher, 'refresh_autoload_files' );
        $ref->setAccessible( true );
        $ref->invoke( $patcher, $tmp_plugin, 'vendor/test' );

        $updated = file_get_contents( $tmp_plugin . '/vendor/composer/autoload_static.php' );
        $this->assertStringNotContainsString( 'abc1234567890abcdef1234567890abcdef1234567890abcdef1234567890abc', $updated );
    }

    public function test_manifest_returns_package_boundaries()
    {
        $fixture_dir = __DIR__ . '/_fixtures/plugins/sample-plugin';

        Functions\when('wpids_get_active_plugins')->justReturn([
            [
                'file' => 'sample-plugin/sample-plugin.php',
                'dir'  => $fixture_dir . '/',
                'name' => 'Sample Plugin',
            ],
        ]);

        if ( ! class_exists( 'WPIDS_Manifest' ) ) {
            require_once __DIR__ . '/../free/includes/manifest.php';
        }

        $manifest = new WPIDS_Manifest();
        $packages = $manifest->get_packages();

        $this->assertIsArray( $packages );
        $this->assertGreaterThan( 0, count( $packages ) );

        $guzzle = null;
        foreach ( $packages as $pkg ) {
            if ( isset( $pkg['name'] ) && $pkg['name'] === 'guzzlehttp/guzzle' ) {
                $guzzle = $pkg;
                break;
            }
        }

        $this->assertNotNull( $guzzle );
        $this->assertArrayHasKey( 'path', $guzzle );
        $this->assertArrayHasKey( 'autoload_type', $guzzle );
        $this->assertArrayHasKey( 'source_files', $guzzle );
        $this->assertStringContainsString( 'vendor/guzzlehttp/guzzle', $guzzle['path'] );
    }

    public function test_apply_composer_update_fails_without_composer_json()
    {
        $no_composer_dir = sys_get_temp_dir() . '/wpids_pkg_test_no_composer_' . uniqid();
        mkdir( $no_composer_dir, 0777, true );

        if ( ! class_exists( 'WPIDS_Manifest' ) ) {
            require_once __DIR__ . '/../free/includes/manifest.php';
        }
        if ( ! class_exists( 'WPIDS_Package_Patcher' ) ) {
            require_once __DIR__ . '/../premium/includes/package-patcher.php';
        }

        $patcher = new WPIDS_Package_Patcher();

        $patch = [
            'patch_id'         => 'test-CVE-2024-0103',
            'remediation_type' => 'composer_update',
            'upgrade_metadata' => [
                'package_name' => 'guzzlehttp/guzzle',
                'new_version'  => '7.4.3',
            ],
            'files'            => [],
        ];

        $result = $patcher->apply_composer_update( $patch, 'no-composer' );

        $this->assertEquals( 'failed', $result['status'] );
        $this->assertStringContainsString( 'composer.json not found', $result['error'] );
    }
}
