<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class PatcherTest extends PHPUnit\Framework\TestCase
{
    private $option_store = [];

    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        $this->option_store = [];

        Functions\when('get_option')->alias(function ($key, $default = false) {
            return $this->option_store[$key] ?? $default;
        });

        Functions\when('update_option')->alias(function ($key, $value) {
            $this->option_store[$key] = $value;
            return true;
        });

        Functions\when('get_bloginfo')->justReturn('6.7');
        Functions\when('home_url')->justReturn('https://example.com');
        Functions\when('wp_mkdir_p')->alias(function ($path) {
            if ( ! is_dir( $path ) ) {
                mkdir( $path, 0777, true );
            }
            return true;
        });
        Functions\when('ini_get')->justReturn('');
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_apply_single_patch_applies_successfully()
    {
        $plugin_slug   = 'test-plugin';
        $relative_path = 'tmp-patcher-success.txt';
        $target_path   = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $relative_path;

        $dir = dirname( $target_path );
        if ( ! is_dir( $dir ) ) {
            mkdir( $dir, 0777, true );
        }
        file_put_contents( $target_path, 'original content' );

        $patch = [
            'patch_id' => 'test-CVE-2024-0001',
            'cve_id'   => 'CVE-2024-0001',
            'library'  => 'test/lib',
            'plugin'   => 'test-plugin/test-plugin.php',
            'files'    => [
                [
                    'path'    => $relative_path,
                    'type'    => 'replace',
                    'content' => base64_encode('patched content'),
                ],
            ],
        ];

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->alias(function ($r) {
            return $r['response']['code'];
        });
        Functions\when('is_wp_error')->justReturn(false);

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEquals('test-CVE-2024-0001', $result['patch_id']);
        $this->assertEquals('CVE-2024-0001', $result['cve_id']);
        $this->assertEquals('test/lib', $result['library']);
        $this->assertEquals('applied', $result['status']);
        $this->assertEmpty($result['error']);

        $this->assertEquals('patched content', file_get_contents( $target_path ));
        unlink( $target_path );
        @rmdir( $dir );
    }

    public function test_apply_single_patch_rolls_back_on_health_check_failure()
    {
        $plugin_slug   = 'test-plugin';
        $relative_path = 'tmp-patcher-rollback.txt';
        $target_path   = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $relative_path;

        $dir = dirname( $target_path );
        if ( ! is_dir( $dir ) ) {
            mkdir( $dir, 0777, true );
        }
        $original = 'original content';
        file_put_contents( $target_path, $original );

        $patch = [
            'patch_id' => 'test-CVE-2024-0002',
            'cve_id'   => 'CVE-2024-0002',
            'library'  => 'test/lib',
            'plugin'   => 'test-plugin/test-plugin.php',
            'files'    => [
                [
                    'path'    => $relative_path,
                    'type'    => 'replace',
                    'content' => base64_encode('patched content'),
                ],
            ],
        ];

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 500],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->alias(function ($r) {
            return $r['response']['code'];
        });
        Functions\when('is_wp_error')->justReturn(false);

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEquals('rolled_back', $result['status']);
        $this->assertStringContainsString('Health check failed', $result['error']);

        $this->assertEquals( $original, file_get_contents( $target_path ) );
        unlink( $target_path );
        @rmdir( $dir );
    }

    public function test_apply_single_patch_handles_bad_base64()
    {
        $patch = [
            'patch_id' => 'test-CVE-2024-0003',
            'cve_id'   => 'CVE-2024-0003',
            'library'  => 'test/lib',
            'plugin'   => 'test-plugin/test-plugin.php',
            'files'    => [
                [
                    'path'    => 'some/file.txt',
                    'type'    => 'replace',
                    'content' => '!!! not valid base64 !!!',
                ],
            ],
        ];

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEquals('failed', $result['status']);
        $this->assertStringContainsString('Failed to decode', $result['error']);
    }

    public function test_apply_single_patch_handles_empty_files()
    {
        $patch = [
            'patch_id' => 'test-CVE-2024-0004',
            'cve_id'   => 'CVE-2024-0004',
            'library'  => 'test/lib',
            'plugin'   => 'test-plugin/test-plugin.php',
            'files'    => [],
        ];

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->alias(function ($r) {
            return $r['response']['code'];
        });
        Functions\when('is_wp_error')->justReturn(false);

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEquals('applied', $result['status']);
    }

    public function test_apply_single_patch_handles_missing_patch_id()
    {
        $patch = [
            'cve_id'  => 'CVE-2024-0005',
            'library' => 'test/lib',
            'plugin'  => 'test-plugin/test-plugin.php',
            'files'   => [
                ['path' => 'f.txt', 'type' => 'replace', 'content' => base64_encode('x')],
            ],
        ];

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->alias(function ($r) {
            return $r['response']['code'];
        });
        Functions\when('is_wp_error')->justReturn(false);

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEmpty($result['patch_id']);
    }

    public function test_run_logs_api_error()
    {
        Functions\when('wpids_get_active_plugins')->justReturn([
            [
                'file' => 'sample-plugin/sample-plugin.php',
                'dir'  => __DIR__ . '/_fixtures/plugins/sample-plugin/',
                'name' => 'Sample Plugin',
            ],
        ]);

        // Mock the underlying wp_remote_post instead of wpids_http_post
        Functions\when('wp_remote_post')->justReturn(new WP_Error('api_error', 'API unavailable'));
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });

        $patcher = new WPIDS_Patcher();
        $patcher->run();

        $log = $this->option_store['wpids_patch_log'];
        $this->assertIsArray($log);
        $this->assertCount(1, $log);
        $this->assertEquals('error', $log[0]['status']);
        $this->assertStringContainsString('api_error', $log[0]['error']);
    }

    public function test_run_processes_patches_successfully()
    {
        Functions\when('wpids_get_active_plugins')->justReturn([
            [
                'file' => 'sample-plugin/sample-plugin.php',
                'dir'  => __DIR__ . '/_fixtures/plugins/sample-plugin/',
                'name' => 'Sample Plugin',
            ],
        ]);

        $plugin_slug   = 'sample-plugin';
        $relative_path = 'tmp-patcher-run.txt';
        $target_path   = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $relative_path;

        $dir = dirname( $target_path );
        if ( ! is_dir( $dir ) ) {
            mkdir( $dir, 0777, true );
        }
        $original = 'pre-patch content';
        file_put_contents( $target_path, $original );

        $expected_body = json_encode([
            'patches' => [
                [
                    'patch_id' => 'run-test-CVE-2024-9999',
                    'cve_id'   => 'CVE-2024-9999',
                    'library'  => 'test/lib',
                    'plugin'   => 'sample-plugin/sample-plugin.php',
                    'files'    => [
                        [
                            'path'    => $relative_path,
                            'type'    => 'replace',
                            'content' => base64_encode('post-patch content'),
                        ],
                    ],
                ],
            ],
        ]);

        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => ['x-signature-ed25519' => 'test-sig'],
            'body'     => $expected_body,
        ]);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_headers')->justReturn([
            'x-signature-ed25519' => 'test-sig',
        ]);
        Functions\when('wp_remote_retrieve_body')->alias(function ($r) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });
        Functions\when('wpids_verify_response')->justReturn(true);
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->alias(function ($r) {
            return $r['response']['code'];
        });

        $patcher = new WPIDS_Patcher();
        $patcher->run();

        $log = $this->option_store['wpids_patch_log'];
        $this->assertCount(1, $log);
        $this->assertEquals('run-test-CVE-2024-9999', $log[0]['patch_id']);
        $this->assertEquals('applied', $log[0]['status']);

        $this->assertEquals('post-patch content', file_get_contents( $target_path ));
        $this->assertArrayHasKey('wpids_last_run', $this->option_store);

        unlink( $target_path );
        @rmdir( $dir );
    }
}
