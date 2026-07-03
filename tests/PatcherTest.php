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
        Functions\when('WP_PLUGIN_DIR')->justReturn(__DIR__ . '/_fixtures/plugins');
        Functions\when('WP_CONTENT_DIR')->justReturn(__DIR__);
        Functions\when('add_action')->justReturn(null);
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_apply_single_patch_applies_replace_successfully()
    {
        $plugin_slug   = 'test-plugin';
        $relative_path = 'tmp-patcher-success.txt';
        $target_path   = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $relative_path;

        $dir = dirname( $target_path );
        if ( ! is_dir( $dir ) ) {
            mkdir( $dir, 0777, true );
        }
        file_put_contents( $target_path, 'original content' );

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->alias(function ($path) use ($target_path) {
            if ($path === $target_path) return 'original content';
            return false;
        });
        Functions\when('file_put_contents')->justReturn(strlen('patched content'));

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

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEquals('test-CVE-2024-0001', $result['patch_id']);
        $this->assertEquals('CVE-2024-0001', $result['cve_id']);
        $this->assertEquals('test/lib', $result['library']);
        $this->assertEquals('applied', $result['status']);
        $this->assertEmpty($result['error']);

        @unlink( $target_path );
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

        $rollbackStore = [];
        Functions\when('get_option')->alias(function ($key, $default = false) use (&$rollbackStore) {
            if ($key === 'wpids_rollback_store') return $rollbackStore;
            return $this->option_store[$key] ?? $default;
        });
        Functions\when('update_option')->alias(function ($key, $value) use (&$rollbackStore) {
            if ($key === 'wpids_rollback_store') { $rollbackStore = $value; return true; }
            $this->option_store[$key] = $value;
            return true;
        });

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 500],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(500);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->alias(function ($path) use ($original, $target_path) {
            if ($path === $target_path) return $original;
            return $original;
        });
        Functions\when('file_put_contents')->justReturn(strlen('patched content'));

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
        $plugin_slug   = 'test-plugin';
        $relative_path = 'tmp-patcher-b64.txt';
        $target_path   = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $relative_path;

        $dir = dirname( $target_path );
        if ( ! is_dir( $dir ) ) {
            mkdir( $dir, 0777, true );
        }
        file_put_contents( $target_path, 'original content' );

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->justReturn('original content');

        $patch = [
            'patch_id' => 'test-CVE-2024-0003',
            'cve_id'   => 'CVE-2024-0003',
            'library'  => 'test/lib',
            'plugin'   => 'test-plugin/test-plugin.php',
            'files'    => [
                [
                    'path'    => $relative_path,
                    'type'    => 'replace',
                    'content' => '!!! not valid base64 !!!',
                ],
            ],
        ];

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEquals('failed', $result['status']);
        $this->assertStringContainsString('Failed to decode', $result['error']);

        $this->assertEquals('original content', file_get_contents( $target_path ));
        unlink( $target_path );
        @rmdir( $dir );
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
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEquals('failed', $result['status']);
        $this->assertStringContainsString('Empty patch', $result['error']);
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
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->justReturn('x');
        Functions\when('file_put_contents')->justReturn(strlen('x'));

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEmpty($result['patch_id']);
        $this->assertEquals('failed', $result['status']);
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
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_headers')->justReturn([
            'x-signature-ed25519' => 'test-sig',
        ]);
        Functions\when('wp_remote_retrieve_body')->justReturn($expected_body);
        Functions\when('wp_json_encode')->justReturn($expected_body);
        Functions\when('wpids_verify_response')->justReturn(true);
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->alias(function ($path) use ($original, $target_path) {
            if ($path === $target_path) return $original;
            return false;
        });
        Functions\when('file_put_contents')->justReturn(strlen('post-patch content'));

        $patcher = new WPIDS_Patcher( false, null, 'https://custom-api.example.com' );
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

    public function test_apply_single_patch_with_diff_type_applies_patch()
    {
        $plugin_slug   = 'sample-plugin';
        $relative_path = 'tmp-patcher-diff.txt';
        $target_path   = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $relative_path;

        $dir = dirname( $target_path );
        if ( ! is_dir( $dir ) ) {
            mkdir( $dir, 0777, true );
        }
        $original = "line1\nline2\nline3\n";
        file_put_contents( $target_path, $original );

        $diff = "--- $relative_path (vulnerable)\n+++ $relative_path (patched)\n@@ -2,2 +2,2 @@\n-line2\n+line2_fixed\n";

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->alias(function ($path) use ($original, $target_path) {
            if ($path === $target_path) return $original;
            return false;
        });
        Functions\when('file_put_contents')->justReturn(strlen($original));

        $originalSha = hash('sha256', $original);
        $patchedContent = "line1\nline2_fixed\nline3\n";
        $expectedSha  = hash('sha256', $patchedContent);

        $patch = [
            'patch_id' => 'test-CVE-2024-0006',
            'cve_id'   => 'CVE-2024-0006',
            'library'  => 'test/lib',
            'plugin'   => 'test-plugin/test-plugin.php',
            'files'    => [
                [
                    'path'          => $relative_path,
                    'type'          => 'patch',
                    'diff'          => $diff,
                    'expected_hash' => $expectedSha,
                ],
            ],
        ];

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEquals('test-CVE-2024-0006', $result['patch_id']);
        $this->assertEquals('applied', $result['status']);
        $this->assertEmpty($result['error']);

        unlink( $target_path );
        @rmdir( $dir );
    }

    public function test_apply_single_patch_rolls_back_on_diff_apply_failure()
    {
        $plugin_slug   = 'test-plugin';
        $relative_path = 'tmp-patcher-diff-rollback.txt';
        $target_path   = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $relative_path;

        $dir = dirname( $target_path );
        if ( ! is_dir( $dir ) ) {
            mkdir( $dir, 0777, true );
        }
        $original = "line1\nline2\nline3\n";
        file_put_contents( $target_path, $original );

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->justReturn($original);
        Functions\when('file_put_contents')->justReturn(strlen($original));

        $patch = [
            'patch_id' => 'test-CVE-2024-0007',
            'cve_id'   => 'CVE-2024-0007',
            'library'  => 'test/lib',
            'plugin'   => 'test-plugin/test-plugin.php',
            'files'    => [
                [
                    'path'          => $relative_path,
                    'type'          => 'patch',
                    'diff'          => 'invalid diff content',
                    'expected_hash' => 'wrong_hash',
                ],
            ],
        ];

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertStringContainsString('Patch apply failed', $result['error']);
        $this->assertEquals($original, file_get_contents( $target_path ));
        unlink( $target_path );
        @rmdir( $dir );
    }

    public function test_apply_stored_patch_passes_is_trial_flag()
    {
        $available = [
            [
                'patch_id' => 'test-CVE-2024-0008',
                'cve_id'   => 'CVE-2024-0008',
                'library'  => 'test/lib',
                'plugin'   => 'test-plugin/test-plugin.php',
                'files'    => [
                    [
                        'path'    => 'f.txt',
                        'type'    => 'replace',
                        'content' => base64_encode('x'),
                    ],
                ],
            ],
        ];
        update_option('wpids_available_patches', $available);

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->justReturn('x');
        Functions\when('file_put_contents')->justReturn(strlen('x'));

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_stored_patch('test-CVE-2024-0008', true);

        $this->assertTrue($result['is_trial']);
    }
}
