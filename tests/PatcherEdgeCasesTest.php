<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class PatcherEdgeCasesTest extends PHPUnit\Framework\TestCase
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
            if (!is_dir($path)) {
                mkdir($path, 0777, true);
            }
            return true;
        });
        Functions\when('ini_get')->justReturn('');
        Functions\when('add_action')->justReturn(null);
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_apply_single_patch_unknown_remediation_type()
    {
        $patch = [
            'patch_id'         => 'test-CVE-0001',
            'cve_id'           => 'CVE-2024-0001',
            'library'          => 'test/lib',
            'plugin'           => 'test/test.php',
            'remediation_type' => 'unknown_type',
            'files'            => [],
        ];

        Functions\when('wp_remote_get')->justReturn(['response' => ['code' => 200]]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);

        $patcher = new WPIDS_Patcher();
        $result  = $patcher->apply_single_patch($patch);

        $this->assertEquals('failed', $result['status']);
        $this->assertStringContainsString('Unknown remediation_type', $result['error']);
    }

    public function test_apply_single_patch_hash_mismatch()
    {
        $plugin_slug   = 'test-plugin';
        $relative_path = 'tmp-hash-mismatch.txt';
        $target_path   = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $relative_path;

        $dir = dirname($target_path);
        if (!is_dir($dir)) {
            mkdir($dir, 0777, true);
        }
        file_put_contents($target_path, 'original content');

        Functions\when('wp_remote_get')->justReturn(['response' => ['code' => 200]]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->alias(function ($path) use ($target_path) {
            if ($path === $target_path) {
                return 'original content';
            }
            return 'original content';
        });
        Functions\when('file_put_contents')->justReturn(strlen('patched content'));

        $patch = [
            'patch_id' => 'test-CVE-HASH',
            'cve_id'   => 'CVE-2024-HASH',
            'library'  => 'test/lib',
            'plugin'   => 'test-plugin/test-plugin.php',
            'files'    => [
                [
                    'path'          => $relative_path,
                    'type'          => 'replace',
                    'content'       => base64_encode('patched content'),
                    'expected_hash' => 'wrong_hash_that_does_not_match',
                ],
            ],
        ];

        $patcher = new WPIDS_Patcher();
        $result  = $patcher->apply_single_patch($patch);

        $this->assertEquals('failed', $result['status']);
        $this->assertStringContainsString('Hash mismatch', $result['error']);

        @unlink($target_path);
        @rmdir($dir);
    }

    public function test_apply_stored_patch_no_available_patches()
    {
        Functions\when('is_wp_error')->justReturn(false);

        $patcher = new WPIDS_Patcher();
        $result  = $patcher->apply_stored_patch('nonexistent-patch');

        $this->assertEquals('failed', $result['status']);
        $this->assertStringContainsString('No available patches found', $result['error']);
    }

    public function test_apply_stored_patch_patch_not_found()
    {
        $this->option_store['wpids_available_patches'] = [
            ['patch_id' => 'existing-patch', 'files' => []],
        ];
        Functions\when('is_wp_error')->justReturn(false);

        $patcher = new WPIDS_Patcher();
        $result  = $patcher->apply_stored_patch('nonexistent-patch');

        $this->assertEquals('failed', $result['status']);
        $this->assertStringContainsString('not found', $result['error']);
    }

    public function test_apply_single_patch_handles_empty_patch_id()
    {
        $patch = [
            'patch_id' => '',
            'cve_id'   => 'CVE-2024-EMPTY',
            'library'  => 'test/lib',
            'plugin'   => 'test/test.php',
            'files'    => [],
        ];

        Functions\when('wp_remote_get')->justReturn(['response' => ['code' => 200]]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);

        $patcher = new WPIDS_Patcher();
        $result  = $patcher->apply_single_patch($patch);

        $this->assertEquals('failed', $result['status']);
        $this->assertStringContainsString('Missing patch_id', $result['error']);
    }

    public function test_apply_single_patch_handles_pre_patch_lint_failure()
    {
        $plugin_slug   = 'test-plugin';
        $relative_path = 'tmp-pre-lint-fail.php';
        $target_path   = WP_PLUGIN_DIR . '/' . $plugin_slug . '/' . $relative_path;

        $dir = dirname($target_path);
        if (!is_dir($dir)) {
            mkdir($dir, 0777, true);
        }
        file_put_contents($target_path, '<?php invalid php syntax <<<<');

        Functions\when('wp_remote_get')->justReturn(['response' => ['code' => 200]]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->justReturn('<?php invalid php syntax <<<<');

        $patch = [
            'patch_id' => 'test-CVE-LINT',
            'cve_id'   => 'CVE-2024-LINT',
            'library'  => 'test/lib',
            'plugin'   => 'test-plugin/test-plugin.php',
            'files'    => [
                [
                    'path'    => $relative_path,
                    'type'    => 'replace',
                    'content' => base64_encode('<?php echo "fixed";'),
                ],
            ],
        ];

        $patcher = new WPIDS_Patcher();
        $result  = $patcher->apply_single_patch($patch);

        $this->assertEquals('failed', $result['status']);
        $this->assertStringContainsString('lint', strtolower($result['error']));

        @unlink($target_path);
        @rmdir($dir);
    }

    public function test_run_returns_early_on_empty_packages()
    {
        Functions\when('wpids_get_active_plugins')->justReturn([]);

        $patcher = new WPIDS_Patcher();
        $patcher->run();

        $this->assertArrayHasKey('wpids_last_run', $this->option_store);
    }

    public function test_apply_single_patch_with_composer_update_remediation()
    {
        $plugin_slug = 'sample-plugin';
        $plugin_dir  = WP_PLUGIN_DIR . '/' . $plugin_slug;
        $composer_json = $plugin_dir . '/composer.json';
        if (!is_dir($plugin_dir)) {
            mkdir($plugin_dir, 0777, true);
        }
        file_put_contents($composer_json, '{"require":{"guzzlehttp/guzzle":"^6.0"}}');
        mkdir($plugin_dir . '/vendor', 0777, true);

        Functions\when('wp_remote_get')->justReturn(['response' => ['code' => 200]]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('file_exists')->alias(function ($path) {
            return true;
        });
        Functions\when('file_put_contents')->justReturn(4);

        $package_patcher = $this->createMock(WPIDS_Package_Patcher::class);
        $package_patcher->method('apply_composer_update')
            ->willReturn([
                'status'        => 'applied',
                'error'         => '',
                'applied_files' => [],
            ]);

        $patch = [
            'patch_id'         => 'test-CVE-COMPOSER',
            'cve_id'           => 'CVE-2024-COMPOSER',
            'library'          => 'guzzlehttp/guzzle',
            'plugin'           => 'sample-plugin/sample-plugin.php',
            'remediation_type' => 'composer_update',
            'upgrade_metadata' => [
                'package_name' => 'guzzlehttp/guzzle',
                'new_version'  => '7.4.3',
            ],
            'files'            => [],
        ];

        $patcher = new WPIDS_Patcher(false, $package_patcher);
        $result  = $patcher->apply_single_patch($patch);

        $this->assertEquals('applied', $result['status']);

        @unlink($composer_json);
        @rmdir($plugin_dir . '/vendor');
        @rmdir($plugin_dir);
    }

    public function test_run_handles_non_array_applied_cache()
    {
        $fixture_dir = __DIR__ . '/_fixtures/plugins/sample-plugin';
        $this->option_store['wpids_applied_patches'] = 'invalid';

        Functions\when('wpids_get_active_plugins')->justReturn([
            ['file' => 'sample-plugin/sample-plugin.php', 'dir' => $fixture_dir . '/', 'name' => 'Sample Plugin'],
        ]);
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers' => ['x-signature-ed25519' => 'test-sig'],
            'body' => json_encode(['patches' => []]),
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_headers')->justReturn(['x-signature-ed25519' => 'test-sig']);
        Functions\when('wp_remote_retrieve_body')->justReturn(json_encode(['patches' => []]));
        Functions\when('wp_json_encode')->alias(function ($v) { return json_encode($v); });
        Functions\when('wpids_verify_response')->justReturn(true);

        $patcher = new WPIDS_Patcher();
        $patcher->run();

        $this->assertIsArray($this->option_store['wpids_applied_patches']);
    }
}
