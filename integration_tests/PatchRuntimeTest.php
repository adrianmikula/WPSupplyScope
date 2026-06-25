<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class PatchRuntimeTest extends WP_UnitTestCase
{
    /**
     * Path to a writable plugin directory within the WP test install.
     * The WP test suite copies the plugin here before running tests.
     */
    private string $pluginDir;

    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        $this->pluginDir = WP_PLUGIN_DIR . '/wp-insecure-dependency-scanner';
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_plugin_loads_without_fatal_error()
    {
        $this->assertTrue(function_exists('wpids_get_active_plugins'));
    }

    public function test_patcher_class_is_available()
    {
        $this->assertTrue(class_exists('WPIDS_Patcher'));
    }

    public function test_apply_single_patch_with_replace_writes_file()
    {
        $target = $this->pluginDir . '/vendor/test/lib/Example.php';

        if (!is_dir(dirname($target))) {
            wp_mkdir_p(dirname($target));
        }

        $original = '<?php class Example { public function hello() { return "world"; } }';
        file_put_contents($target, $original);

        $patch = [
            'patch_id' => 'integration-test-CVE-2024-0001',
            'cve_id'   => 'CVE-2024-0001',
            'library'  => 'test/lib',
            'plugin'   => 'wp-insecure-dependency-scanner/wp-insecure-dependency-scanner.php',
            'files'    => [
                [
                    'path'    => 'vendor/test/lib/Example.php',
                    'type'    => 'replace',
                    'content' => base64_encode('<?php class Example { public function hello() { return "patched"; } }'),
                ],
            ],
        ];

        Functions\when('get_option')->justReturn([]);
        Functions\when('update_option')->justReturn(true);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->alias(function ($path) use ($original, $target) {
            if ($path === $target) return $original;
            return false;
        });
        Functions\when('file_put_contents')->alias(function ($path, $content) use ($target) {
            if ($path === $target) {
                file_put_contents($target, $content);
                return strlen($content);
            }
            return false;
        });
        Functions\when('wp_remote_get')->justReturn(['response' => ['code' => 200]]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('add_action')->justReturn(null);
        Functions\when('ini_get')->justReturn('');
        Functions\when('home_url')->justReturn('http://example.org');

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEquals('applied', $result['status'], $result['error'] ?? '');
        $this->assertEquals('patched', trim(file_get_contents($target)));

        @unlink($target);
        @rmdir(dirname($target));
    }

    public function test_apply_single_patch_with_diff_writes_file()
    {
        $target = $this->pluginDir . '/vendor/test/lib/DiffExample.php';

        if (!is_dir(dirname($target))) {
            wp_mkdir_p(dirname($target));
        }

        $original = "<?php\nclass DiffExample {\n    public function greet() {\n        return 'hello';\n    }\n}\n";
        file_put_contents($target, $original);

        $diff = "--- DiffExample.php (vulnerable)\n+++ DiffExample.php (patched)\n@@ -3,2 +3,2 @@\n class DiffExample {\n     public function greet() {\n-        return 'hello';\n+        return 'safe';\n     }\n }\n";

        $patch = [
            'patch_id' => 'integration-test-CVE-2024-0002',
            'cve_id'   => 'CVE-2024-0002',
            'library'  => 'test/lib',
            'plugin'   => 'wp-insecure-dependency-scanner/wp-insecure-dependency-scanner.php',
            'files'    => [
                [
                    'path'          => 'vendor/test/lib/DiffExample.php',
                    'type'          => 'patch',
                    'diff'          => $diff,
                    'expected_hash' => hash('sha256', "<?php\nclass DiffExample {\n    public function greet() {\n        return 'safe';\n    }\n}\n"),
                ],
            ],
        ];

        Functions\when('get_option')->justReturn([]);
        Functions\when('update_option')->justReturn(true);
        Functions\when('file_exists')->justReturn(true);
        Functions\when('file_get_contents')->alias(function ($path) use ($original, $target) {
            if ($path === $target) return $original;
            return false;
        });
        Functions\when('file_put_contents')->alias(function ($path, $content) use ($target) {
            if ($path === $target) {
                file_put_contents($target, $content);
                return strlen($content);
            }
            return false;
        });
        Functions\when('wp_remote_get')->justReturn(['response' => ['code' => 200]]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('add_action')->justReturn(null);
        Functions\when('ini_get')->justReturn('');
        Functions\when('home_url')->justReturn('http://example.org');

        $patcher = new WPIDS_Patcher();
        $result = $patcher->apply_single_patch($patch);

        $this->assertEquals('applied', $result['status'], $result['error'] ?? '');

        @unlink($target);
        @rmdir(dirname($target));
    }

    public function test_integration_environment_is_bootstrapped()
    {
        global $wp_version;
        $this->assertNotEmpty($wp_version);
    }
}
