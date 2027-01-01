<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class JsScannerTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();
        require_once CMSS_SHARED_DIR . 'wp-compat.php';
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    private function mockDefaultWpFunctions()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode(['results' => []]),
        ]);
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->alias(function ($r) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });
    }

    private function getFixtureDir(): string
    {
        return __DIR__ . '/_fixtures/plugins/js-test-plugin';
    }

    public function test_detects_version_header_in_js_file()
    {
        $this->mockDefaultWpFunctions();

        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($this->getFixtureDir(), 'js-test-plugin');
        $libraries = $scanner->get_libraries();

        $found = array();
        foreach ($libraries as $lib) {
            if ($lib['detected'] === 'version_header') {
                $found[$lib['name']] = $lib['version'];
            }
        }

        $this->assertArrayHasKey('jQuery', $found);
        $this->assertSame('3.6.0', $found['jQuery']);

        $this->assertArrayHasKey('lodash', $found);
        $this->assertSame('4.17.21', $found['lodash']);

        $this->assertArrayHasKey('Vue.js', $found);
        $this->assertSame('3.3.4', $found['Vue.js']);

        $this->assertArrayHasKey('axios', $found);
        $this->assertSame('1.6.2', $found['axios']);

        $this->assertArrayNotHasKey('theme', $found);
    }

    public function test_detects_source_map_references_with_version()
    {
        $this->mockDefaultWpFunctions();

        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($this->getFixtureDir(), 'js-test-plugin');
        $libraries = $scanner->get_libraries();

        $source_map_libs = array();
        foreach ($libraries as $lib) {
            if ($lib['detected'] === 'source_map') {
                $source_map_libs[] = $lib;
            }
        }

        $this->assertGreaterThanOrEqual(1, count($source_map_libs));

        $found_react = false;
        foreach ($source_map_libs as $lib) {
            if ($lib['name'] === 'react' && $lib['version'] === '18.2.0') {
                $found_react = true;
            }
        }
        $this->assertTrue($found_react, 'Expected react@18.2.0 from source map not found');
    }

    public function test_skips_plain_js_without_version_header()
    {
        $this->mockDefaultWpFunctions();

        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($this->getFixtureDir(), 'js-test-plugin');
        $libraries = $scanner->get_libraries();

        foreach ($libraries as $lib) {
            $this->assertNotSame('theme', $lib['name']);
        }
    }

    public function test_all_libraries_have_plugin_assigned()
    {
        $this->mockDefaultWpFunctions();

        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($this->getFixtureDir(), 'js-test-plugin');
        $libraries = $scanner->get_libraries();

        $this->assertGreaterThan(0, count($libraries));

        foreach ($libraries as $lib) {
            $this->assertSame('js-test-plugin', $lib['plugin']);
        }
    }

    public function test_scan_empty_directory_returns_no_findings()
    {
        $this->mockDefaultWpFunctions();

        $tmpdir = sys_get_temp_dir() . '/cmss-empty-' . uniqid();
        @mkdir($tmpdir);
        $scanner = new CMSS_JS_Scanner();
        $findings = $scanner->scan_plugin($tmpdir, 'empty');
        @rmdir($tmpdir);

        $this->assertIsArray($findings);
        $this->assertCount(0, $findings);
        $this->assertCount(0, $scanner->get_libraries());
    }

    public function test_osv_query_detects_vulnerable_libraries()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            [
                                'id'      => 'CVE-2024-0001',
                                'summary' => 'axios SSRF vulnerability',
                                'aliases' => ['CVE-2024-0001'],
                                'database_specific' => [
                                    'severity' => 'HIGH',
                                ],
                            ],
                        ],
                    ],
                    ['vulns' => []],
                    ['vulns' => []],
                    ['vulns' => []],
                ],
            ]),
        ]);
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->alias(function ($r) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });

        $scanner = new CMSS_JS_Scanner();
        $findings = $scanner->scan_plugin($this->getFixtureDir(), 'js-test-plugin');

        $this->assertGreaterThanOrEqual(1, count($findings));

        foreach ($findings as $f) {
            $this->assertSame('js_vulnerability', $f['type']);
            $this->assertSame('high', $f['severity']);
            $this->assertArrayHasKey('cve_id', $f);
            $this->assertArrayHasKey('library', $f);
            $this->assertArrayHasKey('version', $f);
            $this->assertArrayHasKey('plugin', $f);
        }
    }

    public function test_osv_returns_no_findings_when_no_vulns()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    ['vulns' => []],
                    ['vulns' => []],
                    ['vulns' => []],
                    ['vulns' => []],
                ],
            ]),
        ]);
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->alias(function ($r) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });

        $scanner = new CMSS_JS_Scanner();
        $findings = $scanner->scan_plugin($this->getFixtureDir(), 'js-test-plugin');

        $this->assertIsArray($findings);
        $this->assertCount(0, $findings);
    }

    public function test_get_libraries_returns_structured_data()
    {
        $this->mockDefaultWpFunctions();

        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($this->getFixtureDir(), 'js-test-plugin');
        $libraries = $scanner->get_libraries();

        $this->assertGreaterThan(0, count($libraries));

        foreach ($libraries as $key => $lib) {
            $this->assertArrayHasKey('name', $lib);
            $this->assertArrayHasKey('version', $lib);
            $this->assertArrayHasKey('source', $lib);
            $this->assertArrayHasKey('plugin', $lib);
            $this->assertArrayHasKey('file', $lib);
            $this->assertArrayHasKey('detected', $lib);

            $this->assertSame('js-test-plugin', $lib['plugin']);
            $this->assertContains($lib['detected'], ['version_header', 'source_map', 'wp_enqueue_script_module', 'wp_enqueue_script']);
        }
    }

    public function test_add_library_sanitizes_name()
    {
        $reflection = new ReflectionClass('CMSS_JS_Scanner');
        $method = $reflection->getMethod('add_library');
        $method->setAccessible(true);

        $prop = $reflection->getProperty('current_plugin');
        $prop->setAccessible(true);

        $scanner = new CMSS_JS_Scanner();
        $prop->setValue($scanner, 'test-plugin');

        $method->invokeArgs($scanner, ['test<>lib', '1.0.0', 'bundled', 'test.js', 'version_header']);

        $libraries = $scanner->get_libraries();
        $this->assertCount(1, $libraries);

        $keys = array_keys($libraries);
        $lib = $libraries[$keys[0]];

        $this->assertSame('testlib', $lib['name']);
        $this->assertSame('1.0.0', $lib['version']);
        $this->assertSame('bundled', $lib['source']);
        $this->assertSame('test-plugin', $lib['plugin']);
        $this->assertSame('test.js', $lib['file']);
        $this->assertSame('version_header', $lib['detected']);
    }

    public function test_detects_wp_enqueue_script_with_local_file()
    {
        $this->mockDefaultWpFunctions();

        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($this->getFixtureDir(), 'js-test-plugin');
        $libraries = $scanner->get_libraries();

        $found_jquery = false;
        foreach ($libraries as $lib) {
            if ($lib['detected'] === 'wp_enqueue_script' && $lib['name'] === 'jquery') {
                $found_jquery = true;
                $this->assertSame('3.6.0', $lib['version']);
                $this->assertSame('bundled', $lib['source']);
            }
        }

        $this->assertTrue($found_jquery, 'Expected jquery from wp_enqueue_script not found');
    }

    public function test_detects_wp_enqueue_script_with_version_from_js_header()
    {
        $this->mockDefaultWpFunctions();

        $fixture_dir = __DIR__ . '/_fixtures/plugins/js-enqueue-test';
        $scanner = new CMSS_JS_Scanner();
        $findings = $scanner->scan_plugin($fixture_dir, 'js-enqueue-test');
        $libraries = $scanner->get_libraries();

        $found = false;
        foreach ($libraries as $lib) {
            if ($lib['detected'] === 'wp_enqueue_script' && $lib['name'] === 'my-jquery') {
                $found = true;
                $this->assertSame('3.7.1', $lib['version']);
                $this->assertSame('bundled', $lib['source']);
            }
        }

        $this->assertTrue($found, 'Expected my-jquery with version from JS header not found');
    }

    public function test_detects_wp_enqueue_script_with_explicit_version()
    {
        $this->mockDefaultWpFunctions();

        $fixture_dir = __DIR__ . '/_fixtures/plugins/js-enqueue-test';
        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($fixture_dir, 'js-enqueue-test');
        $libraries = $scanner->get_libraries();

        $found = false;
        foreach ($libraries as $lib) {
            if ($lib['detected'] === 'wp_enqueue_script' && $lib['name'] === 'my-lodash') {
                $found = true;
                $this->assertSame('4.17.21', $lib['version']);
                $this->assertSame('bundled', $lib['source']);
            }
        }

        $this->assertTrue($found, 'Expected my-lodash with explicit version not found');
    }

    public function test_detects_wp_enqueue_script_with_external_cdn()
    {
        $this->mockDefaultWpFunctions();

        $fixture_dir = __DIR__ . '/_fixtures/plugins/js-enqueue-test';
        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($fixture_dir, 'js-enqueue-test');
        $libraries = $scanner->get_libraries();

        $found = false;
        foreach ($libraries as $lib) {
            if ($lib['detected'] === 'wp_enqueue_script' && $lib['name'] === 'vue') {
                $found = true;
                $this->assertSame('3.3.4', $lib['version']);
                $this->assertSame('bundled', $lib['source']);
            }
        }

        $this->assertTrue($found, 'Expected vue from external CDN not found');
    }

    public function test_detects_wp_register_script()
    {
        $this->mockDefaultWpFunctions();

        $fixture_dir = __DIR__ . '/_fixtures/plugins/js-enqueue-test';
        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($fixture_dir, 'js-enqueue-test');
        $libraries = $scanner->get_libraries();

        $found = false;
        foreach ($libraries as $lib) {
            if ($lib['detected'] === 'wp_enqueue_script' && $lib['name'] === 'registered-react') {
                $found = true;
                $this->assertSame('18.2.0', $lib['version']);
                $this->assertSame('bundled', $lib['source']);
            }
        }

        $this->assertTrue($found, 'Expected registered-react from wp_register_script not found');
    }

    public function test_detects_wp_enqueue_script_with_relative_path()
    {
        $this->mockDefaultWpFunctions();

        $fixture_dir = __DIR__ . '/_fixtures/plugins/js-enqueue-test';
        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($fixture_dir, 'js-enqueue-test');
        $libraries = $scanner->get_libraries();

        $found = false;
        foreach ($libraries as $lib) {
            if ($lib['detected'] === 'wp_enqueue_script' && $lib['name'] === 'relative-axios') {
                $found = true;
                $this->assertSame('1.6.2', $lib['version']);
                $this->assertSame('bundled', $lib['source']);
            }
        }

        $this->assertTrue($found, 'Expected relative-axios not found');
    }

    public function test_detects_wp_enqueue_script_with_absolute_path()
    {
        $this->mockDefaultWpFunctions();

        $fixture_dir = __DIR__ . '/_fixtures/plugins/js-enqueue-test';
        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($fixture_dir, 'js-enqueue-test');
        $libraries = $scanner->get_libraries();

        $found = false;
        foreach ($libraries as $lib) {
            if ($lib['detected'] === 'wp_enqueue_script' && $lib['name'] === 'absolute-moment') {
                $found = true;
                $this->assertSame('2.29.4', $lib['version']);
                $this->assertSame('bundled', $lib['source']);
            }
        }

        $this->assertTrue($found, 'Expected absolute-moment not found');
    }

    public function test_wp_enqueue_script_with_false_version_skips_detection()
    {
        $this->mockDefaultWpFunctions();

        $tmpPluginDir = sys_get_temp_dir() . '/cmss-false-version-' . uniqid();
        @mkdir($tmpPluginDir);
        @mkdir($tmpPluginDir . '/assets');

        // Create a PHP file with wp_enqueue_script using false as version
        $phpContent = <<<'PHP'
<?php
function test_enqueue() {
    wp_enqueue_script('test-script', 'assets/test.js', array(), false);
}
PHP;
        file_put_contents($tmpPluginDir . '/plugin.php', $phpContent);

        // Create a JS file without version header
        file_put_contents($tmpPluginDir . '/assets/test.js', 'console.log("test");');

        $scanner = new CMSS_JS_Scanner();
        $scanner->scan_plugin($tmpPluginDir, 'test-plugin');
        $libraries = $scanner->get_libraries();

        // Should not detect the library since version is false and no version in file
        $found = false;
        foreach ($libraries as $lib) {
            if ($lib['name'] === 'test-script') {
                $found = true;
            }
        }

        $this->assertFalse($found, 'Should not detect script with false version and no file version');

        // Cleanup
        @unlink($tmpPluginDir . '/assets/test.js');
        @rmdir($tmpPluginDir . '/assets');
        @unlink($tmpPluginDir . '/plugin.php');
        @rmdir($tmpPluginDir);
    }

    public function test_detects_exposed_llm_keys_and_admin_conditioned_js_payloads()
    {
        $this->mockDefaultWpFunctions();

        $tmpPluginDir = sys_get_temp_dir() . '/cmss-js-security-' . uniqid();
        @mkdir($tmpPluginDir . '/assets', 0755, true);

        file_put_contents(
            $tmpPluginDir . '/assets/client.js',
            "//# sourceMappingURL=client.map\nconst key = 'sk-proj-abcdefghijklmnopqrstuvwxyz1234';\n"
        );
        file_put_contents(
            $tmpPluginDir . '/assets/evasion.js',
            "if (!navigator.webdriver && document.cookie.indexOf('wordpress_logged_in_') === -1) { eval('1'); }\n"
        );

        $scanner = new CMSS_JS_Scanner();
        $findings = $scanner->scan_plugin($tmpPluginDir, 'js-security-plugin');

        $types = array_column($findings, 'type');
        $this->assertContains('js_exposed_llm_key', $types);
        $this->assertContains('js_admin_conditioned_payload', $types);

        @unlink($tmpPluginDir . '/assets/client.js');
        @unlink($tmpPluginDir . '/assets/evasion.js');
        @rmdir($tmpPluginDir . '/assets');
        @rmdir($tmpPluginDir);
    }

    public function test_detects_exposed_vector_memory_surfaces()
    {
        $this->mockDefaultWpFunctions();

        $tmpPluginDir = sys_get_temp_dir() . '/cmss-js-p7c-' . uniqid();
        @mkdir($tmpPluginDir . '/assets', 0755, true);

        file_put_contents(
            $tmpPluginDir . '/assets/rag.js',
            "const pinecone = 'https://idx-123.svc.pinecone.io/query';\n"
            . "const qdrant = \"https://db.example.com/qdrant/collections\";\n"
            . "const model = 'models/llama.gguf';\n"
        );
        file_put_contents(
            $tmpPluginDir . '/assets/clean.js',
            "const api = 'https://api.example.com/v1/data';\nconsole.log(api);\n"
        );

        $scanner = new CMSS_JS_Scanner();
        $findings = $scanner->scan_plugin($tmpPluginDir, 'js-p7c-plugin');

        $p7c = array();
        foreach ($findings as $f) {
            if ($f['type'] === 'js_exposed_vector_memory_surface') {
                $p7c[] = $f;
            }
        }

        $this->assertCount(1, $p7c);
        $this->assertSame('future', $p7c[0]['risk']);
        $this->assertSame('future', $p7c[0]['severity']);
        $this->assertSame('assets/rag.js', $p7c[0]['file']);

        @unlink($tmpPluginDir . '/assets/rag.js');
        @unlink($tmpPluginDir . '/assets/clean.js');
        @rmdir($tmpPluginDir . '/assets');
        @rmdir($tmpPluginDir);
    }
}
