<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class JsScannerTest extends PHPUnit\Framework\TestCase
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

        $scanner = new WPIDS_JS_Scanner();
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

        $scanner = new WPIDS_JS_Scanner();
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

        $scanner = new WPIDS_JS_Scanner();
        $scanner->scan_plugin($this->getFixtureDir(), 'js-test-plugin');
        $libraries = $scanner->get_libraries();

        foreach ($libraries as $lib) {
            $this->assertNotSame('theme', $lib['name']);
        }
    }

    public function test_all_libraries_have_plugin_assigned()
    {
        $this->mockDefaultWpFunctions();

        $scanner = new WPIDS_JS_Scanner();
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

        $tmpdir = sys_get_temp_dir() . '/wpids-empty-' . uniqid();
        @mkdir($tmpdir);
        $scanner = new WPIDS_JS_Scanner();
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

        $scanner = new WPIDS_JS_Scanner();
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

        $scanner = new WPIDS_JS_Scanner();
        $findings = $scanner->scan_plugin($this->getFixtureDir(), 'js-test-plugin');

        $this->assertIsArray($findings);
        $this->assertCount(0, $findings);
    }

    public function test_get_libraries_returns_structured_data()
    {
        $this->mockDefaultWpFunctions();

        $scanner = new WPIDS_JS_Scanner();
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
            $this->assertContains($lib['detected'], ['version_header', 'source_map', 'wp_enqueue_script_module']);
        }
    }

    public function test_add_library_sanitizes_name()
    {
        $reflection = new ReflectionClass('WPIDS_JS_Scanner');
        $method = $reflection->getMethod('add_library');
        $method->setAccessible(true);

        $prop = $reflection->getProperty('current_plugin');
        $prop->setAccessible(true);

        $scanner = new WPIDS_JS_Scanner();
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
}
