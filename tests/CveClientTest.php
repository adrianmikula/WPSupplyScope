<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class CveClientTest extends PHPUnit\Framework\TestCase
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

    public function test_fetch_patches_returns_empty_array_for_empty_packages()
    {
        $client = new WPIDS_CVE_Client();
        $result = $client->fetch_patches([]);

        $this->assertIsArray($result);
        $this->assertCount(0, $result);
    }

    public function test_fetch_patches_queries_osv_and_returns_mapped_patches()
    {
        $captured_url = null;
        $captured_body = null;

        Functions\when('wp_remote_post')->alias(function ($url, $args) use (&$captured_url, &$captured_body) {
            $captured_url = $url;
            $captured_body = json_decode($args['body'], true);
            return [
                'response' => ['code' => 200],
                'headers'  => [],
                'body'     => json_encode([
                    'results' => [
                        [
                            'vulns' => [
                                [
                                    'id'      => 'CVE-2024-0001',
                                    'summary' => 'Test vulnerability in guzzlehttp/guzzle',
                                    'aliases' => ['CVE-2024-0001'],
                                    'database_specific' => [
                                        'severity' => 'HIGH',
                                    ],
                                ],
                            ],
                        ],
                    ],
                ]),
            ];
        });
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

        $client = new WPIDS_CVE_Client();
        $packages = [
            ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.2.0', 'plugin' => 'woocommerce/woocommerce.php'],
        ];
        $result = $client->fetch_patches($packages);

        $this->assertIsArray($result);
        $this->assertCount(1, $result);
        $this->assertSame(WPIDS_CVE_Client::OSV_API_URL, $captured_url);
        $this->assertSame('CVE-2024-0001', $result[0]['cve_id']);
        $this->assertSame('guzzlehttp/guzzle', $result[0]['library']);
        $this->assertSame('woocommerce/woocommerce.php', $result[0]['plugin']);
        $this->assertSame('high', $result[0]['severity']);
        $this->assertSame('osv', $result[0]['source']);
    }

    public function test_fetch_patches_returns_error_on_wp_error()
    {
        Functions\when('wp_remote_post')->justReturn(new WP_Error('http_error', 'Connection failed'));
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });

        $client = new WPIDS_CVE_Client();
        $packages = [
            ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.2.0', 'plugin' => 'woocommerce/woocommerce.php'],
        ];
        $result = $client->fetch_patches($packages);

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    public function test_osv_handles_missing_cve_id_by_using_vuln_id()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            [
                                'id'      => 'GHSA-xxxx-xxxx-xxxx',
                                'summary' => 'Vulnerability without CVE alias',
                                'database_specific' => [
                                    'severity' => 'MEDIUM',
                                ],
                            ],
                        ],
                    ],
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

        $client = new WPIDS_CVE_Client();
        $packages = [
            ['name' => 'monolog/monolog', 'version' => '2.0.0', 'plugin' => 'some-plugin/some-plugin.php'],
        ];
        $result = $client->fetch_patches($packages);

        $this->assertCount(1, $result);
        $this->assertSame('GHSA-xxxx-xxxx-xxxx', $result[0]['cve_id']);
        $this->assertSame('medium', $result[0]['severity']);
    }

    public function test_uses_description_from_details_when_summary_missing()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            [
                                'id'      => 'CVE-2024-0002',
                                'details' => 'A long description of the vulnerability that should be used as the description field.',
                                'database_specific' => [
                                    'severity' => 'CRITICAL',
                                ],
                            ],
                        ],
                    ],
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

        $client = new WPIDS_CVE_Client();
        $result = $client->fetch_patches([
            ['name' => 'test/lib', 'version' => '1.0.0', 'plugin' => 'test/test.php'],
        ]);

        $this->assertCount(1, $result);
        $this->assertSame('critical', $result[0]['severity']);
        $this->assertStringContainsString('long description', $result[0]['description']);
    }

    public function test_fetch_patches_for_channel_also_uses_osv()
    {
        $captured_url = null;
        Functions\when('wp_remote_post')->alias(function ($url, $args) use (&$captured_url) {
            $captured_url = $url;
            return [
                'response' => ['code' => 200],
                'headers'  => [],
                'body'     => json_encode(['results' => []]),
            ];
        });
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

        $client = new WPIDS_CVE_Client();
        $client->fetch_patches_for_channel([
            ['name' => 'test/lib', 'version' => '1.0.0', 'plugin' => 'test/test.php'],
        ], 'stable');

        $this->assertSame(WPIDS_CVE_Client::OSV_API_URL, $captured_url);
    }
}
