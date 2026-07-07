<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class CveClientTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        Functions\when('wp_remote_get')->justReturn(new WP_Error( 'osv_detail_error', 'Failed to fetch vuln detail' ));
        Functions\when('is_wp_error')->alias(function ( $v ) {
            return $v instanceof WP_Error;
        });
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->alias(function ( $r ) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ( $data ) {
            return json_encode($data);
        });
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

    public function test_osv_response_includes_cve_published_and_fixed_version()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            [
                                'id'        => 'CVE-2024-0003',
                                'published' => '2024-06-01T12:00:00Z',
                                'summary'   => 'RCE in acme/lib',
                                'affected'  => [
                                    [
                                        'package' => [
                                            'name'      => 'acme/lib',
                                            'ecosystem' => 'Packagist',
                                        ],
                                        'ranges' => [
                                            [
                                                'type'   => 'ECOSYSTEM',
                                                'events' => [
                                                    ['introduced' => '1.0.0'],
                                                    ['fixed'      => '1.2.3'],
                                                ],
                                            ],
                                        ],
                                    ],
                                ],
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
            ['name' => 'acme/lib', 'version' => '1.1.0', 'plugin' => 'acme/acme.php'],
        ]);

        $this->assertCount(1, $result);
        $this->assertSame('2024-06-01T12:00:00Z', $result[0]['cve_published']);
        $this->assertSame('1.2.3', $result[0]['fixed_version']);
    }

    public function test_osv_response_missing_affected_still_returns_patch_with_empty_fixed_version()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            [
                                'id'        => 'CVE-2024-0004',
                                'published' => '2024-07-01T00:00:00Z',
                                'summary'   => 'XSS in test/lib',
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
        $result = $client->fetch_patches([
            ['name' => 'test/lib', 'version' => '2.0.0', 'plugin' => 'test/test.php'],
        ]);

        $this->assertCount(1, $result);
        $this->assertSame('2024-07-01T00:00:00Z', $result[0]['cve_published']);
        $this->assertSame('', $result[0]['fixed_version']);
    }

    public function test_osv_response_missing_published_returns_empty_cve_published()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            [
                                'id'      => 'CVE-2024-0005',
                                'summary' => 'SQLI in acme/db',
                                'affected' => [
                                    [
                                        'package' => [
                                            'name'      => 'acme/db',
                                            'ecosystem' => 'Packagist',
                                        ],
                                        'ranges' => [
                                            [
                                                'type'   => 'ECOSYSTEM',
                                                'events' => [
                                                    ['introduced' => '0'],
                                                    ['fixed'      => '3.0.1'],
                                                ],
                                            ],
                                        ],
                                    ],
                                ],
                                'database_specific' => [
                                    'severity' => 'HIGH',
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
            ['name' => 'acme/db', 'version' => '3.0.0', 'plugin' => 'acme/db.php'],
        ]);

        $this->assertCount(1, $result);
        $this->assertSame('', $result[0]['cve_published']);
        $this->assertSame('3.0.1', $result[0]['fixed_version']);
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

    public function test_batch_response_enriched_with_individual_vuln_details()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            [
                                'id'       => 'GHSA-2x45-7fc3-mxwq',
                                'published' => '2024-01-15T00:00:00Z',
                                'modified' => '2026-02-28T06:28:57.508889Z',
                                'affected' => [
                                    [
                                        'package' => [
                                            'name'      => 'firebase/php-jwt',
                                            'ecosystem' => 'Packagist',
                                        ],
                                        'ranges' => [
                                            [
                                                'type'   => 'ECOSYSTEM',
                                                'events' => [
                                                    [ 'introduced' => '0' ],
                                                    [ 'fixed'      => '7.0.1' ],
                                                ],
                                            ],
                                        ],
                                    ],
                                ],
                                'database_specific' => [
                                    'severity' => 'MEDIUM',
                                ],
                            ],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('is_wp_error')->alias(function ( $v ) {
            return $v instanceof WP_Error;
        });
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->alias(function ( $r ) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ( $data ) {
            return json_encode($data);
        });
        Functions\when('wp_remote_get')->alias(function ( $url, $args ) {
            if ( strpos( $url, '/v1/vulns/GHSA-2x45-7fc3-mxwq' ) !== false ) {
                return [
                    'response' => [ 'code' => 200 ],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'        => 'GHSA-2x45-7fc3-mxwq',
                        'published' => '2024-01-15T00:00:00Z',
                        'modified'  => '2026-02-28T06:28:57.508889Z',
                        'summary'   => 'Test vuln summary',
                        'affected'  => [
                            [
                                'package' => [
                                    'name'      => 'firebase/php-jwt',
                                    'ecosystem' => 'Packagist',
                                ],
                                'ranges' => [
                                    [
                                        'type'   => 'ECOSYSTEM',
                                        'events' => [
                                            [ 'introduced' => '0' ],
                                            [ 'fixed'      => '7.0.1' ],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        'database_specific' => [
                            'severity' => 'MEDIUM',
                        ],
                    ]),
                ];
            }
            return new WP_Error( 'not_found', 'Vuln not found' );
        });

        $client = new WPIDS_CVE_Client();
        $result = $client->fetch_patches([
            ['name' => 'firebase/php-jwt', 'version' => '7.0.2', 'plugin' => 'jwt-auth/jwt-auth.php'],
        ]);

        $this->assertCount(1, $result);
        $this->assertSame('2024-01-15T00:00:00Z', $result[0]['cve_published']);
        $this->assertSame('7.0.1', $result[0]['fixed_version']);
        $this->assertSame('GHSA-2x45-7fc3-mxwq', $result[0]['cve_id']);
    }
}
