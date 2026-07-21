<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class CveClientTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        Functions\when('get_transient')->justReturn(false);
        Functions\when('set_transient')->justReturn(true);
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
        $client = new CMSS_CVE_Client();
        $result = $client->fetch_patches([]);

        $this->assertIsArray($result);
        $this->assertCount(0, $result);
    }

    public function test_fetch_patches_queries_osv_and_returns_mapped_patches()
    {
        $captured_url = null;

        Functions\when('wp_remote_post')->alias(function ($url, $args) use (&$captured_url) {
            $captured_url = $url;
            return [
                'response' => ['code' => 200],
                'headers'  => [],
                'body'     => json_encode([
                    'results' => [
                        [
                            'vulns' => [
                                ['id' => 'CVE-2024-0001', 'modified' => '2024-06-01T00:00:00Z'],
                            ],
                        ],
                    ],
                ]),
            ];
        });
        Functions\when('wp_remote_get')->alias(function ($url) {
            if (strpos($url, '/v1/vulns/CVE-2024-0001') !== false) {
                return [
                    'response' => ['code' => 200],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'      => 'CVE-2024-0001',
                        'summary' => 'Test vulnerability in guzzlehttp/guzzle',
                        'aliases' => ['CVE-2024-0001'],
                        'database_specific' => ['severity' => 'HIGH'],
                    ]),
                ];
            }
            return new WP_Error('not_found', 'Vuln not found');
        });

        $client = new CMSS_CVE_Client();
        $packages = [
            ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.2.0', 'plugin' => 'woocommerce/woocommerce.php'],
        ];
        $result = $client->fetch_patches($packages);

        $this->assertIsArray($result);
        $this->assertCount(1, $result);
        $this->assertSame(CMSS_CVE_Client::OSV_API_URL, $captured_url);
        $this->assertSame('CVE-2024-0001', $result[0]['cve_id']);
        $this->assertSame('guzzlehttp/guzzle', $result[0]['library']);
        $this->assertSame('woocommerce/woocommerce.php', $result[0]['plugin']);
        $this->assertSame('high', $result[0]['severity']);
        $this->assertSame('osv', $result[0]['source']);
    }

    public function test_fetch_patches_returns_error_on_wp_error()
    {
        Functions\when('wp_remote_post')->justReturn(new WP_Error('http_error', 'Connection failed'));

        $client = new CMSS_CVE_Client();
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
                            ['id' => 'CVE-2024-0003', 'modified' => '2024-06-01T12:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('wp_remote_get')->alias(function ($url) {
            if (strpos($url, '/v1/vulns/CVE-2024-0003') !== false) {
                return [
                    'response' => ['code' => 200],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'        => 'CVE-2024-0003',
                        'published' => '2024-06-01T12:00:00Z',
                        'summary'   => 'RCE in acme/lib',
                        'affected'  => [
                            [
                                'package' => ['name' => 'acme/lib', 'ecosystem' => 'Packagist'],
                                'ranges'  => [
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
                        'database_specific' => ['severity' => 'CRITICAL'],
                    ]),
                ];
            }
            return new WP_Error('not_found', 'Vuln not found');
        });

        $client = new CMSS_CVE_Client();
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
                            ['id' => 'CVE-2024-0004', 'modified' => '2024-07-01T00:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('wp_remote_get')->alias(function ($url) {
            if (strpos($url, '/v1/vulns/CVE-2024-0004') !== false) {
                return [
                    'response' => ['code' => 200],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'        => 'CVE-2024-0004',
                        'published' => '2024-07-01T00:00:00Z',
                        'summary'   => 'XSS in test/lib',
                        'database_specific' => ['severity' => 'MEDIUM'],
                    ]),
                ];
            }
            return new WP_Error('not_found', 'Vuln not found');
        });

        $client = new CMSS_CVE_Client();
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
                            ['id' => 'CVE-2024-0005', 'modified' => '2024-08-01T00:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('wp_remote_get')->alias(function ($url) {
            if (strpos($url, '/v1/vulns/CVE-2024-0005') !== false) {
                return [
                    'response' => ['code' => 200],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'      => 'CVE-2024-0005',
                        'summary' => 'SQLI in acme/db',
                        'affected' => [
                            [
                                'package' => ['name' => 'acme/db', 'ecosystem' => 'Packagist'],
                                'ranges'  => [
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
                        'database_specific' => ['severity' => 'HIGH'],
                    ]),
                ];
            }
            return new WP_Error('not_found', 'Vuln not found');
        });

        $client = new CMSS_CVE_Client();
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
                            ['id' => 'GHSA-xxxx-xxxx-xxxx', 'modified' => '2024-01-01T00:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('wp_remote_get')->alias(function ($url) {
            if (strpos($url, '/v1/vulns/GHSA-xxxx-xxxx-xxxx') !== false) {
                return [
                    'response' => ['code' => 200],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'      => 'GHSA-xxxx-xxxx-xxxx',
                        'summary' => 'Vulnerability without CVE alias',
                        'database_specific' => ['severity' => 'MEDIUM'],
                    ]),
                ];
            }
            return new WP_Error('not_found', 'Vuln not found');
        });

        $client = new CMSS_CVE_Client();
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
                            ['id' => 'CVE-2024-0002', 'modified' => '2024-01-01T00:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('wp_remote_get')->alias(function ($url) {
            if (strpos($url, '/v1/vulns/CVE-2024-0002') !== false) {
                return [
                    'response' => ['code' => 200],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'      => 'CVE-2024-0002',
                        'details' => 'A long description of the vulnerability that should be used as the description field.',
                        'database_specific' => ['severity' => 'CRITICAL'],
                    ]),
                ];
            }
            return new WP_Error('not_found', 'Vuln not found');
        });

        $client = new CMSS_CVE_Client();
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

        $client = new CMSS_CVE_Client();
        $client->fetch_patches_for_channel([
            ['name' => 'test/lib', 'version' => '1.0.0', 'plugin' => 'test/test.php'],
        ], 'stable');

        $this->assertSame(CMSS_CVE_Client::OSV_API_URL, $captured_url);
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
                            ['id' => 'GHSA-2x45-7fc3-mxwq', 'modified' => '2026-02-28T06:28:57.508889Z'],
                        ],
                    ],
                ],
            ]),
        ]);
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

        $client = new CMSS_CVE_Client();
        $result = $client->fetch_patches([
            ['name' => 'firebase/php-jwt', 'version' => '7.0.2', 'plugin' => 'jwt-auth/jwt-auth.php'],
        ]);

        $this->assertCount(1, $result);
        $this->assertSame('2024-01-15T00:00:00Z', $result[0]['cve_published']);
        $this->assertSame('7.0.1', $result[0]['fixed_version']);
        $this->assertSame('GHSA-2x45-7fc3-mxwq', $result[0]['cve_id']);
    }

    public function test_individual_vuln_fetch_failure_skips_that_vuln()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            ['id' => 'GHSA-dead-dead-dead', 'modified' => '2024-01-01T00:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('wp_remote_get')->justReturn(new WP_Error('timeout', 'Connection timed out'));

        $client = new CMSS_CVE_Client();
        $result = $client->fetch_patches([
            ['name' => 'some/package', 'version' => '1.0.0', 'plugin' => 'some/some.php'],
        ]);

        $this->assertIsArray($result);
        $this->assertCount(0, $result);
    }

    public function test_deduplicates_vulns_appearing_in_multiple_package_queries()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            ['id' => 'GHSA-shared-1111', 'modified' => '2024-01-01T00:00:00Z'],
                        ],
                    ],
                    [
                        'vulns' => [
                            ['id' => 'GHSA-shared-1111', 'modified' => '2024-01-01T00:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('wp_remote_get')->alias(function ($url) {
            if (strpos($url, '/v1/vulns/GHSA-shared-1111') !== false) {
                return [
                    'response' => ['code' => 200],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'      => 'GHSA-shared-1111',
                        'summary' => 'Shared vuln',
                        'database_specific' => ['severity' => 'HIGH'],
                    ]),
                ];
            }
            return new WP_Error('not_found', 'Vuln not found');
        });

        $client = new CMSS_CVE_Client();
        $result = $client->fetch_patches([
            ['name' => 'pkg/a', 'version' => '1.0.0', 'plugin' => 'plug-a/plug-a.php'],
            ['name' => 'pkg/b', 'version' => '2.0.0', 'plugin' => 'plug-b/plug-b.php'],
        ]);

        $this->assertIsArray($result);
        $this->assertCount(1, $result);
        $this->assertSame('GHSA-shared-1111', $result[0]['cve_id']);
    }

    public function test_batch_response_does_not_leak_into_output()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            ['id' => 'GHSA-batch-only', 'modified' => '2024-09-01T00:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('wp_remote_get')->alias(function ($url) {
            if (strpos($url, '/v1/vulns/GHSA-batch-only') !== false) {
                return [
                    'response' => ['code' => 200],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'        => 'GHSA-batch-only',
                        'published' => '2024-09-15T12:00:00Z',
                        'summary'   => 'Batch-only vuln should get fields from individual fetch',
                        'affected'  => [
                            [
                                'package' => ['name' => 'test/pkg', 'ecosystem' => 'Packagist'],
                                'ranges'  => [
                                    [
                                        'type'   => 'ECOSYSTEM',
                                        'events' => [
                                            ['introduced' => '0'],
                                            ['fixed'      => '2.0.0'],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        'database_specific' => ['severity' => 'LOW'],
                    ]),
                ];
            }
            return new WP_Error('not_found', 'Vuln not found');
        });

        $client = new CMSS_CVE_Client();
        $result = $client->fetch_patches([
            ['name' => 'test/pkg', 'version' => '1.0.0', 'plugin' => 'test/test.php'],
        ]);

        $this->assertCount(1, $result);
        $this->assertSame('2024-09-15T12:00:00Z', $result[0]['cve_published']);
        $this->assertSame('2.0.0', $result[0]['fixed_version']);
        $this->assertSame('Batch-only vuln should get fields from individual fetch', $result[0]['description']);
        $this->assertSame('low', $result[0]['severity']);
    }

    public function test_transient_cache_hit_skips_individual_fetch()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            ['id' => 'GHSA-cached-0001', 'modified' => '2024-03-01T00:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('get_transient')->alias(function ($key) {
            if ($key === 'cmss_osv_vuln_' . md5('GHSA-cached-0001')) {
                return [
                    'id'        => 'GHSA-cached-0001',
                    'published' => '2024-03-01T00:00:00Z',
                    'summary'   => 'Cached vulnerability',
                    'affected'  => [
                        [
                            'package' => ['name' => 'cached/pkg', 'ecosystem' => 'Packagist'],
                            'ranges'  => [
                                [
                                    'type'   => 'ECOSYSTEM',
                                    'events' => [
                                        ['introduced' => '0'],
                                        ['fixed'      => '1.5.0'],
                                    ],
                                ],
                            ],
                        ],
                    ],
                    'database_specific' => ['severity' => 'HIGH'],
                ];
            }
            return false;
        });
        $remote_get_called = false;
        Functions\when('wp_remote_get')->alias(function ($url) use (&$remote_get_called) {
            $remote_get_called = true;
            return new WP_Error('should_not_be_called', 'Cache hit should skip this');
        });

        $client = new CMSS_CVE_Client();
        $result = $client->fetch_patches([
            ['name' => 'cached/pkg', 'version' => '1.0.0', 'plugin' => 'cached/cached.php'],
        ]);

        $this->assertCount(1, $result);
        $this->assertSame('1.5.0', $result[0]['fixed_version']);
        $this->assertFalse($remote_get_called, 'wp_remote_get should not be called when transient cache hits');
    }

    public function test_multiple_vulns_per_package_all_fetched_individually()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            ['id' => 'GHSA-multi-aaa', 'modified' => '2024-01-01T00:00:00Z'],
                            ['id' => 'GHSA-multi-bbb', 'modified' => '2024-02-01T00:00:00Z'],
                            ['id' => 'GHSA-multi-ccc', 'modified' => '2024-03-01T00:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        $fetched_ids = [];
        Functions\when('wp_remote_get')->alias(function ($url) use (&$fetched_ids) {
            if (preg_match('#/v1/vulns/(GHSA-multi-\w+)#', $url, $m)) {
                $fetched_ids[] = $m[1];
                return [
                    'response' => ['code' => 200],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'        => $m[1],
                        'published' => '2024-01-15T00:00:00Z',
                        'summary'   => 'Vuln ' . $m[1],
                        'affected'  => [
                            [
                                'package' => ['name' => 'multi/pkg', 'ecosystem' => 'Packagist'],
                                'ranges'  => [
                                    [
                                        'type'   => 'ECOSYSTEM',
                                        'events' => [
                                            ['introduced' => '0'],
                                            ['fixed'      => '3.0.0'],
                                        ],
                                    ],
                                ],
                            ],
                        ],
                        'database_specific' => ['severity' => 'MEDIUM'],
                    ]),
                ];
            }
            return new WP_Error('not_found', 'Vuln not found');
        });

        $client = new CMSS_CVE_Client();
        $result = $client->fetch_patches([
            ['name' => 'multi/pkg', 'version' => '2.0.0', 'plugin' => 'multi/multi.php'],
        ]);

        $this->assertCount(3, $result);
        $this->assertCount(3, $fetched_ids);
        $this->assertContains('GHSA-multi-aaa', $fetched_ids);
        $this->assertContains('GHSA-multi-bbb', $fetched_ids);
        $this->assertContains('GHSA-multi-ccc', $fetched_ids);
    }

    public function test_individual_fetch_urls_are_correctly_constructed()
    {
        $captured_urls = [];
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            ['id' => 'GHSA-url-test-111', 'modified' => '2024-01-01T00:00:00Z'],
                            ['id' => 'GHSA-url-test-222', 'modified' => '2024-02-01T00:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('wp_remote_get')->alias(function ($url) use (&$captured_urls) {
            $captured_urls[] = $url;
            if (strpos($url, 'GHSA-url-test-') !== false) {
                return [
                    'response' => ['code' => 200],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'      => preg_replace('#.*/v1/vulns/#', '', $url),
                        'summary' => 'URL test vuln',
                        'database_specific' => ['severity' => 'HIGH'],
                    ]),
                ];
            }
            return new WP_Error('not_found', 'Vuln not found');
        });

        $client = new CMSS_CVE_Client();
        $client->fetch_patches([
            ['name' => 'url/pkg', 'version' => '1.0.0', 'plugin' => 'url/url.php'],
        ]);

        $this->assertCount(2, $captured_urls);
        foreach ($captured_urls as $url) {
            $this->assertStringStartsWith(CMSS_CVE_Client::OSV_VULN_URL, $url);
            $this->assertStringContainsString('GHSA-url-test-', $url);
        }
    }

    public function test_partial_fetch_failure_only_successful_vulns_returned()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => [],
            'body'     => json_encode([
                'results' => [
                    [
                        'vulns' => [
                            ['id' => 'GHSA-partial-ok', 'modified' => '2024-01-01T00:00:00Z'],
                            ['id' => 'GHSA-partial-fail', 'modified' => '2024-02-01T00:00:00Z'],
                            ['id' => 'GHSA-partial-ok2', 'modified' => '2024-03-01T00:00:00Z'],
                        ],
                    ],
                ],
            ]),
        ]);
        Functions\when('wp_remote_get')->alias(function ($url) {
            if (strpos($url, 'GHSA-partial-fail') !== false) {
                return new WP_Error('timeout', 'Connection timed out');
            }
            if (strpos($url, 'GHSA-partial-ok') !== false) {
                return [
                    'response' => ['code' => 200],
                    'headers'  => [],
                    'body'     => json_encode([
                        'id'      => preg_replace('#.*/v1/vulns/#', '', $url),
                        'summary' => 'Partial vuln',
                        'database_specific' => ['severity' => 'HIGH'],
                    ]),
                ];
            }
            return new WP_Error('not_found', 'Vuln not found');
        });

        $client = new CMSS_CVE_Client();
        $result = $client->fetch_patches([
            ['name' => 'partial/pkg', 'version' => '1.0.0', 'plugin' => 'partial/partial.php'],
        ]);

        $this->assertCount(2, $result);
        $cve_ids = array_column($result, 'cve_id');
        $this->assertContains('GHSA-partial-ok', $cve_ids);
        $this->assertContains('GHSA-partial-ok2', $cve_ids);
        $this->assertNotContains('GHSA-partial-fail', $cve_ids);
    }
}
