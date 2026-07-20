<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class PatchVelocityTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        Functions\when( 'get_option' )->alias( function ( $key, $default = false ) {
            static $store = array();
            if ( func_num_args() === 1 ) {
                return isset( $store[ $key ] ) ? $store[ $key ] : $default;
            }
            return $default;
        } );

        Functions\when( 'update_option' )->alias( function ( $key, $value ) {
            static $store = array();
            $store[ $key ] = $value;
        } );

        Functions\when( 'get_transient' )->alias( function ( $key ) {
            return false;
        } );

        Functions\when( 'set_transient' )->alias( function ( $key, $value, $ttl ) {
        } );

        Functions\when( 'wp_remote_get' )->alias( function ( $url, $args ) {
            if ( strpos( $url, 'services.nvd.nist.gov' ) !== false ) {
                return array(
                    'response' => array( 'code' => 200 ),
                    'body' => json_encode( array(
                        'vulnerabilities' => array(
                            array(
                                'cve' => array(
                                    'id'          => 'CVE-2024-1234',
                                    'published'   => '2024-06-01T00:00:00Z',
                                    'descriptions' => array(
                                        array(
                                            'lang' => 'en',
                                            'value' => 'The test-plugin before 1.2.0 for WordPress has a vulnerability.',
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ) ),
                );
            }

            if ( strpos( $url, 'api.wordpress.org/plugins/info' ) !== false ) {
                return array(
                    'response' => array( 'code' => 200 ),
                    'body' => json_encode( array(
                        'versions' => array(
                            '1.0.0'  => '2024-01-01T00:00:00Z',
                            '1.0.1'  => '2024-01-15T00:00:00Z',
                            '1.1.0'  => '2024-02-01T00:00:00Z',
                            '1.2.0'  => '2024-06-10T00:00:00Z',
                        ),
                    ) ),
                );
            }

            return array( 'response' => array( 'code' => 200 ), 'body' => '{"versions":{}}' );
        } );

        Functions\when( 'wp_remote_retrieve_response_code' )->alias( function ( $response ) {
            return $response['response']['code'];
        } );

        Functions\when( 'wp_remote_retrieve_body' )->alias( function ( $response ) {
            return $response['body'];
        } );

        Functions\when( 'wp_remote_retrieve_header' )->alias( function ( $response, $header ) {
            return $response['headers'][ $header ] ?? null;
        } );

        Functions\when( 'wp_remote_head' )->alias( function ( $url, $args ) {
            if ( strpos( $url, 'downloads.wordpress.org' ) !== false ) {
                if ( strpos( $url, 'test-plugin.1.2.0.zip' ) !== false ) {
                    return array(
                        'response' => array( 'code' => 200 ),
                        'headers'  => array( 'last-modified' => 'Mon, 10 Jun 2024 12:00:00 GMT' ),
                    );
                }
                return array( 'response' => array( 'code' => 404 ) );
            }
            return array( 'response' => array( 'code' => 200 ) );
        } );

        Functions\when( 'is_wp_error' )->alias( function ( $thing ) {
            return $thing instanceof WP_Error;
        } );

        Functions\when( 'apply_filters' )->alias( function ( $tag, $value ) {
            return $value;
        } );

        Functions\when( '__' )->alias( function ( $text ) {
            return $text;
        } );

        Functions\when( 'get_plugins' )->justReturn( array(
            'test-plugin/test-plugin.php' => array( 'Name' => 'Test Plugin' ),
        ) );
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_records_cve_and_calculates_scores()
    {
        $velocity = new CMSS_Patch_Velocity();
        $velocity->record_cve( 'test-plugin', 'CVE-2024-0001', '2024-06-01T00:00:00Z', '1.2.0' );

        $scores = $velocity->calculate_scores();

        $this->assertNotEmpty( $scores );
        $this->assertArrayHasKey( 'test-plugin', $scores );
    }

    public function test_returns_gray_badge_when_no_data()
    {
        $velocity = new CMSS_Patch_Velocity();
        $badge = $velocity->get_velocity_badge( 'unknown-plugin' );

        $this->assertEquals( 'gray', $badge['color'] );
    }

    public function test_trend_calculation_improving()
    {
        $velocity = new CMSS_Patch_Velocity();
        $trend = $velocity->calculate_trend( array( 100, 50, 20 ) );

        $this->assertEquals( 'improving', $trend );
    }

    public function test_trend_calculation_worsening()
    {
        $velocity = new CMSS_Patch_Velocity();
        $trend = $velocity->calculate_trend( array( 10, 50, 100 ) );

        $this->assertEquals( 'worsening', $trend );
    }

    public function test_trend_calculation_stable()
    {
        $velocity = new CMSS_Patch_Velocity();
        $trend = $velocity->calculate_trend( array( 50, 50, 50 ) );

        $this->assertEquals( 'stable', $trend );
    }

    public function test_trend_less_than_3_is_stable()
    {
        $velocity = new CMSS_Patch_Velocity();
        $trend = $velocity->calculate_trend( array( 10, 50 ) );

        $this->assertEquals( 'stable', $trend );
    }

    public function test_get_velocity_badge_green()
    {
        $velocity = new CMSS_Patch_Velocity();
        $velocity->record_cve( 'fast-plugin', 'CVE-2024-0001', '2024-01-01 00:00:00', '1.0.1' );

        Functions\when( 'wp_remote_head' )->alias( function ( $url, $args ) {
            if ( strpos( $url, 'fast-plugin.1.0.1.zip' ) !== false ) {
                return array(
                    'response' => array( 'code' => 200 ),
                    'headers'  => array( 'last-modified' => 'Mon, 01 Jan 2024 04:00:00 GMT' ),
                );
            }
            return array(
                'response' => array( 'code' => 404 ),
            );
        } );

        $velocity->calculate_scores();
        $badge = $velocity->get_velocity_badge( 'fast-plugin' );

        $this->assertEquals( 'green', $badge['color'] );
    }

    public function test_download_header_timestamp_returns_timestamp()
    {
        $velocity = new CMSS_Patch_Velocity();

        Functions\when( 'wp_remote_head' )->alias( function ( $url, $args ) {
            $this->assertStringContainsString( 'fast-plugin.1.2.0.zip', $url );
            return array(
                'response' => array( 'code' => 200 ),
                'headers'  => array( 'last-modified' => '2024-01-01 04:00:00 GMT' ),
            );
        } );

        $ts = $this->call_private_method( $velocity, 'try_download_header_timestamp', array( 'fast-plugin', '1.2.0' ) );

        $this->assertSame( strtotime( '2024-01-01 04:00:00 GMT' ), $ts );
    }

    public function test_download_header_timestamp_returns_null_on_404()
    {
        $velocity = new CMSS_Patch_Velocity();

        Functions\when( 'wp_remote_head' )->alias( function ( $url, $args ) {
            return array( 'response' => array( 'code' => 404 ) );
        } );

        $ts = $this->call_private_method( $velocity, 'try_download_header_timestamp', array( 'fast-plugin', '9.9.9' ) );

        $this->assertNull( $ts );
    }

    public function test_populate_from_plugin_slugs_fetches_and_records_cves()
    {
        $velocity = new CMSS_Patch_Velocity();

        Functions\when( 'wp_remote_get' )->alias( function ( $url, $args ) {
            if ( strpos( $url, 'services.nvd.nist.gov' ) !== false ) {
                return array(
                    'response' => array( 'code' => 200 ),
                    'body' => json_encode( array(
                        'vulnerabilities' => array(
                            array(
                                'cve' => array(
                                    'id'          => 'CVE-2024-1234',
                                    'published'   => '2024-06-01T00:00:00Z',
                                    'descriptions' => array(
                                        array(
                                            'lang' => 'en',
                                            'value' => 'The test-plugin before 1.2.0 for WordPress has a vulnerability.',
                                        ),
                                    ),
                                ),
                            ),
                        ),
                    ) ),
                );
            }

            if ( strpos( $url, 'api.wordpress.org/plugins/info' ) !== false ) {
                return array(
                    'response' => array( 'code' => 200 ),
                    'body' => json_encode( array(
                        'versions' => array(
                            '1.0.0' => '2024-01-01T00:00:00Z',
                            '1.0.1' => '2024-01-15T00:00:00Z',
                            '1.1.0' => '2024-02-01T00:00:00Z',
                            '1.2.0' => '2024-06-10T00:00:00Z',
                        ),
                    ) ),
                );
            }

            return array( 'response' => array( 'code' => 200 ), 'body' => '{"versions":{}}' );
        } );

        $velocity->populate_from_plugin_slugs( array( 'test-plugin' ) );
        $velocity->calculate_scores();

        $scores = $velocity->get_scores();
        $this->assertArrayHasKey( 'test-plugin', $scores );
        $this->assertEquals( 1, $scores['test-plugin']['cves_analyzed'] );
    }

    public function test_populate_from_plugin_slugs_skips_empty_slugs()
    {
        $velocity = new CMSS_Patch_Velocity();

        $velocity->populate_from_plugin_slugs( array( '', '   ', 'valid-plugin' ) );

        $this->assertEmpty( $velocity->get_scores() );
    }

    public function test_populate_from_plugin_slugs_handles_api_error()
    {
        $velocity = new CMSS_Patch_Velocity();

        Functions\when( 'wp_remote_get' )->alias( function ( $url, $args ) {
            return new WP_Error( 'api_error', 'Connection failed' );
        } );

        $velocity->populate_from_plugin_slugs( array( 'test-plugin' ) );

        $this->assertEmpty( $velocity->get_scores() );
    }

    public function test_populate_from_plugin_slugs_merges_nvd_and_wpv()
    {
        $velocity = new CMSS_Patch_Velocity();

        Functions\when( 'get_transient' )->justReturn( false );
        Functions\when( 'set_transient' )->justReturn( true );
        Functions\when( 'get_plugins' )->justReturn( array(
            'good-plugin/good-plugin.php' => array( 'Name' => 'Good Plugin' ),
        ) );

        $nvd = array(
            array(
                'cve_id'         => 'CVE-2024-NVD01',
                'published_date' => '2024-01-15T00:00:00Z',
                'fixed_version'  => '1.5.0',
                'plugin_file'    => 'good-plugin/good-plugin.php',
            ),
            array(
                'cve_id'         => 'CVE-2024-NVD02',
                'published_date' => '2024-02-01T00:00:00Z',
                'fixed_version'  => '2.0.0',
                'plugin_file'    => 'good-plugin/good-plugin.php',
            ),
        );

        $wpv = array(
            array(
                'cve_id'           => 'CVE-2024-NVD01',
                'published_date'   => '',
                'fixed_version'    => '1.5.0',
                'version_affected' => '< 1.5.0',
                'title'            => 'Good Plugin < 1.5.0 - XSS',
                'source_links'     => array(),
            ),
            array(
                'cve_id'           => '',
                'published_date'   => '',
                'fixed_version'    => '9.0.0',
                'version_affected' => '< 9.0.0',
                'title'            => 'Good Plugin < 9.0.0 - RCE',
                'source_links'     => array(),
            ),
        );

        $merged = $this->call_private_method( $velocity, 'merge_cve_sources', array( $nvd, $wpv, 'good-plugin' ) );

        $this->assertCount( 3, $merged );

        $cve_ids = array_column( $merged, 'cve_id' );
        $this->assertContains( 'CVE-2024-NVD01', $cve_ids );
        $this->assertContains( 'CVE-2024-NVD02', $cve_ids );
        $this->assertContains( '', $cve_ids );

        $row1 = $merged[0];
        $this->assertEquals( '2024-01-15T00:00:00Z', $row1['published_date'] );
        $this->assertEquals( '1.5.0', $row1['fixed_version'] );
    }

    public function test_wpvulnerability_query_returns_results()
    {
        $velocity = new CMSS_Patch_Velocity();

        Functions\when( 'get_transient' )->justReturn( false );
        Functions\when( 'set_transient' )->justReturn( true );

        Functions\when( 'wp_remote_get' )->alias( function ( $url, $args ) {
            if ( strpos( $url, 'wpvulnerability.net' ) !== false ) {
                return array(
                    'response' => array( 'code' => 200 ),
                    'body'     => json_encode( array(
                        'error' => 0,
                        'data'  => array(
                            array(
                                'title'            => 'Test Plugin < 1.2.0 - XSS',
                                'slug'             => 'test-plugin',
                                'version_affected'=> '< 1.2.0',
                                'fixed_in'         => '1.2.0',
                                'source'           => array(
                                    array( 'name' => 'NVD', 'link' => 'https://nvd.nist.gov/vuln/detail/CVE-2024-5678' ),
                                ),
                            ),
                        ),
                    ) ),
                );
            }
            return array( 'response' => array( 'code' => 200 ), 'body' => '{"versions":{}}' );
        } );

        $results = $this->call_private_method( $velocity, 'query_wpvulnerability_for_plugin', array( 'test-plugin' ) );

        $this->assertNotEmpty( $results );
        $this->assertEquals( '1.2.0', $results[0]['fixed_version'] );
        $this->assertEquals( 'CVE-2024-5678', $results[0]['cve_id'] );
    }

    public function test_wpvulnerability_query_returns_cached_results()
    {
        $velocity = new CMSS_Patch_Velocity();

        Functions\when( 'get_transient' )->alias( function ( $key ) {
            return array( array( 'fixed_version' => '1.0.0', 'cve_id' => 'CVE-2024-0001' ) );
        } );
        Functions\when( 'set_transient' )->justReturn( true );

        $results = $this->call_private_method( $velocity, 'query_wpvulnerability_for_plugin', array( 'cached-plugin' ) );

        $this->assertCount( 1, $results );
        $this->assertEquals( '1.0.0', $results[0]['fixed_version'] );
    }

    public function test_merge_cve_sources_prefers_nvd_published_date()
    {
        $velocity = new CMSS_Patch_Velocity();

        $nvd = array(
            array(
                'cve_id'         => 'CVE-2024-1111',
                'published_date' => '2024-01-01T00:00:00Z',
                'fixed_version'  => '1.5.0',
                'plugin_file'    => 'test-plugin/test-plugin.php',
            ),
        );

        $wpv = array(
            array(
                'cve_id'           => 'CVE-2024-1111',
                'published_date'   => '',
                'fixed_version'    => '1.5.0',
                'version_affected' => '< 1.5.0',
                'title'            => 'Test Plugin < 1.5.0 - SQLi',
                'source_links'     => array(),
            ),
        );

        $result = $this->call_private_method( $velocity, 'merge_cve_sources', array( $nvd, $wpv, 'test-plugin' ) );

        $this->assertCount( 1, $result );
        $this->assertEquals( '2024-01-01T00:00:00Z', $result[0]['published_date'] );
        $this->assertEquals( '1.5.0', $result[0]['fixed_version'] );
    }

    public function test_merge_cve_sources_inherits_nvd_when_wpv_has_fixed_version_only()
    {
        $velocity = new CMSS_Patch_Velocity();

        $nvd = array(
            array(
                'cve_id'         => 'CVE-2024-2222',
                'published_date' => '2024-06-01T00:00:00Z',
                'fixed_version'  => '2.0.0',
                'plugin_file'    => 'test-plugin/test-plugin.php',
            ),
        );

        $wpv = array(
            array(
                'cve_id'           => '',
                'published_date'   => '',
                'fixed_version'    => '2.0.0',
                'version_affected' => '< 2.0.0',
                'title'            => 'Test Plugin < 2.0.0 - XSS',
                'source_links'     => array(),
            ),
        );

        $result = $this->call_private_method( $velocity, 'merge_cve_sources', array( $nvd, $wpv, 'test-plugin' ) );

        $this->assertCount( 1, $result );
        $this->assertEquals( 'CVE-2024-2222', $result[0]['cve_id'] );
        $this->assertEquals( '2024-06-01T00:00:00Z', $result[0]['published_date'] );
        $this->assertEquals( '2.0.0', $result[0]['fixed_version'] );
    }

    public function test_merge_cve_sources_deduplicates()
    {
        $velocity = new CMSS_Patch_Velocity();

        $nvd = array(
            array(
                'cve_id'         => 'CVE-2024-3333',
                'published_date' => '2024-03-01T00:00:00Z',
                'fixed_version'  => '1.0.0',
                'plugin_file'    => 'test-plugin/test-plugin.php',
            ),
        );

        $wpv = array(
            array(
                'cve_id'           => 'CVE-2024-3333',
                'published_date'   => '',
                'fixed_version'    => '1.0.0',
                'version_affected' => '< 1.0.0',
                'title'            => 'Test Plugin < 1.0.0 - XSS',
                'source_links'     => array(),
            ),
        );

        $result = $this->call_private_method( $velocity, 'merge_cve_sources', array( $nvd, $wpv, 'test-plugin' ) );

        $this->assertCount( 1, $result );
    }

    public function test_merge_cve_sources_keeps_unmatched_wpv_entries()
    {
        $velocity = new CMSS_Patch_Velocity();

        $nvd = array(
            array(
                'cve_id'         => 'CVE-2024-4444',
                'published_date' => '2024-04-01T00:00:00Z',
                'fixed_version'  => '3.0.0',
                'plugin_file'    => 'test-plugin/test-plugin.php',
            ),
        );

        $wpv = array(
            array(
                'cve_id'           => 'CVE-2024-5555',
                'published_date'   => '',
                'fixed_version'    => '9.0.0',
                'version_affected' => '< 9.0.0',
                'title'            => 'Test Plugin < 9.0.0 - RCE',
                'source_links'     => array(),
            ),
        );

        $result = $this->call_private_method( $velocity, 'merge_cve_sources', array( $nvd, $wpv, 'test-plugin' ) );

        $this->assertCount( 2, $result );

        $cve_ids = array_column( $result, 'cve_id' );
        $this->assertContains( 'CVE-2024-4444', $cve_ids );
        $this->assertContains( 'CVE-2024-5555', $cve_ids );
    }

    private function call_private_method( $object, $method, array $args )
    {
        $reflect = new ReflectionMethod( $object, $method );
        $reflect->setAccessible( true );
        return $reflect->invokeArgs( $object, $args );
    }
}
