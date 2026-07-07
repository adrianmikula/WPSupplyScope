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
        $velocity = new WPIDS_Patch_Velocity();
        $velocity->record_cve( 'test-plugin', 'CVE-2024-0001', '2024-06-01T00:00:00Z', '1.2.0' );

        $scores = $velocity->calculate_scores();

        $this->assertNotEmpty( $scores );
        $this->assertArrayHasKey( 'test-plugin', $scores );
    }

    public function test_returns_gray_badge_when_no_data()
    {
        $velocity = new WPIDS_Patch_Velocity();
        $badge = $velocity->get_velocity_badge( 'unknown-plugin' );

        $this->assertEquals( 'gray', $badge['color'] );
    }

    public function test_trend_calculation_improving()
    {
        $velocity = new WPIDS_Patch_Velocity();
        $trend = $velocity->calculate_trend( array( 100, 50, 20 ) );

        $this->assertEquals( 'improving', $trend );
    }

    public function test_trend_calculation_worsening()
    {
        $velocity = new WPIDS_Patch_Velocity();
        $trend = $velocity->calculate_trend( array( 10, 50, 100 ) );

        $this->assertEquals( 'worsening', $trend );
    }

    public function test_trend_calculation_stable()
    {
        $velocity = new WPIDS_Patch_Velocity();
        $trend = $velocity->calculate_trend( array( 50, 50, 50 ) );

        $this->assertEquals( 'stable', $trend );
    }

    public function test_trend_less_than_3_is_stable()
    {
        $velocity = new WPIDS_Patch_Velocity();
        $trend = $velocity->calculate_trend( array( 10, 50 ) );

        $this->assertEquals( 'stable', $trend );
    }

    public function test_get_velocity_badge_green()
    {
        $velocity = new WPIDS_Patch_Velocity();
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
        $velocity = new WPIDS_Patch_Velocity();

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
        $velocity = new WPIDS_Patch_Velocity();

        Functions\when( 'wp_remote_head' )->alias( function ( $url, $args ) {
            return array( 'response' => array( 'code' => 404 ) );
        } );

        $ts = $this->call_private_method( $velocity, 'try_download_header_timestamp', array( 'fast-plugin', '9.9.9' ) );

        $this->assertNull( $ts );
    }

    public function test_populate_from_plugin_slugs_fetches_and_records_cves()
    {
        $velocity = new WPIDS_Patch_Velocity();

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
        $velocity = new WPIDS_Patch_Velocity();

        $velocity->populate_from_plugin_slugs( array( '', '   ', 'valid-plugin' ) );

        $this->assertEmpty( $velocity->get_scores() );
    }

    public function test_populate_from_plugin_slugs_handles_api_error()
    {
        $velocity = new WPIDS_Patch_Velocity();

        Functions\when( 'wp_remote_get' )->alias( function ( $url, $args ) {
            return new WP_Error( 'api_error', 'Connection failed' );
        } );

        $velocity->populate_from_plugin_slugs( array( 'test-plugin' ) );

        $this->assertEmpty( $velocity->get_scores() );
    }

    public function test_median_calculation()
    {
        $velocity = new WPIDS_Patch_Velocity();

        $reflect = new ReflectionMethod( $velocity, 'calculate_trend' );
        $trend = $reflect->invoke( $velocity, array( 1, 2, 3, 4, 100 ) );

        $this->assertIsString( $trend );
    }

    public function test_find_version_after_date_returns_earliest_matching_version()
    {
        $velocity = new WPIDS_Patch_Velocity();

        $versions = array(
            '1.0.0' => strtotime( '2024-01-01' ),
            '1.1.0' => strtotime( '2024-06-15' ),
            '1.2.0' => strtotime( '2024-07-01' ),
        );

        $result = $this->call_private_method( $velocity, 'find_version_after_date', array( $versions, '2024-06-01' ) );

        $this->assertSame( '1.1.0', $result );
    }

    public function test_find_version_after_date_returns_null_when_no_match()
    {
        $velocity = new WPIDS_Patch_Velocity();

        $versions = array(
            '1.0.0' => strtotime( '2024-01-01' ),
            '1.1.0' => strtotime( '2024-06-15' ),
        );

        $result = $this->call_private_method( $velocity, 'find_version_after_date', array( $versions, '2025-01-01' ) );

        $this->assertNull( $result );
    }

    private function call_private_method( $object, $method, array $args )
    {
        $reflect = new ReflectionMethod( $object, $method );
        $reflect->setAccessible( true );
        return $reflect->invokeArgs( $object, $args );
    }
}
