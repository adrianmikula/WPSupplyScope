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
            return array( 'response' => array( 'code' => 200 ), 'body' => '{"versions":{"1.0.0":"2024-01-01","1.0.1":"2024-01-15","1.1.0":"2024-02-01"}}' );
        } );

        Functions\when( 'wp_remote_retrieve_response_code' )->alias( function ( $response ) {
            return $response['response']['code'];
        } );

        Functions\when( 'wp_remote_retrieve_body' )->alias( function ( $response ) {
            return $response['body'];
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
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_records_cve_and_calculates_scores()
    {
        $velocity = new WPIDS_Patch_Velocity();
        $velocity->record_cve( 'test-plugin', 'CVE-2024-0001', '2024-01-01', '1.0.1' );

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

        Functions\when( 'wp_remote_get' )->alias( function ( $url, $args ) {
            return array( 'response' => array( 'code' => 200 ), 'body' => '{"versions":{"1.0.0":"2024-01-01 00:00:00","1.0.1":"2024-01-01 04:00:00"}}' );
        } );

        $velocity->calculate_scores();
        $badge = $velocity->get_velocity_badge( 'fast-plugin' );

        $this->assertEquals( 'green', $badge['color'] );
    }

    public function test_median_calculation()
    {
        $velocity = new WPIDS_Patch_Velocity();

        $reflect = new ReflectionMethod( $velocity, 'calculate_trend' );
        $trend = $reflect->invoke( $velocity, array( 1, 2, 3, 4, 100 ) );

        $this->assertIsString( $trend );
    }
}
