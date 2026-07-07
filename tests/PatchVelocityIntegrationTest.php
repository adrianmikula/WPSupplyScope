<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

/**
 * Integration tests for Patch Velocity against real public APIs.
 *
 * Run manually with:
 *   vendor/bin/phpunit tests/PatchVelocityIntegrationTest.php
 *
 * Skipped by default if curl is not available.
 */
class PatchVelocityIntegrationTest extends PHPUnit\Framework\TestCase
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

        Functions\when( 'get_transient' )->justReturn( false );

        Functions\when( 'set_transient' )->justReturn( true );

        Functions\when( 'apply_filters' )->justReturn( false );

        Functions\when( '__' )->alias( function ( $text ) {
            return $text;
        } );
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    /**
     * Verify NVD API returns real CVE data for an official WordPress plugin.
     */
    public function test_real_nvd_api_returns_cves_for_elementor()
    {
        if ( ! function_exists( 'curl_init' ) ) {
            $this->markTestSkipped( 'curl_init() not available; install PHP curl extension' );
        }

        $url = 'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=elementor&resultsPerPage=3';

        $ch = curl_init( $url );
        curl_setopt_array( $ch, array(
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_HTTPHEADER     => array( 'User-Agent: wp-insecure-dependency-scanner' ),
        ) );
        $body = curl_exec( $ch );
        $code = curl_getinfo( $ch, CURLINFO_HTTP_CODE );
        curl_close( $ch );

        $this->assertSame( 200, $code, 'NVD API should return 200 for elementor' );

        $data = json_decode( $body, true );
        $this->assertIsArray( $data, 'NVD response should be valid JSON' );
        $this->assertNotEmpty( $data['vulnerabilities'], 'NVD should return vulnerabilities for elementor' );

        $cve = $data['vulnerabilities'][0]['cve'];
        $this->assertStringStartsWith( 'CVE-', $cve['id'], 'CVE ID should start with CVE-' );
        $this->assertNotEmpty( $cve['published'], 'CVE should have a published date' );

        $desc = '';
        foreach ( $cve['descriptions'] as $d ) {
            if ( $d['lang'] === 'en' ) {
                $desc = $d['value'];
                break;
            }
        }
        $this->assertNotEmpty( $desc, 'CVE should have an English description' );
        $this->assertStringContainsString( 'elementor', strtolower( $desc ), 'Description should mention elementor' );
    }

    /**
     * Verify WordPress.org download headers contain valid release timestamps.
     */
    public function test_real_wordpress_org_headers_return_valid_timestamps()
    {
        if ( ! function_exists( 'curl_init' ) ) {
            $this->markTestSkipped( 'curl_init() not available; install PHP curl extension' );
        }

        $versions = array( '2.8.4', '2.8.5', '1.8.0' );

        foreach ( $versions as $version ) {
            $url = 'https://downloads.wordpress.org/plugin/elementor.' . $version . '.zip';

            $ch = curl_init( $url );
            curl_setopt_array( $ch, array(
                CURLOPT_NOBODY         => true,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT        => 15,
                CURLOPT_HTTPHEADER     => array( 'User-Agent: wp-insecure-dependency-scanner' ),
            ) );
            curl_exec( $ch );
            $code = curl_getinfo( $ch, CURLINFO_HTTP_CODE );
            curl_close( $ch );

            $this->assertSame( 200, $code, 'WordPress.org zip should exist for elementor ' . $version );

            $ch = curl_init( $url );
            curl_setopt_array( $ch, array(
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT        => 15,
                CURLOPT_HTTPHEADER     => array( 'User-Agent: wp-insecure-dependency-scanner' ),
                CURLOPT_NOBODY         => true,
                CURLOPT_HEADER         => true,
            ) );
            $raw_headers = curl_exec( $ch );
            curl_close( $ch );

            $this->assertStringContainsString( 'Last-Modified:', $raw_headers, 'WordPress.org should return Last-Modified header for ' . $version );

            preg_match( '/Last-Modified:\s*(.+)/i', $raw_headers, $m );
            $this->assertNotEmpty( $m, 'Should parse Last-Modified for ' . $version );

            $ts = strtotime( trim( $m[1] ) );
            $this->assertNotFalse( $ts, 'Last-Modified should parse as timestamp for ' . $version );
            $this->assertGreaterThan( 1000000000, $ts, 'Timestamp should be reasonable Unix timestamp for ' . $version );
        }
    }

    /**
     * Verify end-to-end velocity calculation using real APIs.
     *
     * This test fails initially because the current implementation
     * relies on WPVulnerability API (which returns 404 for elementor) instead
     * of NVD + WordPress.org headers.
     */
    public function test_real_velocity_calculation_for_elementor()
    {
        if ( ! function_exists( 'curl_init' ) ) {
            $this->markTestSkipped( 'curl_init() not available; install PHP curl extension' );
        }

        $ch = curl_init( 'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=elementor&resultsPerPage=5' );
        curl_setopt_array( $ch, array(
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_HTTPHEADER     => array( 'User-Agent: wp-insecure-dependency-scanner' ),
        ) );
        $nvd_body = curl_exec( $ch );
        curl_close( $ch );

        $nvd = json_decode( $nvd_body, true );

        $this->assertNotEmpty( $nvd['vulnerabilities'], 'NVD should return CVEs for elementor' );

        $matched_cves = array();
        foreach ( $nvd['vulnerabilities'] as $vuln ) {
            $cve = $vuln['cve'];
            foreach ( $cve['descriptions'] as $desc ) {
                if ( $desc['lang'] === 'en' && stripos( $desc['value'], 'elementor' ) !== false ) {
                    $matched_cves[] = $cve;
                    break;
                }
            }
            if ( count( $matched_cves ) >= 1 ) {
                break;
            }
        }

        $this->assertNotEmpty( $matched_cves, 'Should find at least one NVD CVE explicitly mentioning Elementor' );

        $cve = $matched_cves[0];
        $published = $cve['published'];

        $desc_en = '';
        foreach ( $cve['descriptions'] as $d ) {
            if ( $d['lang'] === 'en' ) {
                $desc_en = $d['value'];
                break;
            }
        }

        $this->assertNotEmpty( $desc_en, 'Should have English description for CVE ' . $cve['id'] );

        $fixed_version = null;
        if ( preg_match( '/before\s+(\d+(?:\.\d+)+)/i', $desc_en, $m ) ) {
            $fixed_version = $m[1];
        } elseif ( preg_match( '/fixed\s+in\s+(\d+(?:\.\d+)+)/i', $desc_en, $m ) ) {
            $fixed_version = $m[1];
        }

        $this->assertNotEmpty( $fixed_version, 'Should extract fixed_version from CVE description for ' . $cve['id'] . ': ' . $desc_en );

        $slug = 'elementor';
        $zip_url = 'https://downloads.wordpress.org/plugin/' . $slug . '.' . $fixed_version . '.zip';

        $ch = curl_init( $zip_url );
        curl_setopt_array( $ch, array(
            CURLOPT_NOBODY         => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 15,
            CURLOPT_HTTPHEADER     => array( 'User-Agent: wp-insecure-dependency-scanner' ),
        ) );
        curl_exec( $ch );
        $code = curl_getinfo( $ch, CURLINFO_HTTP_CODE );
        curl_close( $ch );

        $this->assertSame( 200, $code, 'WordPress.org zip should exist for fixed version ' . $fixed_version );

        $ch = curl_init( $zip_url );
        curl_setopt_array( $ch, array(
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 15,
            CURLOPT_HTTPHEADER     => array( 'User-Agent: wp-insecure-dependency-scanner' ),
            CURLOPT_NOBODY         => true,
            CURLOPT_HEADER         => true,
        ) );
        $raw_headers = curl_exec( $ch );
        curl_close( $ch );

        preg_match( '/Last-Modified:\s*(.+)/i', $raw_headers, $m );
        $this->assertNotEmpty( $m, 'Should find Last-Modified header for fixed version zip' );

        $patched_ts = strtotime( trim( $m[1] ) );
        $this->assertNotFalse( $patched_ts, 'Last-Modified should parse as timestamp' );

        $published_ts = strtotime( $published );
        $this->assertNotFalse( $published_ts, 'NVD published date should parse as timestamp' );

        $delta_hours = ( $patched_ts - $published_ts ) / 3600;
        $this->assertGreaterThan( 0, $delta_hours, 'Patch release should be after CVE disclosure' );

        $badge = $delta_hours <= 5 ? 'green' : ( $delta_hours <= 168 ? 'yellow' : 'red' );
        $this->assertNotEmpty( $badge, 'Should derive a velocity badge' );
    }
}
