<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class CveClientIntegrationTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();

        Functions\when( 'is_wp_error' )->justReturn( false );

        Functions\when( 'wp_remote_retrieve_response_code' )->alias( function ( $response ) {
            return $response['response_code'] ?? 200;
        } );

        Functions\when( 'wp_remote_retrieve_body' )->alias( function ( $response ) {
            return $response['body'] ?? '';
        } );

        Functions\when( 'wp_json_encode' )->alias( 'json_encode' );

        Functions\when( 'wp_remote_post' )->alias( function ( $url, $args ) {
            $body = $args['body'] ?? '';
            $ch = curl_init( $url );
            curl_setopt_array( $ch, array(
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_POST           => true,
                CURLOPT_POSTFIELDS     => $body,
                CURLOPT_TIMEOUT        => $args['timeout'] ?? 30,
                CURLOPT_HTTPHEADER     => $args['headers'] ?? array(),
            ) );
            $raw = curl_exec( $ch );
            $code = curl_getinfo( $ch, CURLINFO_HTTP_CODE );
            curl_close( $ch );

            return array(
                'response_code' => $code,
                'body'          => $raw,
            );
        } );
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    /**
     * Integration test against real OSV.dev API.
     *
     * Run manually with:
     *   WPIDS_RUN_INTEGRATION_TESTS=1 vendor/bin/phpunit tests/CveClientIntegrationTest.php --filter=test_real_osv_api_returns_parsed_cves
     *
     * Skipped by default so it does not gate CI.
     */
    public function test_real_osv_api_returns_parsed_cves()
    {
        if ( ! getenv( 'WPIDS_RUN_INTEGRATION_TESTS' ) ) {
            $this->markTestSkipped( 'Set WPIDS_RUN_INTEGRATION_TESTS=1 to run OSV integration tests' );
        }

        if ( ! function_exists( 'curl_init' ) ) {
            $this->markTestSkipped( 'curl_init() not available; install PHP curl extension to run OSV integration tests' );
        }

        $client = new WPIDS_CVE_Client();

        $packages = [
            [
                'name'      => 'guzzlehttp/guzzle',
                'version'   => '6.5.5',
                'plugin'    => 'woocommerce/woocommerce.php',
                'ecosystem' => 'Packagist',
            ],
        ];

        $result = $client->fetch_patches( $packages );

        $this->assertIsArray( $result, 'OSV API should return an array of patches' );
        $this->assertNotEmpty( $result, 'Expected at least one vulnerability for guzzlehttp/guzzle@6.5.5 from OSV.dev' );

        $this->assertNotEmpty( $result[0]['cve_id'], 'Each patch should have a CVE ID' );

        $this->assertNotEmpty( $result[0]['cve_published'], 'Each patch should have cve_published populated from OSV' );
        $this->assertMatchesRegularExpression( '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', $result[0]['cve_published'] );

        $this->assertNotEmpty( $result[0]['fixed_version'], 'Each patch should have fixed_version populated when OSV provides a fixed event' );

        $this->assertNotEmpty( $result[0]['library'], 'library should be populated from package name' );
        $this->assertSame( 'guzzlehttp/guzzle', $result[0]['library'] );

        $this->assertNotEmpty( $result[0]['plugin'], 'plugin should be preserved from input package' );
        $this->assertSame( 'woocommerce/woocommerce.php', $result[0]['plugin'] );

        $this->assertNotEmpty( $result[0]['description'], 'description should come from vuln summary or details' );
        $this->assertNotEmpty( $result[0]['severity'], 'severity should be mapped from database_specific.severity' );
        $this->assertContains( $result[0]['severity'], [ 'critical', 'high', 'medium', 'low' ] );

        $this->assertSame( 'osv', $result[0]['source'] );
    }
}
