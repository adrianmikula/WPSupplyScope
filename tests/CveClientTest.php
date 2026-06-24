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
        Functions\when('get_bloginfo')->justReturn('6.7');

        $client = new WPIDS_CVE_Client();
        $result = $client->fetch_patches([]);

        $this->assertIsArray($result);
        $this->assertCount(0, $result);
    }

    private function mock_http_call( $body_data, $signature = 'test-sig' ) {
        Functions\when('get_bloginfo')->justReturn('6.7');
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'headers'  => ['x-signature-ed25519' => $signature],
            'body'     => json_encode($body_data),
        ]);
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_headers')->justReturn([
            'x-signature-ed25519' => $signature,
        ]);
        Functions\when('wp_remote_retrieve_body')->alias(function ($r) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });
    }

    public function test_fetch_patches_returns_patches_on_success()
    {
        $expected_patches = [
            [
                'patch_id' => 'guzzle-CVE-2024-0001',
                'cve_id'   => 'CVE-2024-0001',
                'library'  => 'guzzlehttp/guzzle',
                'files'    => [
                    [
                        'path'    => 'vendor/guzzlehttp/guzzle/src/Client.php',
                        'type'    => 'replace',
                        'content' => base64_encode('patched file content'),
                    ],
                ],
            ],
        ];

        $this->mock_http_call(['patches' => $expected_patches]);
        Functions\when('wpids_verify_response')->justReturn(true);

        $client = new WPIDS_CVE_Client();
        $packages = [
            ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.2.0', 'plugin' => 'woocommerce/woocommerce.php'],
        ];
        $result = $client->fetch_patches($packages);

        $this->assertIsArray($result);
        $this->assertCount(1, $result);
        $this->assertEquals('guzzle-CVE-2024-0001', $result[0]['patch_id']);
    }

    public function test_fetch_patches_returns_error_on_wp_error()
    {
        Functions\when('get_bloginfo')->justReturn('6.7');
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

    public function test_fetch_patches_returns_error_on_bad_signature()
    {
        $this->mock_http_call(['patches' => []], '');
        Functions\when('wpids_verify_response')->justReturn(new WP_Error('bad_sig', 'Signature verification failed'));

        $client = new WPIDS_CVE_Client();
        $packages = [
            ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.2.0', 'plugin' => 'woocommerce/woocommerce.php'],
        ];
        $result = $client->fetch_patches($packages);

        $this->assertInstanceOf(WP_Error::class, $result);
    }

    public function test_fetch_patches_returns_empty_array_when_no_patches_key()
    {
        $this->mock_http_call(['not_patches' => []]);
        Functions\when('wpids_verify_response')->justReturn(true);

        $client = new WPIDS_CVE_Client();
        $packages = [
            ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.2.0', 'plugin' => 'woocommerce/woocommerce.php'],
        ];
        $result = $client->fetch_patches($packages);

        $this->assertIsArray($result);
        $this->assertCount(0, $result);
    }

    public function test_fetch_patches_returns_error_when_api_url_undefined()
    {
        $client = new WPIDS_CVE_Client();
        $property = new ReflectionProperty(WPIDS_CVE_Client::class, 'api_url');
        $property->setAccessible(true);
        $property->setValue($client, null);

        $result = $client->fetch_patches([
            ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.2.0', 'plugin' => 'woocommerce/woocommerce.php'],
        ]);

        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertSame('api_not_configured', $result->get_error_code());
        $this->assertStringContainsString('not defined', $result->get_error_message());
    }

    public function test_request_body_contains_expected_fields()
    {
        $captured_body = null;
        $captured_headers = null;

        Functions\when('get_bloginfo')->justReturn('6.7');
        Functions\when('wp_remote_post')->alias(function ($url, $args) use (&$captured_body, &$captured_headers) {
            $captured_body = json_decode($args['body'], true);
            $captured_headers = $args['headers'];
            return [
                'response' => ['code' => 200],
                'headers'  => ['x-signature-ed25519' => 'test-sig'],
                'body'     => json_encode(['patches' => []]),
            ];
        });
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_headers')->justReturn([
            'x-signature-ed25519' => 'test-sig',
        ]);
        Functions\when('wp_remote_retrieve_body')->alias(function ($r) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });
        Functions\when('wpids_verify_response')->justReturn(true);

        $client = new WPIDS_CVE_Client();
        $packages = [
            ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.2.0', 'plugin' => 'woocommerce/woocommerce.php'],
        ];
        $client->fetch_patches($packages);

        $this->assertNotNull($captured_body);
        $this->assertEquals('6.7', $captured_body['wp_version']);
        $this->assertEquals(PHP_VERSION, $captured_body['php_version']);
        $this->assertCount(1, $captured_body['packages']);
        $this->assertEquals('guzzlehttp/guzzle', $captured_body['packages'][0]['name']);
        $this->assertArrayNotHasKey('site_url', $captured_body);
        $this->assertArrayNotHasKey('admin_email', $captured_body);
    }

    public function test_fetch_patches_uses_generic_user_agent()
    {
        $captured_headers = null;

        Functions\when('get_bloginfo')->justReturn('6.7');
        Functions\when('wp_remote_post')->alias(function ($url, $args) use (&$captured_headers) {
            $captured_headers = $args['headers'];
            return [
                'response' => ['code' => 200],
                'headers'  => ['x-signature-ed25519' => 'test-sig'],
                'body'     => json_encode(['patches' => []]),
            ];
        });
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_headers')->justReturn([
            'x-signature-ed25519' => 'test-sig',
        ]);
        Functions\when('wp_remote_retrieve_body')->alias(function ($r) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });
        Functions\when('wpids_verify_response')->justReturn(true);

        $client = new WPIDS_CVE_Client();
        $client->fetch_patches([
            ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.2.0', 'plugin' => 'woocommerce/woocommerce.php'],
        ]);

        $this->assertNotNull($captured_headers);
        $this->assertArrayNotHasKey('User-Agent', $captured_headers);
    }

    public function test_fetch_patches_for_channel_sends_patch_channel_in_body()
    {
        $captured_body = null;

        Functions\when('get_bloginfo')->justReturn('6.7');
        Functions\when('wp_remote_post')->alias(function ($url, $args) use (&$captured_body) {
            $captured_body = json_decode($args['body'], true);
            return [
                'response' => ['code' => 200],
                'headers'  => ['x-signature-ed25519' => 'test-sig'],
                'body'     => json_encode(['patches' => []]),
            ];
        });
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_headers')->justReturn([
            'x-signature-ed25519' => 'test-sig',
        ]);
        Functions\when('wp_remote_retrieve_body')->alias(function ($r) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });
        Functions\when('wpids_verify_response')->justReturn(true);

        $client = new WPIDS_CVE_Client();
        $packages = [
            ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.2.0', 'plugin' => 'woocommerce/woocommerce.php'],
        ];
        $client->fetch_patches_for_channel($packages, 'trial');

        $this->assertNotNull($captured_body);
        $this->assertEquals('trial', $captured_body['patch_channel']);
    }

    public function test_fetch_patches_defaults_to_free_channel()
    {
        $captured_body = null;

        Functions\when('get_bloginfo')->justReturn('6.7');
        Functions\when('wp_remote_post')->alias(function ($url, $args) use (&$captured_body) {
            $captured_body = json_decode($args['body'], true);
            return [
                'response' => ['code' => 200],
                'headers'  => ['x-signature-ed25519' => 'test-sig'],
                'body'     => json_encode(['patches' => []]),
            ];
        });
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_headers')->justReturn([
            'x-signature-ed25519' => 'test-sig',
        ]);
        Functions\when('wp_remote_retrieve_body')->alias(function ($r) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });
        Functions\when('wpids_verify_response')->justReturn(true);

        $client = new WPIDS_CVE_Client();
        $packages = [
            ['name' => 'guzzlehttp/guzzle', 'version' => '6.5.2.0', 'plugin' => 'woocommerce/woocommerce.php'],
        ];
        $client->fetch_patches($packages);

        $this->assertNotNull($captured_body);
        $this->assertEquals('free', $captured_body['patch_channel']);
    }
}
