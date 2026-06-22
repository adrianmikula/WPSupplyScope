<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class HttpTest extends PHPUnit\Framework\TestCase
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

    public function test_http_post_returns_data_on_success()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'body'     => json_encode(['status' => 'ok']),
        ]);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->alias(function ($r) {
            return $r['body'];
        });
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });

        $result = wpids_http_post('https://api.test/endpoint', ['key' => 'value']);
        $this->assertIsArray($result);
        $this->assertSame('ok', $result['status']);
    }

    public function test_http_post_returns_wp_error_on_http_failure()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 500, 'message' => 'Internal Server Error'],
            'body'     => '',
        ]);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(500);
        Functions\when('wp_remote_retrieve_response_message')->justReturn('Internal Server Error');
        Functions\when('wp_remote_retrieve_body')->justReturn('');
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });

        $result = wpids_http_post('https://api.test/endpoint', []);
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('500', $result->get_error_message());
    }

    public function test_http_post_returns_wp_error_on_wp_error()
    {
        Functions\when('wp_remote_post')->justReturn(new WP_Error('timeout', 'Connection timed out'));
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });

        $result = wpids_http_post('https://api.test/endpoint', []);
        $this->assertInstanceOf(WP_Error::class, $result);
    }

    public function test_http_post_returns_wp_error_on_bad_json()
    {
        Functions\when('wp_remote_post')->justReturn([
            'response' => ['code' => 200],
            'body'     => 'not json',
        ]);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->justReturn('not json');
        Functions\when('wp_json_encode')->alias(function ($data) {
            return json_encode($data);
        });

        $result = wpids_http_post('https://api.test/endpoint', []);
        $this->assertInstanceOf(WP_Error::class, $result);
    }

    public function test_http_get_returns_data_on_success()
    {
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
            'body'     => json_encode(['items' => [1, 2, 3]]),
        ]);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->alias(function ($r) {
            return $r['body'];
        });

        $result = wpids_http_get('https://api.test/data');
        $this->assertIsArray($result);
        $this->assertCount(3, $result['items']);
    }

    public function test_http_get_returns_wp_error_on_wp_error()
    {
        Functions\when('wp_remote_get')->justReturn(new WP_Error('http_error', 'Failed'));
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });

        $result = wpids_http_get('https://api.test/data');
        $this->assertInstanceOf(WP_Error::class, $result);
    }

    public function test_http_get_returns_wp_error_on_http_error()
    {
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 404, 'message' => 'Not Found'],
            'body'     => '',
        ]);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(404);
        Functions\when('wp_remote_retrieve_response_message')->justReturn('Not Found');
        Functions\when('wp_remote_retrieve_body')->justReturn('');

        $result = wpids_http_get('https://api.test/data');
        $this->assertInstanceOf(WP_Error::class, $result);
    }

    public function test_http_get_returns_wp_error_on_bad_json()
    {
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
            'body'     => '{broken',
        ]);
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->justReturn('{broken');

        $result = wpids_http_get('https://api.test/data');
        $this->assertInstanceOf(WP_Error::class, $result);
    }
}
