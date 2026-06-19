<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class HealthCheckTest extends PHPUnit\Framework\TestCase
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

    public function test_http_check_passes_on_200()
    {
        Functions\when('home_url')->justReturn('https://example.com');
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->alias(function ($r) {
            return $r['response']['code'];
        });
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('ini_get')->justReturn('');

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertTrue($result['http']);
    }

    public function test_http_check_fails_on_500()
    {
        Functions\when('home_url')->justReturn('https://example.com');
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 500],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->alias(function ($r) {
            return $r['response']['code'];
        });
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('ini_get')->justReturn('');

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertFalse($result['http']);
    }

    public function test_http_check_fails_on_wp_error()
    {
        Functions\when('home_url')->justReturn('https://example.com');
        Functions\when('wp_remote_get')->justReturn(new WP_Error('timeout', 'Connection timed out'));
        Functions\when('is_wp_error')->alias(function ($v) {
            return $v instanceof WP_Error;
        });
        Functions\when('ini_get')->justReturn('');

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertFalse($result['http']);
    }

    public function test_http_check_passes_on_redirect()
    {
        Functions\when('home_url')->justReturn('https://example.com');
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 302],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->alias(function ($r) {
            return $r['response']['code'];
        });
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('ini_get')->justReturn('');

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertTrue($result['http']);
    }

    public function test_php_log_check_passes_when_no_log_file_configured()
    {
        Functions\when('home_url')->justReturn('https://example.com');
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->alias(function ($r) {
            return $r['response']['code'];
        });
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('ini_get')->justReturn('');

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertTrue($result['php_log']);
        $this->assertTrue($result['passed']);
    }

    public function test_overall_passed_is_false_when_http_fails()
    {
        Functions\when('home_url')->justReturn('https://example.com');
        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 500],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->alias(function ($r) {
            return $r['response']['code'];
        });
        Functions\when('is_wp_error')->justReturn(false);
        Functions\when('ini_get')->justReturn('');

        $check = new WPIDS_Health_Check();
        $result = $check->run();

        $this->assertFalse($result['passed']);
    }
}
