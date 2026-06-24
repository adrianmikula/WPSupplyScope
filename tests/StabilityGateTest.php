<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class StabilityGateTest extends PHPUnit\Framework\TestCase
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

    public function test_should_apply_returns_false_for_draft_patch()
    {
        Functions\when('get_option')->justReturn(2);

        $gate = new WPIDS_Stability_Gate();
        $result = $gate->should_apply([
            'patch_id' => 'test-patch',
            'status'   => 'draft',
        ]);

        $this->assertFalse($result);
    }

    public function test_should_apply_returns_false_for_unstable_patch()
    {
        Functions\when('get_option')->justReturn(2);

        $gate = new WPIDS_Stability_Gate();
        $result = $gate->should_apply([
            'patch_id' => 'test-patch',
            'status'   => 'unstable',
        ]);

        $this->assertFalse($result);
    }

    public function test_should_apply_returns_false_for_withdrawn_patch()
    {
        Functions\when('get_option')->justReturn(2);

        $gate = new WPIDS_Stability_Gate();
        $result = $gate->should_apply([
            'patch_id' => 'test-patch',
            'status'   => 'withdrawn',
        ]);

        $this->assertFalse($result);
    }

    public function test_should_apply_returns_true_for_stable_without_api()
    {
        Functions\when('get_option')->justReturn(2);

        $gate = new WPIDS_Stability_Gate();
        $result = $gate->should_apply([
            'patch_id' => 'test-patch',
            'status'   => 'stable',
        ]);

        $this->assertTrue($result);
    }

    public function test_should_apply_returns_true_for_trial_without_api()
    {
        Functions\when('get_option')->justReturn(2);

        $gate = new WPIDS_Stability_Gate();
        $result = $gate->should_apply([
            'patch_id' => 'test-patch',
            'status'   => 'trial',
        ]);

        $this->assertTrue($result);
    }

    public function test_should_apply_blocks_high_failure_rate()
    {
        Functions\when('get_option')->justReturn(0.02);

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->justReturn(
            json_encode(['failure_rate' => 0.05, 'total_applications' => 300])
        );
        Functions\when('is_wp_error')->justReturn(false);

        if (!defined('WPIDS_PREMIUM_API_URL')) {
            define('WPIDS_PREMIUM_API_URL', 'https://premium.test');
        }

        $gate = new WPIDS_Stability_Gate();
        $result = $gate->should_apply([
            'patch_id' => 'test-patch',
            'status'   => 'stable',
        ]);

        $this->assertFalse($result);
    }

    public function test_should_apply_allows_below_threshold()
    {
        Functions\when('get_option')->justReturn(0.02);

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->justReturn(
            json_encode(['failure_rate' => 0.005, 'total_applications' => 300])
        );
        Functions\when('is_wp_error')->justReturn(false);

        if (!defined('WPIDS_PREMIUM_API_URL')) {
            define('WPIDS_PREMIUM_API_URL', 'https://premium.test');
        }

        $gate = new WPIDS_Stability_Gate();
        $result = $gate->should_apply([
            'patch_id' => 'test-patch',
            'status'   => 'stable',
        ]);

        $this->assertTrue($result);
    }

    public function test_should_apply_relaxes_threshold_when_few_applications()
    {
        Functions\when('get_option')->justReturn(0.02);

        Functions\when('wp_remote_get')->justReturn([
            'response' => ['code' => 200],
        ]);
        Functions\when('wp_remote_retrieve_response_code')->justReturn(200);
        Functions\when('wp_remote_retrieve_body')->justReturn(
            json_encode(['failure_rate' => 0.04, 'total_applications' => 100])
        );
        Functions\when('is_wp_error')->justReturn(false);

        if (!defined('WPIDS_PREMIUM_API_URL')) {
            define('WPIDS_PREMIUM_API_URL', 'https://premium.test');
        }

        $gate = new WPIDS_Stability_Gate();
        $result = $gate->should_apply([
            'patch_id' => 'test-patch',
            'status'   => 'stable',
        ]);

        $this->assertTrue($result);
    }
}
