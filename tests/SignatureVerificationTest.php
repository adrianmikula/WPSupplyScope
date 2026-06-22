<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

/**
 * @runTestsInSeparateProcesses
 * @preserveGlobalState disabled
 */
class SignatureVerificationTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();
        require dirname(__DIR__) . '/shared/signature-verification.php';
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_returns_error_when_sodium_missing()
    {
        Functions\when('function_exists')->alias(function ($name) {
            if ($name === 'sodium_crypto_sign_verify_detached') {
                return false;
            }
            return \function_exists($name);
        });

        $result = wpids_verify_response('body', 'signature');
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('Sodium extension', $result->get_error_message());
    }

    public function test_returns_error_on_empty_signature()
    {
        Functions\when('function_exists')->alias(function ($name) {
            return \function_exists($name);
        });
        Functions\when('sodium_crypto_sign_verify_detached')->justReturn(true);

        $result = wpids_verify_response('body', '');
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('missing', $result->get_error_message());
    }

    public function test_returns_error_on_bad_base64_signature()
    {
        Functions\when('function_exists')->alias(function ($name) {
            return \function_exists($name);
        });
        Functions\when('sodium_crypto_sign_verify_detached')->justReturn(true);

        $result = wpids_verify_response('body', '!!!invalid-base64!!!');
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('base64', $result->get_error_message());
    }

    public function test_returns_error_on_signature_mismatch()
    {
        Functions\when('function_exists')->alias(function ($name) {
            return \function_exists($name);
        });
        Functions\when('sodium_crypto_sign_verify_detached')->justReturn(false);

        $sig = base64_encode(str_repeat("\0", SODIUM_CRYPTO_SIGN_BYTES));
        $result = wpids_verify_response('body', $sig);
        $this->assertInstanceOf(WP_Error::class, $result);
        $this->assertStringContainsString('tampering', $result->get_error_message());
    }

    public function test_returns_true_on_valid_signature()
    {
        Functions\when('function_exists')->alias(function ($name) {
            return \function_exists($name);
        });
        Functions\when('sodium_crypto_sign_verify_detached')->justReturn(true);

        $sig = base64_encode(str_repeat("\0", SODIUM_CRYPTO_SIGN_BYTES));
        $result = wpids_verify_response('body', $sig);
        $this->assertTrue($result);
    }
}
