<?php
/**
 * Integration test bootstrap for wp-phpunit.
 *
 * Prerequisites:
 *   1. Run `composer require --dev wp-phpunit/wp-phpunit yoast/phpunit-polyfills`
 *   2. Install the WordPress test suite:
 *        bash bin/install-wp-tests.sh wordpress_test root '' localhost latest
 *   3. Set WP_TESTS_DIR environment variable if the suite is not at /tmp/wordpress-tests-lib
 *
 * This bootstrap loads the full WordPress testing environment, then loads
 * the plugin under test, giving tests access to real WP APIs, the database,
 * and the plugin's own classes.
 */

$_tests_dir = getenv('WP_TESTS_DIR');
if (!$_tests_dir) {
    $_tests_dir = '/tmp/wordpress-tests-lib';
}

if (!file_exists($_tests_dir . '/includes/functions.php')) {
    fwrite(STDERR, "WordPress test suite not found at $_tests_dir\n");
    fwrite(STDERR, "Run: bash bin/install-wp-tests.sh wordpress_test root '' localhost latest\n");
    exit(1);
}

require_once $_tests_dir . '/includes/functions.php';

tests_add_filter('muplugins_loaded', function () {
    require dirname(__DIR__, 2) . '/free/wp-insecure-dependency-scanner.php';
    require dirname(__DIR__, 2) . '/premium/includes/patcher.php';
    require dirname(__DIR__, 2) . '/free/includes/manifest.php';
    require dirname(__DIR__, 2) . '/premium/includes/rollback.php';
    require dirname(__DIR__, 2) . '/premium/includes/health-check.php';
    require dirname(__DIR__, 2) . '/free/includes/cve-client.php';
    require dirname(__DIR__, 2) . '/shared/file-hash.php';
    require dirname(__DIR__, 2) . '/shared/signature-verification.php';
    require dirname(__DIR__, 2) . '/shared/wp-compat.php';
});

require $_tests_dir . '/includes/bootstrap.php';
