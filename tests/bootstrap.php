<?php
require_once __DIR__ . '/../vendor/autoload.php';

define( 'ABSPATH', true );
define( 'WP_PLUGIN_DIR', __DIR__ . '/_fixtures/plugins' );
define( 'WP_CONTENT_DIR', __DIR__ . '/_fixtures' );
define( 'DAY_IN_SECONDS', 86400 );
define( 'CMSS_PLUGIN_DIR', dirname( __DIR__ ) . '/free/' );
define( 'CMSS_SHARED_DIR', dirname( __DIR__ ) . '/shared/' );
define( 'CMSS_VERSION', '1.0.0' );
require_once CMSS_SHARED_DIR . 'file-hash.php';
define( 'CMSS_CVE_API_URL', 'https://api.test/v1/patch-manifest' );
define( 'CMSS_PLUGIN_FILE', dirname( __DIR__ ) . '/free/codemedic-supplyscope.php' );
define( 'WP_DEBUG', true );

class WP_Error
{
    private $code;
    private $message;

    public function __construct( $code, $message = '', $data = [] ) {
        $this->code    = $code;
        $this->message = $message;
    }

    public function get_error_code() {
        return $this->code;
    }

    public function get_error_message() {
        return $this->message;
    }
}

if ( ! function_exists( 'wp_unslash' ) ) {
    function wp_unslash( $value ) {
        return $value;
    }
}

require_once CMSS_SHARED_DIR . 'file-hash.php';
require_once CMSS_SHARED_DIR . 'http.php';
require_once CMSS_PLUGIN_DIR . 'includes/manifest.php';
require_once dirname( __DIR__ ) . '/premium/includes/rollback.php';
require_once dirname( __DIR__ ) . '/premium/includes/health-check.php';
require_once dirname( __DIR__ ) . '/premium/includes/zip-backup.php';
require_once dirname( __DIR__ ) . '/premium/includes/patcher.php';
require_once dirname( __DIR__ ) . '/premium/includes/package-patcher.php';
require_once CMSS_PLUGIN_DIR . 'includes/cve-client.php';
require_once CMSS_PLUGIN_DIR . 'includes/impact-classifier.php';
require_once CMSS_PLUGIN_DIR . 'includes/js-scanner.php';
require_once CMSS_PLUGIN_DIR . 'includes/ast-scanner.php';
require_once CMSS_PLUGIN_DIR . 'includes/patch-velocity.php';
require_once CMSS_PLUGIN_DIR . 'includes/ratings-client.php';
require_once CMSS_PLUGIN_DIR . 'includes/plugin-install-ratings.php';
require_once dirname( __DIR__ ) . '/premium/stability-gate.php';
require_once __DIR__ . '/../scripts/lib/diff.php';
