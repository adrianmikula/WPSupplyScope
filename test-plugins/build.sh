#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLUGINS_DIR="$SCRIPT_DIR"

rm -rf \
    "$PLUGINS_DIR/test-cve-velocity" \
    "$PLUGINS_DIR/test-source-scanner" \
    "$PLUGINS_DIR/test-ast-scanner" \
    "$PLUGINS_DIR/test-js-scanner"

# ---------------------------------------------------------------------------
# 1. test-cve-velocity  (CVE / OSV + Patch Velocity)
# ---------------------------------------------------------------------------
mkdir -p "$PLUGINS_DIR/test-cve-velocity"

cat > "$PLUGINS_DIR/test-cve-velocity/composer.json" << 'JSON'
{
  "name": "test-dummy/cve-velocity",
  "description": "Dummy plugin with vulnerable dependency for scanner testing",
  "require": {
    "firebase/php-jwt": "6.5.0"
  }
}
JSON

cat > "$PLUGINS_DIR/test-cve-velocity/test-cve-velocity.php" << 'PHP'
<?php
/**
 * Plugin Name: Test CVE & Patch Velocity
 * Description: Dummy plugin with firebase/php-jwt 6.5.0 for CVE/OSV and patch velocity testing.
 * Version: 1.0.0
 */

// No functionality needed - scanner reads composer.json in plugin root.
PHP

# ---------------------------------------------------------------------------
# 2. test-source-scanner  (Source Code Scanner)
# ---------------------------------------------------------------------------
mkdir -p "$PLUGINS_DIR/test-source-scanner"

cat > "$PLUGINS_DIR/test-source-scanner/test-source-scanner.php" << 'PHP'
<?php
/**
 * Plugin Name: Test Source Scanner
 * Description: Dummy plugin with dangerous patterns for source code scanner testing.
 * Version: 1.0.0
 */

// Dangerous: extract($_GET) - legacy admin pattern
function test_source_legacy_admin() {
    extract($_GET);
    echo '<div>Welcome ' . htmlspecialchars($name) . '</div>';
}

// Dangerous: move_uploaded_file without validation
function test_source_file_upload() {
    if ($_FILES['upload']['tmp_name']) {
        move_uploaded_file($_FILES['upload']['tmp_name'], wp_upload_dir()['path'] . '/' . $_FILES['upload']['name']);
    }
}

// Dangerous: eval on user input
function test_source_eval() {
    $cmd = $_POST['cmd'];
    eval($cmd);
}

// Dangerous: hardcoded credentials
define('DB_PASS', 'SuperSecret123!');
define('API_KEY', 'sk-1234567890abcdef');
PHP

# ---------------------------------------------------------------------------
# 3. test-ast-scanner  (AST Scanner)
# ---------------------------------------------------------------------------
mkdir -p "$PLUGINS_DIR/test-ast-scanner"

cat > "$PLUGINS_DIR/test-ast-scanner/test-ast-scanner.php" << 'PHP'
<?php
/**
 * Plugin Name: Test AST Scanner
 * Description: Dummy plugin with SQL injection, XSS, and AJAX flaws for AST scanner testing.
 * Version: 1.0.0
 */

// SQLi: $wpdb->query without prepare
function test_ast_sqli() {
    global $wpdb;
    $id = $_GET['id'];
    $wpdb->query("SELECT * FROM wp_posts WHERE ID = $id");
}

// XSS: echo unsanitized shortcode attribute
function test_ast_shortcode($atts) {
    $name = $atts['name'];
    echo '<div>Hello ' . $name . '</div>';
}
add_shortcode('test_ast_shortcode', 'test_ast_shortcode');

// Include from user input
function test_ast_include() {
    $page = $_GET['page'];
    include wp_normalize_path($page . '.php');
}

// AJAX without nonce or capability check
function test_ast_ajax() {
    $user_id = $_POST['user_id'];
    update_user_meta($user_id, 'role', 'administrator');
}
add_action('wp_ajax_test_ast_action', 'test_ast_ajax');
PHP

# ---------------------------------------------------------------------------
# 4. test-js-scanner  (JS Library Scanner)
# ---------------------------------------------------------------------------
mkdir -p "$PLUGINS_DIR/test-js-scanner"

cat > "$PLUGINS_DIR/test-js-scanner/test-js-scanner.php" << 'PHP'
<?php
/**
 * Plugin Name: Test JS Scanner
 * Description: Dummy plugin with jQuery, lodash, React, Vue enqueued for JS scanner testing.
 * Version: 1.0.0
 */

function test_js_scanner_scripts() {
    // jQuery with explicit vulnerable version
    wp_enqueue_script('test-jquery', plugins_url('jquery-3.6.0.min.js', __FILE__), array(), '3.6.0');

    // lodash with explicit version
    wp_enqueue_script('test-lodash', plugins_url('lodash-4.17.21.min.js', __FILE__), array(), '4.17.21');

    // React from CDN with explicit version
    wp_enqueue_script('test-react', 'https://cdn.jsdelivr.net/npm/react@18.2.0/umd/react.production.min.js', array(), '18.2.0');

    // Vue from CDN
    wp_enqueue_script('test-vue', 'https://cdn.jsdelivr.net/npm/vue@3.3.4/dist/vue.global.prod.js', array(), '3.3.4');
}
add_action('wp_enqueue_scripts', 'test_js_scanner_scripts');
PHP

cat > "$PLUGINS_DIR/test-js-scanner/jquery-3.6.0.min.js" << 'JS'
/* jQuery 3.6.0 - placeholder for JS scanner testing */
console.log('jquery 3.6.0');
JS

cat > "$PLUGINS_DIR/test-js-scanner/lodash-4.17.21.min.js" << 'JS'
/* lodash 4.17.21 - placeholder for JS scanner testing */
console.log('lodash 4.17.21');
JS

# ---------------------------------------------------------------------------
# 5. Build zip files  (must cd into each dir so files land at zip root)
# ---------------------------------------------------------------------------
cd "$PLUGINS_DIR"

rm -f \
    test-cve-velocity.zip \
    test-source-scanner.zip \
    test-ast-scanner.zip \
    test-js-scanner.zip

for dir in test-cve-velocity test-source-scanner test-ast-scanner test-js-scanner; do
    (
        cd "$dir"
        zip -r "../$dir.zip" .
    )
    echo "Built $dir.zip"
done

# ---------------------------------------------------------------------------
# 6. Verify
# ---------------------------------------------------------------------------
echo ""
echo "=== PHP lint ==="
find "$PLUGINS_DIR" -name '*.php' -print0 | xargs -0 -I{} php -l {}

echo ""
echo "=== Verification ==="
for zip in test-cve-velocity.zip test-source-scanner.zip test-ast-scanner.zip test-js-scanner.zip; do
    echo "--- $zip ---"
    unzip -l "$zip"
    echo ""
done

echo "Done. Zips are in $PLUGINS_DIR"
