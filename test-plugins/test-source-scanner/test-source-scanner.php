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
