<?php
/**
 * Fixture: a realistic plugin main file used for AST patch validation tests.
 */

if (!defined('ABSPATH')) {
    exit;
}

class AstTest_Plugin
{
    private $api_key;
    private $endpoint;

    public function __construct(string $api_key, string $endpoint)
    {
        $this->api_key = $api_key;
        $this->endpoint = $endpoint;
    }

    public function fetch_data(string $path): array
    {
        $url = $this->endpoint . '/' . ltrim($path, '/');

        $args = array(
            'headers' => array(
                'Authorization' => 'Bearer ' . $this->api_key,
            ),
            'timeout' => 15,
        );

        $response = wp_remote_get($url, $args);

        if (is_wp_error($response)) {
            return array('error' => $response->get_error_message());
        }

        $code = wp_remote_retrieve_response_code($response);

        if ($code !== 200) {
            return array('error' => 'HTTP ' . $code);
        }

        $body = wp_remote_retrieve_body($response);
        return json_decode($body, true);
    }

    public function render(): void
    {
        $data = $this->fetch_data('items');

        echo '<div class="ast-test-widget">';

        foreach ($data as $item) {
            echo '<h3>' . esc_html($item['title']) . '</h3>';
            echo '<p>' . esc_html($item['description']) . '</p>';
        }

        echo '</div>';
    }

    public function get_api_key(): string
    {
        return $this->api_key;
    }

    public function get_endpoint(): string
    {
        return $this->endpoint;
    }
}

function ast_test_init()
{
    $plugin = new AstTest_Plugin('sk-live-abc123', 'https://api.example.com/v1');
    add_action('wp_footer', array($plugin, 'render'));
}

add_action('init', 'ast_test_init');
