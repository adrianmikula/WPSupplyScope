<?php

function check_supabase_env(): void
{
    $url = getenv('SUPABASE_URL');
    $key = getenv('SUPABASE_SERVICE_ROLE_KEY');

    if (!$url || !$key) {
        fwrite(STDERR, "Supabase not configured: SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY must be set in .env\n");
        exit(1);
    }

    if (str_contains($url, 'your-project') || str_contains($key, 'your-') || str_contains($key, 'placeholder') || str_contains($key, 'replace-me')) {
        fwrite(STDERR, "Supabase credentials appear to be placeholders. Please update SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY in .env with real values.\n");
        exit(1);
    }

    if (!preg_match('#^https://[A-Za-z0-9_-]+\.supabase\.co/?$#', $url)) {
        fwrite(STDERR, "SUPABASE_URL looks wrong: '$url'. It should be the REST API URL, e.g. https://[project-ref].supabase.co (not the dashboard URL).\n");
        exit(1);
    }
}

check_supabase_env();

function http_request(string $method, string $url, array $headers = [], $body = null): array
{
    $options = [
        'method' => $method,
        'header' => implode("\r\n", $headers),
        'timeout' => 30,
        'ignore_errors' => true,
    ];

    if ($body !== null) {
        $options['content'] = is_string($body) ? $body : json_encode($body);
        $options['header'] .= "\r\nContent-Type: application/json";
    }

    $context = stream_context_create(['http' => $options]);
    $response = @file_get_contents($url, false, $context);

    $statusLine = $http_response_header[0] ?? 'HTTP/1.1 000';
    preg_match('#HTTP/\d+\.\d+\s+(\d+)#', $statusLine, $matches);
    $code = (int)($matches[1] ?? 0);

    $body = $response !== false ? json_decode($response, true) : null;

    if ($code === 0) {
        $err = error_get_last();
        $raw = $err['message'] ?? 'Unknown error during HTTP request';
        return [
            'code' => 0,
            'body' => null,
            'raw' => $raw,
        ];
    }

    return [
        'code' => $code,
        'body' => $body,
        'raw' => $response ?? '',
    ];
}

function sb_request(string $method, string $endpoint, array $body = null): array
{
    $url = rtrim(getenv('SUPABASE_URL'), '/') . '/rest/v1/' . ltrim($endpoint, '/');
    $headers = [
        'apikey: ' . getenv('SUPABASE_SERVICE_ROLE_KEY'),
        'Authorization: Bearer ' . getenv('SUPABASE_SERVICE_ROLE_KEY'),
        'Content-Type: application/json',
        'Prefer: return=representation',
    ];

    return http_request($method, $url, $headers, $body);
}

function sb_list(string $table, array $params = []): array
{
    $query = http_build_query(array_merge(['select' => '*'], $params));
    return sb_request('GET', $table . '?' . $query);
}

function sb_insert(string $table, array $record): array
{
    return sb_request('POST', $table, [$record]);
}

function sb_update(string $table, string $pk, $pkValue, array $record): array
{
    return sb_request('PATCH', $table . '?' . $pk . '=eq.' . urlencode($pkValue), $record);
}

function sb_query(string $table, string $filter): array
{
    return sb_request('GET', $table . '?' . $filter);
}
