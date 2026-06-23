<?php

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

    return [
        'code' => $code,
        'body' => $response !== false ? json_decode($response, true) : null,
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
