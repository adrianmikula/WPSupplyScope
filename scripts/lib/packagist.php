<?php

function packagist_security_advisories(string $packages = null): array
{
    $url = 'https://packagist.org/api/security-advisories/';
    $query = http_build_query(array_filter(['packages' => $packages ? explode(',', $packages) : null]));
    $fullUrl = $url . ($query ? '?' . $query : '');

    $context = stream_context_create([
        'http' => [
            'method' => 'GET',
            'header' => "Accept: application/json\r\n",
            'timeout' => 30,
            'ignore_errors' => true,
        ]
    ]);

    $response = @file_get_contents($fullUrl, false, $context);

    $statusLine = $http_response_header[0] ?? 'HTTP/1.1 000';
    preg_match('#HTTP/\d+\.\d+\s+(\d+)#', $statusLine, $matches);
    $code = (int)($matches[1] ?? 0);

    if ($code !== 200 || $response === false) {
        throw new RuntimeException('Packagist API error: HTTP ' . $code);
    }

    $data = json_decode($response, true);
    return $data['advisories'] ?? [];
}
