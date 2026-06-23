<?php

function osvdev_query(array $query): array
{
    $context = stream_context_create([
        'http' => [
            'method' => 'POST',
            'header' => "Content-Type: application/json\r\n",
            'content' => json_encode($query),
            'timeout' => 30,
            'ignore_errors' => true,
        ]
    ]);

    $response = @file_get_contents('https://api.osv.dev/v1/query', false, $context);

    $statusLine = $http_response_header[0] ?? 'HTTP/1.1 000';
    preg_match('#HTTP/\d+\.\d+\s+(\d+)#', $statusLine, $matches);
    $code = (int)($matches[1] ?? 0);

    if ($code !== 200 || $response === false) {
        throw new RuntimeException('OSV.dev API error: HTTP ' . $code);
    }

    $data = json_decode($response, true);
    return $data['vulns'] ?? [];
}

function osvdev_query_packagist(string $package, string $version = null): array
{
    $query = [
        'package' => [
            'name' => $package,
            'ecosystem' => 'Packagist',
        ],
    ];

    if ($version !== null) {
        $query['package']['version'] = $version;
    }

    return osvdev_query($query);
}
