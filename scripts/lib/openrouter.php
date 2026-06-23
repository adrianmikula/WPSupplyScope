<?php

function openrouter_chat(string $prompt, string $model = 'openai/gpt-4o-mini'): string
{
    $apiKey = getenv('OPENROUTER_API_KEY');
    if (!$apiKey) {
        throw new RuntimeException('OPENROUTER_API_KEY is not set');
    }

    $payload = json_encode([
        'model' => $model,
        'temperature' => 0.0,
        'messages' => [
            ['role' => 'user', 'content' => $prompt],
        ],
    ]);

    $context = stream_context_create([
        'http' => [
            'method' => 'POST',
            'header' => "Content-Type: application/json\r\n" .
                        "Authorization: Bearer $apiKey\r\n",
            'content' => $payload,
            'timeout' => 120,
            'ignore_errors' => true,
        ]
    ]);

    $response = @file_get_contents('https://openrouter.ai/api/v1/chat/completions', false, $context);

    $statusLine = $http_response_header[0] ?? 'HTTP/1.1 000';
    preg_match('#HTTP/\d+\.\d+\s+(\d+)#', $statusLine, $matches);
    $code = (int)($matches[1] ?? 0);

    if ($code !== 200 || $response === false) {
        throw new RuntimeException('OpenRouter API error: HTTP ' . $code . ' - ' . ($response ?? 'no response'));
    }

    $data = json_decode($response, true);
    return $data['choices'][0]['message']['content'] ?? '';
}
