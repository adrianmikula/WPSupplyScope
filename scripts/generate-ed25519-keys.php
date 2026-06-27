<?php

if (!function_exists('sodium_crypto_sign_keypair')) {
    fwrite(STDERR, "PHP Sodium extension is required\n");
    exit(1);
}

$keypair = sodium_crypto_sign_keypair();
$publicKey = sodium_crypto_sign_publickey($keypair);
$secretKey = sodium_crypto_sign_secretkey($keypair);

$publicKeyB64 = base64_encode($publicKey);
$secretKeyB64 = base64_encode($secretKey);

fwrite(STDOUT, "=== Ed25519 Keypair Generated ===\n\n");
fwrite(STDOUT, "Public key (shared/signature-verification.php):\n");
fwrite(STDOUT, "define('WPIDS_SIGNATURE_PUBLIC_KEY', '$publicKeyB64');\n\n");
fwrite(STDOUT, "Private key (Edge Function secret):\n");
fwrite(STDOUT, "ED25519_PRIVATE_KEY=$secretKeyB64\n\n");
fwrite(STDOUT, "Private key (CLI scripts, if needed):\n");
fwrite(STDOUT, "ED25519_PRIVATE_KEY=$secretKeyB64\n");
