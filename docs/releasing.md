# Release Process

## Prerequisites

- PHP 8.1+ with Sodium extension (php-sodium)
- Composer installed
- Build tools: `zip`, `bash`

## Steps

### 1. Run tests

```bash
composer test
```

### 2. Generate a new signing key pair (one-time, or on key rotation)

```bash
php -r '
$keypair = sodium_crypto_sign_keypair();
echo "Public key (base64): " . base64_encode(sodium_crypto_sign_publickey($keypair)) . PHP_EOL;
echo "Secret key (base64): " . base64_encode(sodium_crypto_sign_secretkey($keypair)) . PHP_EOL;
'
```

Update `shared/signature-verification.php` with the new public key. **Store the secret key securely** — it is used by the patch API server to sign responses.

### 3. Run preflight checks

```bash
./scripts/build.sh
./scripts/preflight-check.sh
```

### 4. Build release ZIPs

```bash
./scripts/build.sh
```

Outputs:
- `build/wp-insecure-dependency-scanner.zip` — free version
- `build/wp-insecure-dependency-scanner-premium.zip` — premium version

### 5. Deploy

- Submit the free ZIP to WordPress.org plugin directory
- Distribute the premium ZIP to paying customers

### Rollback

If a release causes issues:
1. Revert the commit
2. Rebuild and re-deploy
3. The plugin's auto-rollback mechanism will restore pre-patch files on affected sites
4. For API key compromise: rotate the signing key pair and update `WPIDS_SIGNATURE_PUBLIC_KEY` in a new plugin release
