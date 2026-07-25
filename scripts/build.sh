#!/bin/bash
set -e

PLUGIN_SLUG="codemedic-supplyscope"
ROOT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )/.." && pwd )"
BUILD_DIR="$ROOT_DIR/build"

rm -rf "$BUILD_DIR/_free" "$BUILD_DIR/_premium" "$BUILD_DIR/_testing"
mkdir -p "$BUILD_DIR/_free/$PLUGIN_SLUG" "$BUILD_DIR/_premium/$PLUGIN_SLUG" "$BUILD_DIR/_testing/$PLUGIN_SLUG"

echo "Building $PLUGIN_SLUG ..."

# ---- Free build ----
echo "  -> Free version"
cp -r "$ROOT_DIR/free/"* "$BUILD_DIR/_free/$PLUGIN_SLUG/"
cp -r "$ROOT_DIR/shared" "$BUILD_DIR/_free/$PLUGIN_SLUG/"

cd "$BUILD_DIR/_free"
zip -r "../$PLUGIN_SLUG.zip" "$PLUGIN_SLUG" -x "*/\.*" > /dev/null
cd "$ROOT_DIR"
mv "$BUILD_DIR/_free/$PLUGIN_SLUG.zip" "$BUILD_DIR/$PLUGIN_SLUG.zip" 2>/dev/null || true

# ---- Premium build ----
if [ ! -f "$ROOT_DIR/.env" ]; then
    echo "  -> Premium version: SKIPPED (no .env file — set CMSS_PREMIUM_API_URL to build)"
else
    echo "  -> Premium version"
    cp -r "$BUILD_DIR/_free/$PLUGIN_SLUG/"* "$BUILD_DIR/_premium/$PLUGIN_SLUG/"
    cp -r "$ROOT_DIR/premium" "$BUILD_DIR/_premium/$PLUGIN_SLUG/"

    # Inject premium loader block into main plugin file
    MAIN_FILE="$BUILD_DIR/_premium/$PLUGIN_SLUG/$PLUGIN_SLUG.php"
    cat >> "$MAIN_FILE" << 'PREMIUM_EOF'

// Premium module — injected by build process
if ( file_exists( CMSS_PLUGIN_DIR . 'premium/loader.php' ) ) {
    require_once CMSS_PLUGIN_DIR . 'premium/loader.php';
}
PREMIUM_EOF

    echo "  -> Generating config.php from .env"
    set -a
    source "$ROOT_DIR/.env"
    set +a

    if [ -z "$CMSS_PREMIUM_API_URL" ]; then
        echo "  ERROR: CMSS_PREMIUM_API_URL must be set in .env for premium build"
        echo "  ERROR: Premium build aborted."
    else
        cat > "$BUILD_DIR/_premium/$PLUGIN_SLUG/config.php" << CONFIG_EOF
<?php
if ( ! defined( 'ABSPATH' ) ) exit;
define( 'CMSS_PREMIUM_API_URL', '${CMSS_PREMIUM_API_URL}' );
CONFIG_EOF

        cd "$BUILD_DIR/_premium"
        zip -r "../$PLUGIN_SLUG-premium.zip" "$PLUGIN_SLUG" -x "*/\.*" > /dev/null
        cd "$ROOT_DIR"
        mv "$BUILD_DIR/_premium/$PLUGIN_SLUG-premium.zip" "$BUILD_DIR/$PLUGIN_SLUG-premium.zip" 2>/dev/null || true
        echo "  -> Premium version: done"
    fi
fi

# ---- Testing build ----
if [ ! -f "$ROOT_DIR/.env" ]; then
    echo "  -> Testing version: SKIPPED (no .env file)"
else
    echo "  -> Testing version"
    cp -r "$BUILD_DIR/_premium/$PLUGIN_SLUG/"* "$BUILD_DIR/_testing/$PLUGIN_SLUG/"
    cp -r "$ROOT_DIR/testing" "$BUILD_DIR/_testing/$PLUGIN_SLUG/"

    set -a
    source "$ROOT_DIR/.env"
    set +a

    DRAFT_URL="${CMSS_CVE_API_URL_DRAFT:-}"

    if [ -z "$DRAFT_URL" ]; then
        echo "  WARNING: CMSS_CVE_API_URL_DRAFT not set; testing build will use CMSS_CVE_API_URL"
    fi

    MAIN_FILE="$BUILD_DIR/_testing/$PLUGIN_SLUG/$PLUGIN_SLUG.php"

    if [ -n "$DRAFT_URL" ]; then
        cat >> "$MAIN_FILE" << TESTING_EOF

// Testing module — injected by build process
define( 'CMSS_CVE_API_URL_DRAFT', '${DRAFT_URL}' );
if ( file_exists( CMSS_PLUGIN_DIR . 'premium/loader.php' ) ) {
    require_once CMSS_PLUGIN_DIR . 'premium/loader.php';
}
if ( file_exists( CMSS_PLUGIN_DIR . 'testing/loader.php' ) ) {
    require_once CMSS_PLUGIN_DIR . 'testing/loader.php';
}
TESTING_EOF
    else
        cat >> "$MAIN_FILE" << TESTING_EOF

// Testing module — injected by build process
if ( file_exists( CMSS_PLUGIN_DIR . 'premium/loader.php' ) ) {
    require_once CMSS_PLUGIN_DIR . 'premium/loader.php';
}
if ( file_exists( CMSS_PLUGIN_DIR . 'testing/loader.php' ) ) {
    require_once CMSS_PLUGIN_DIR . 'testing/loader.php';
}
TESTING_EOF
    fi

    cd "$BUILD_DIR/_testing"
    zip -r "../$PLUGIN_SLUG-testing.zip" "$PLUGIN_SLUG" -x "*/\.*" > /dev/null
    cd "$ROOT_DIR"
    mv "$BUILD_DIR/_testing/$PLUGIN_SLUG-testing.zip" "$BUILD_DIR/$PLUGIN_SLUG-testing.zip" 2>/dev/null || true
    echo "  -> Testing version: done"
fi

# Extract a local copy for preflight / inspection
rm -rf "$BUILD_DIR/$PLUGIN_SLUG"
unzip -qo "$BUILD_DIR/$PLUGIN_SLUG.zip" -d "$BUILD_DIR/"

# Cleanup temp dirs
rm -rf "$BUILD_DIR/_free" "$BUILD_DIR/_premium" "$BUILD_DIR/_testing"

echo ""
echo "Build complete:"
echo "  $BUILD_DIR/$PLUGIN_SLUG/    (extracted for preflight)"
echo "  $BUILD_DIR/$PLUGIN_SLUG.zip"
echo "  $BUILD_DIR/$PLUGIN_SLUG-premium.zip"
echo "  $BUILD_DIR/$PLUGIN_SLUG-testing.zip"
