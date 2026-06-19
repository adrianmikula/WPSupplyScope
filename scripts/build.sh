#!/bin/bash
set -e

PLUGIN_SLUG="wp-insecure-dependency-scanner"
BUILD_DIR="build"
ROOT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )/.." && pwd )"

rm -rf "$BUILD_DIR/_free" "$BUILD_DIR/_premium"
mkdir -p "$BUILD_DIR/_free/$PLUGIN_SLUG" "$BUILD_DIR/_premium/$PLUGIN_SLUG"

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
echo "  -> Premium version"
cp -r "$BUILD_DIR/_free/$PLUGIN_SLUG/"* "$BUILD_DIR/_premium/$PLUGIN_SLUG/"
cp -r "$ROOT_DIR/premium" "$BUILD_DIR/_premium/$PLUGIN_SLUG/"

# Inject premium loader block into main plugin file
MAIN_FILE="$BUILD_DIR/_premium/$PLUGIN_SLUG/$PLUGIN_SLUG.php"
cat >> "$MAIN_FILE" << 'PREMIUM_EOF'

// Premium module — injected by build process
if ( file_exists( WPIDS_PLUGIN_DIR . 'premium/loader.php' ) ) {
    require_once WPIDS_PLUGIN_DIR . 'premium/loader.php';
}
PREMIUM_EOF

# Generate config.php from .env if available
if [ -f "$ROOT_DIR/.env" ]; then
    echo "  -> Generating config.php from .env"
    source "$ROOT_DIR/.env"
    cat > "$BUILD_DIR/_premium/$PLUGIN_SLUG/config.php" << CONFIG_EOF
<?php
if ( ! defined( 'ABSPATH' ) ) exit;
define( 'WPIDS_PREMIUM_API_URL', '${WPIDS_PREMIUM_API_URL:-https://api.example.com/v1/premium}' );
define( 'WPIDS_PREMIUM_KEY', '${WPIDS_PREMIUM_KEY:-}' );
CONFIG_EOF
fi

cd "$BUILD_DIR/_premium"
zip -r "../$PLUGIN_SLUG-premium.zip" "$PLUGIN_SLUG" -x "*/\.*" > /dev/null
cd "$ROOT_DIR"
mv "$BUILD_DIR/_premium/$PLUGIN_SLUG-premium.zip" "$BUILD_DIR/$PLUGIN_SLUG-premium.zip" 2>/dev/null || true

# Cleanup
rm -rf "$BUILD_DIR/_free" "$BUILD_DIR/_premium"

echo ""
echo "Build complete:"
echo "  $BUILD_DIR/$PLUGIN_SLUG.zip"
echo "  $BUILD_DIR/$PLUGIN_SLUG-premium.zip"
