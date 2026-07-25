#!/bin/bash
set -euo pipefail

PLUGIN_SLUG="codemedic-supplyscope"
SVN_WORK="/home/adrian/Source/wordpress.org/$PLUGIN_SLUG"
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )/.." && pwd )"

# Logo source for auto-generating WordPress.org plugin assets
SOURCE_LOGO="${CMSS_LOGO:-$SCRIPT_DIR/free/assets/logo.png}"

generate_assets() {
    local out="$1"
    if [ ! -f "$SOURCE_LOGO" ]; then
        echo "ERROR: Logo source not found: $SOURCE_LOGO"
        exit 1
    fi
    command -v convert >/dev/null 2>&1 || {
        echo "ERROR: ImageMagick 'convert' not installed."
        exit 1
    }
    mkdir -p "$out"
    convert "$SOURCE_LOGO" -resize 128x128 "$out/icon-128x128.png"
    convert "$SOURCE_LOGO" -resize 256x256 "$out/icon-256x256.png"
    convert -size 772x250 xc:'#1e1e1e' \
        \( "$SOURCE_LOGO" -resize 200x200 \) -gravity west -geometry +40+0 -composite \
        -fill white -font AvantGarde-Demi -pointsize 36 -gravity east -annotate +40+0 "CodeMedic\nSupplyScope" \
        "$out/banner-772x250.png"
    convert -size 1544x500 xc:'#1e1e1e' \
        \( "$SOURCE_LOGO" -resize 400x400 \) -gravity west -geometry +80+0 -composite \
        -fill white -font AvantGarde-Demi -pointsize 72 -gravity east -annotate +80+0 "CodeMedic\nSupplyScope" \
        "$out/banner-1544x500.png"
    convert -size 1200x900 xc:'#f0f0f1' \
        \( "$SOURCE_LOGO" -resize 256x256 \) -gravity center -geometry +0+0 -composite \
        -fill '#1e1e1e' -font AvantGarde-Demi -pointsize 40 -gravity center -annotate +0+220 "CodeMedic SupplyScope" \
        -fill '#555' -font AvantGarde-Book -pointsize 20 -gravity center -annotate +0+270 "WordPress dependency vulnerability scan results" \
        "$out/screenshot-1.png"
    echo "   Generated WordPress.org plugin assets from $SOURCE_LOGO."
}

# Read version from plugin header
VERSION=$(grep -oP "Version:\s+\K\S+" "$SCRIPT_DIR/free/$PLUGIN_SLUG.php")
if [ -z "$VERSION" ]; then
    echo "ERROR: Could not read version from plugin header."
    exit 1
fi

echo "=== WordPress.org SVN Deployment — $PLUGIN_SLUG $VERSION ==="
echo ""

# Validate SVN working copy
if [ ! -d "$SVN_WORK/.svn" ]; then
    echo "ERROR: $SVN_WORK is not an SVN working copy."
    exit 1
fi

# Validate / generate required WordPress.org assets
echo "-> Checking required assets..."
ASSETS_DIR="$SVN_WORK/assets"
MISSING_ASSETS=0
for ASSET in banner-772x250.png banner-1544x500.png icon-128x128.png icon-256x256.png screenshot-1.png; do
    if [ ! -f "$ASSETS_DIR/$ASSET" ]; then
        echo "   MISSING: assets/$ASSET"
        MISSING_ASSETS=1
    fi
done
if [ "$MISSING_ASSETS" -eq 1 ]; then
    if [ "${CMSS_GENERATE_ASSETS:-1}" = "1" ]; then
        generate_assets "$ASSETS_DIR"
    else
        echo ""
        echo "ERROR: Required WordPress.org assets are missing."
        echo "See: https://developer.wordpress.org/plugins/wordpress-org/plugin-assets/"
        exit 1
    fi
fi
echo "   All assets present."
echo ""

# Step 1: Build
echo "-> Step 1: Building free plugin..."
"$SCRIPT_DIR/scripts/build.sh"

BUILD_ZIP="$SCRIPT_DIR/build/$PLUGIN_SLUG.zip"
if [ ! -f "$BUILD_ZIP" ]; then
    echo "ERROR: $BUILD_ZIP not found after build."
    exit 1
fi

# Step 2: Extract to temp dir
echo ""
echo "-> Step 2: Extracting to temp directory..."
EXTRACT_DIR=$(mktemp -d)
trap 'rm -rf "$EXTRACT_DIR"' EXIT
unzip -qo "$BUILD_ZIP" -d "$EXTRACT_DIR"

EXTRACTED="$EXTRACT_DIR/$PLUGIN_SLUG"
if [ ! -d "$EXTRACTED" ]; then
    echo "ERROR: Expected directory $EXTRACTED not found in ZIP."
    exit 1
fi

# Step 3: Sync into SVN trunk (deterministic — rsync --delete)
echo ""
echo "-> Step 3: Syncing into SVN trunk..."
mkdir -p "$SVN_WORK/trunk"
rsync -a --delete "$EXTRACTED/" "$SVN_WORK/trunk/"

# Step 4: SVN add new files
echo ""
echo "-> Step 4: Staging new files..."
cd "$SVN_WORK"
svn add --force --quiet trunk/ 2>/dev/null || true
svn add --force --quiet assets/ 2>/dev/null || true

# Step 5: Preflight checks against trunk
echo ""
echo "-> Step 5: Running preflight checks..."
DIR="$SVN_WORK/trunk" "$SCRIPT_DIR/scripts/preflight-check.sh"

# Step 6: Status
echo ""
echo "-> Step 6: SVN status:"
svn status trunk/ assets/ 2>/dev/null || svn status trunk/

TRUNK_ADDED=$(svn status trunk/ | grep -c "^A" || true)
TRUNK_REMOVED=$(svn status trunk/ | grep -c "^D" || true)
TRUNK_MODIFIED=$(svn status trunk/ | grep -c "^M" || true)
ASSETS_ADDED=$(svn status assets/ 2>/dev/null | grep -c "^A" || true)
ASSETS_MODIFIED=$(svn status assets/ 2>/dev/null | grep -c "^M" || true)
TOTAL_ADDED=$((TRUNK_ADDED + ASSETS_ADDED))
TOTAL_REMOVED=$TRUNK_REMOVED
TOTAL_MODIFIED=$((TRUNK_MODIFIED + ASSETS_MODIFIED))
echo ""
echo "Changes: +$TOTAL_ADDED added, -$TOTAL_REMOVED removed, ~$TOTAL_MODIFIED modified"

if [ "$TOTAL_ADDED" -eq 0 ] && [ "$TOTAL_REMOVED" -eq 0 ] && [ "$TOTAL_MODIFIED" -eq 0 ]; then
    echo "No changes detected. Nothing to commit."
    exit 0
fi

# Step 7: Commit trunk and assets
echo ""
if [ -n "${CMSS_DEPLOY_COMMIT:-}" ]; then
    COMMIT_REPLY="$CMSS_DEPLOY_COMMIT"
    echo "Auto-reply (CMSS_DEPLOY_COMMIT): $COMMIT_REPLY"
else
    read -p "Commit trunk and assets? [y/N] " -n 1 -r COMMIT_REPLY
    echo
fi
if [[ ! $COMMIT_REPLY =~ ^[Yy]$ ]]; then
    echo "Aborted. Changes remain in working copy."
    exit 0
fi

cd "$SVN_WORK"
svn add --force --quiet assets/ 2>/dev/null || true
svn commit -m "Release $VERSION" trunk/ assets/
echo "Trunk and assets committed."

# Step 8: Create tag
echo ""
if [ -n "${CMSS_DEPLOY_CREATE_TAG:-}" ]; then
    TAG_REPLY="$CMSS_DEPLOY_CREATE_TAG"
    echo "Auto-reply (CMSS_DEPLOY_CREATE_TAG): $TAG_REPLY"
else
    read -p "Create tag $VERSION? [y/N] " -n 1 -r TAG_REPLY
    echo
fi
if [[ $TAG_REPLY =~ ^[Yy]$ ]]; then
    svn copy "$SVN_WORK/trunk" "$SVN_WORK/tags/$VERSION" \
        -m "Tagging version $VERSION"
    echo "Tag $VERSION created."
fi

echo ""
echo "=== Done ==="
echo "Plugin: https://wordpress.org/plugins/$PLUGIN_SLUG/"
echo "Tag:    https://wordpress.org/plugins/$PLUGIN_SLUG/$VERSION/"
echo ""
echo "WordPress.org review typically takes 1-7 days."
