#!/bin/bash
set -euo pipefail

PLUGIN_SLUG="codemedic-supplyscope"
SVN_WORK="/home/adrian/Source/wordpress.org/$PLUGIN_SLUG"
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )/.." && pwd )"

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

# Step 5: Preflight checks against trunk
echo ""
echo "-> Step 5: Running preflight checks..."
DIR="$SVN_WORK/trunk" "$SCRIPT_DIR/scripts/preflight-check.sh"

# Step 6: Status
echo ""
echo "-> Step 6: SVN status:"
svn status trunk/

TOTAL_ADDED=$(svn status trunk/ | grep -c "^A" || true)
TOTAL_REMOVED=$(svn status trunk/ | grep -c "^D" || true)
TOTAL_MODIFIED=$(svn status trunk/ | grep -c "^M" || true)
echo ""
echo "Changes: +$TOTAL_ADDED added, -$TOTAL_REMOVED removed, ~$TOTAL_MODIFIED modified"

if [ "$TOTAL_ADDED" -eq 0 ] && [ "$TOTAL_REMOVED" -eq 0 ] && [ "$TOTAL_MODIFIED" -eq 0 ]; then
    echo "No changes detected. Nothing to commit."
    exit 0
fi

# Step 7: Commit trunk
echo ""
read -p "Commit trunk changes? [y/N] " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    echo "Aborted. Changes remain in working copy."
    exit 0
fi

svn commit -m "Release $VERSION" trunk/
echo "Trunk committed."

# Step 8: Create tag
echo ""
read -p "Create tag $VERSION? [y/N] " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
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
