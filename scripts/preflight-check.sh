#!/bin/bash
set -e

PLUGIN_SLUG="codemedic-supplyscope"
DIR="${DIR:-build/$PLUGIN_SLUG}"
HAS_ERROR=0

check() {
    local label="$1"
    local result="$2"
    if [ -n "$result" ]; then
        echo "FAIL: $label"
        echo "$result"
        HAS_ERROR=1
    else
        echo "PASS: $label"
    fi
}

if [ ! -d "$DIR" ]; then
    echo "ERROR: $DIR does not exist. Run build.sh first."
    exit 1
fi

echo "=== Pre-flight checklist for $PLUGIN_SLUG ==="
echo ""

echo "=== Tiering language ==="
# Only check in PHP files so readme.txt descriptions are allowed
check "free version"        "$(grep -r "free version"  --include="*.php" "$DIR" || true)"
check "premium only"        "$(grep -r "premium only"  "$DIR" || true)"
check "premium module"      "$(grep -r "premium module"     "$DIR" || true)"
check "pro version"         "$(grep -r "pro version"        "$DIR" || true)"
check "unlock"              "$(grep -r "unlock"             "$DIR" || true)"
echo "CHECK: upgrade (verify matches are external links only)"
if grep -ri "upgrade" "$DIR" > /dev/null 2>&1; then
    grep -ri "upgrade" "$DIR"
    echo "  -> INFO: verify all matches are external links only"
fi

echo ""
echo "=== Premium concept identifiers ==="
check "stability|soak|canary|fleet" \
    "$(grep -ri "stability_score\|stability_threshold\|soak_hour\|soak_period\|min_deploy\|canary_site\|fleet_mode\|patch_window" "$DIR" || true)"

echo ""
echo "=== Suspicious filters ==="
check "apply_filters.*should_patch" "$(grep -r "apply_filters.*should_patch"  "$DIR" || true)"
check "apply_filters.*patch_window" "$(grep -r "apply_filters.*patch_window"  "$DIR" || true)"
check "apply_filters.*soak"         "$(grep -r "apply_filters.*soak"          "$DIR" || true)"
check "apply_filters.*stability"    "$(grep -r "apply_filters.*stability"     "$DIR" || true)"

echo ""
echo "=== Premium options registered in free code ==="
check "premium option names registered in free code" \
    "$(grep -rn "add_option.*telemetry\|add_option.*soak_\|add_option.*canary\|add_option.*fleet\|add_option.*stability_threshold\|get_option.*telemetry\|get_option.*soak_\|get_option.*canary\|get_option.*fleet\|get_option.*stability_threshold" "$DIR" || true)"

echo ""
echo "=== is_premium stub ==="
check "is_premium|IS_PREMIUM|MYPLUGIN_PREMIUM|CMSS_PREMIUM" \
    "$(grep -r "is_premium\|IS_PREMIUM\|CMSS_PREMIUM" "$DIR" || true)"

echo ""
echo "=== Premium folder present ==="
if [ -d "$DIR/premium" ]; then
    echo "FAIL: premium/ found in free ZIP"
    HAS_ERROR=1
else
    echo "PASS: premium/ not found in free ZIP"
fi

echo ""
echo "=== Plugin loader block in main file ==="
MAIN_FILE="$DIR/$PLUGIN_SLUG.php"
if grep -q "Premium module" "$MAIN_FILE" 2>/dev/null; then
    echo "FAIL: Premium loader block found in main plugin file"
    HAS_ERROR=1
else
    echo "PASS: No premium loader block in main plugin file"
fi

echo ""
echo "=== PHP syntax ==="
LINT_ERRORS=""
while IFS= read -r -d '' file; do
    if ! php -l "$file" >/dev/null 2>&1; then
        LINT_ERRORS+="Syntax error in $file"$'\n'
    fi
done < <(find "$DIR" -name '*.php' -print0)
check "PHP syntax" "$LINT_ERRORS"

echo ""
echo "=== Plugin assets ==="
check "in-plugin logo" "$(if [ ! -f "$DIR/assets/logo.png" ]; then echo "assets/logo.png missing"; fi)"

echo ""
echo "=== Version / readme consistency ==="
README="$DIR/readme.txt"
if [ ! -f "$README" ]; then
    check "readme.txt exists" "readme.txt not found in $DIR"
else
    HEADER_VERSION=$(grep -oP "Version:\s+\K\S+" "$MAIN_FILE" 2>/dev/null || true)
    STABLE_TAG=$(grep -oP "Stable tag:\s+\K\S+" "$README" 2>/dev/null || true)
    check "readme stable tag matches plugin version" "$(if [ "$STABLE_TAG" != "$HEADER_VERSION" ]; then echo "readme.txt Stable tag: ${STABLE_TAG:-not set}; plugin header: ${HEADER_VERSION:-not set}"; fi)"
    check "readme.txt tested-up-to" "$(if ! grep -q "Tested up to:" "$README"; then echo "missing 'Tested up to:'"; fi)"
    check "readme.txt requires-at-least" "$(if ! grep -q "Requires at least:" "$README"; then echo "missing 'Requires at least:'"; fi)"
fi

echo ""
echo "=== Done ==="
if [ "$HAS_ERROR" -eq 0 ]; then
    echo "All checks passed. Ready to submit."
else
    echo "Some checks FAILED. Review output above."
fi
exit "$HAS_ERROR"
