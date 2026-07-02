#!/bin/bash
set -e

PLUGIN_SLUG="wp-insecure-dependency-scanner"
DIR="build/$PLUGIN_SLUG"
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
check "is_premium|IS_PREMIUM|MYPLUGIN_PREMIUM|WPIDS_PREMIUM" \
    "$(grep -r "is_premium\|IS_PREMIUM\|WPIDS_PREMIUM" "$DIR" || true)"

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
echo "=== Done ==="
if [ "$HAS_ERROR" -eq 0 ]; then
    echo "All checks passed. Ready to submit."
else
    echo "Some checks FAILED. Review output above."
fi
exit "$HAS_ERROR"
