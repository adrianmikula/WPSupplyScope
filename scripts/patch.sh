#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Auto-load .env
if [ -f "$SCRIPT_DIR/.env" ]; then
    set -a
    # shellcheck disable=SC1090
    source "$SCRIPT_DIR/.env"
    set +a
elif [ -f "$SCRIPT_DIR/../.env" ]; then
    set -a
    # shellcheck disable=SC1090
    source "$SCRIPT_DIR/../.env"
    set +a
fi

# Check PHP is available
if ! command -v php >/dev/null 2>&1; then
    echo "PHP is required but not installed." >&2
    exit 1
fi

run_php() {
    php "$SCRIPT_DIR/$1.php" "${@:2}"
}

show_menu() {
    clear
    echo "========================================"
    echo "  WP Insecure Dependency Scanner"
    echo "  Patch Management Console"
    echo "========================================"
    echo ""
    echo "  1) Poll CVEs from Packagist"
    echo "  2) List all patches"
    echo "  3) List draft patches"
    echo "  4) Generate draft patch (interactive)"
    echo "  5) Review draft (interactive)"
    echo "  6) Publish draft"
    echo "  7) Exit"
    echo ""
    echo -n "Select an option: "
}

poll_cves() {
    echo ""
    echo "--- Poll CVEs ---"
    echo ""
    php "$SCRIPT_DIR/cve-poll.php" "${LIBRARIES:+--library $LIBRARIES}"
    echo ""
    echo "To create a draft from a discovered CVE, use: php cve-create-draft.php --cve <CVE_ID> --library <vendor/package>"
    echo ""
    echo "Press any key to continue..."
    read -r
}

list_patches() {
    echo ""
    echo "--- All Patches ---"
    php "$SCRIPT_DIR/patch-list.php"
    echo ""
    echo "Press any key to continue..."
    read -r
}

list_drafts() {
    echo ""
    echo "--- Draft Patches ---"
    php "$SCRIPT_DIR/patch-list-drafts.php"
    echo ""
    echo "Press any key to continue..."
    read -r
}

draft_patch_interactive() {
    echo ""
    echo "--- Generate Draft Patch ---"
    
    local poll_output
    poll_output=$(php "$SCRIPT_DIR/cve-poll.php" 2>/dev/null) || true
    
    local cve_entries=()
    local current_package=""
    local current_severity=""
    local current_plugin_count=""
    
    while IFS= read -r line; do
        if [[ $line =~ ^Package:\ (.+) ]]; then
            current_package="${BASH_REMATCH[1]}"
        elif [[ $line =~ ^\ \ Max\ severity:\ (.+) ]]; then
            current_severity="${BASH_REMATCH[1]}"
        elif [[ $line =~ ^\ \ Affected\ plugins:\ (.+) ]]; then
            local plugins_str="${BASH_REMATCH[1]}"
            IFS=',' read -ra plugins_arr <<< "$plugins_str"
            current_plugin_count=${#plugins_arr[@]}
        elif [[ $line =~ ^\ \ CVE\ list:\ (.+) ]]; then
            local cve_list="${BASH_REMATCH[1]}"
            IFS=',' read -ra cves <<< "$cve_list"
            for cve in "${cves[@]}"; do
                cve="${cve#"${cve%%[![:space:]]*}"}"
                cve="${cve%"${cve##*[![:space:]]}"}"
                cve_entries+=("$cve|$current_severity|$current_plugin_count|$current_package")
            done
        fi
    done <<< "$poll_output"
    
    if [ ${#cve_entries[@]} -eq 0 ]; then
        echo "No CVEs found from polling."
        echo ""
        echo -n "Enter a CVE ID to create a draft (or 'b' to go back): "
        read -r cve_input
        
        if [ "$cve_input" = "b" ] || [ -z "$cve_input" ]; then
            return
        fi
        
        echo ""
        echo -n "Enter library name (e.g. guzzlehttp/guzzle): "
        read -r lib_input
        
        if [ -z "$lib_input" ]; then
            echo "Library required."
            echo ""
            echo "Press any key to continue..."
            read -r
            return
        fi
        
        echo ""
        php "$SCRIPT_DIR/cve-create-draft.php" "--cve=$cve_input" "--library=$lib_input"
        echo ""
        echo "Press any key to continue..."
        read -r
        return
    fi
    
    echo "Available CVEs:"
    for i in "${!cve_entries[@]}"; do
        local entry="${cve_entries[$i]}"
        local cve="${entry%%|*}"
        local rest="${entry#*|}"
        local severity="${rest%%|*}"
        local rest2="${rest#*|}"
        local plugin_count="${rest2%%|*}"
        echo "  $((i+1))) $cve [severity=$severity] [$plugin_count plugin(s) affected]"
    done
    echo ""
    echo -n "Enter number to generate draft patch (or 'b' to go back, or 'n' for manual entry): "
    read -r selection
    
    if [ "$selection" = "b" ] || [ -z "$selection" ]; then
        return
    fi
    
    if [ "$selection" = "n" ]; then
        echo ""
        echo -n "Enter CVE ID: "
        read -r cve_input
        echo -n "Enter library name: "
        read -r lib_input
        if [ -n "$cve_input" ] && [ -n "$lib_input" ]; then
            php "$SCRIPT_DIR/cve-create-draft.php" "--cve=$cve_input" "--library=$lib_input"
            echo ""
            echo "Now generating patch for $cve_input..."
            php "$SCRIPT_DIR/patch-draft.php" "--cve=$cve_input"
        else
            echo "CVE and library are required."
        fi
        echo ""
        echo "Press any key to continue..."
        read -r
        return
    fi
    
    idx=$((selection - 1))
    if [ "$idx" -ge 0 ] && [ "$idx" -lt "${#cve_entries[@]}" ]; then
        local entry="${cve_entries[$idx]}"
        IFS='|' read -r cve severity plugin_count pkg <<< "$entry"
        
        if [ -z "$cve" ] || [ -z "$pkg" ]; then
            echo "Error: Invalid CVE entry at index $idx"
            echo "Entry: '$entry'"
            echo "CVE: '$cve', Package: '$pkg'"
            echo ""
            echo "Press any key to continue..."
            read -r
            return
        fi
        
        echo ""
        echo "Creating draft for $cve ($pkg)..."
        php "$SCRIPT_DIR/cve-create-draft.php" "--cve=$cve" "--library=$pkg"
        echo ""
        echo "Now generating patch for $cve..."
        php "$SCRIPT_DIR/patch-draft.php" "--cve=$cve"
    else
        echo "Invalid selection."
    fi
    
    echo ""
    echo "Press any key to continue..."
    read -r
}

review_draft() {
    echo ""
    echo "--- Review Draft ---"
    
    mapfile -t drafts < <(php "$SCRIPT_DIR/patch-list-drafts.php" 2>/dev/null | tail -n +3 | head -n -1 | awk '{print $1}')
    
    if [ ${#drafts[@]} -eq 0 ]; then
        echo "No draft patches available for review."
        echo ""
        echo "Press any key to continue..."
        read -r
        return
    fi
    
    echo "Draft patches to review:"
    for i in "${!drafts[@]}"; do
        echo "  $((i+1))) ${drafts[$i]}"
    done
    echo ""
    echo -n "Enter number to review (or 'b' to go back): "
    read -r selection
    
    if [ "$selection" = "b" ] || [ -z "$selection" ]; then
        return
    fi
    
    idx=$((selection - 1))
    if [ "$idx" -ge 0 ] && [ "$idx" -lt "${#drafts[@]}" ]; then
        cve="${drafts[$idx]}"
        echo ""
        php "$SCRIPT_DIR/patch-review.php" "--cve=$cve"
    else
        echo "Invalid selection."
    fi
    
    echo ""
    echo "Press any key to continue..."
    read -r
}

publish_draft() {
    echo ""
    echo "--- Publish Draft ---"
    
    mapfile -t drafts < <(php "$SCRIPT_DIR/patch-list-drafts.php" 2>/dev/null | tail -n +3 | head -n -1 | awk '{print $1}')
    
    if [ ${#drafts[@]} -eq 0 ]; then
        echo "No draft patches available to publish."
        echo ""
        echo "Press any key to continue..."
        read -r
        return
    fi
    
    echo "Draft patches ready to publish:"
    for i in "${!drafts[@]}"; do
        echo "  $((i+1))) ${drafts[$i]}"
    done
    echo ""
    echo -n "Enter number to publish (or 'b' to go back): "
    read -r selection
    
    if [ "$selection" = "b" ] || [ -z "$selection" ]; then
        return
    fi
    
    idx=$((selection - 1))
    if [ "$idx" -ge 0 ] && [ "$idx" -lt "${#drafts[@]}" ]; then
        cve="${drafts[$idx]}"
        echo ""
        echo "Publishing $cve..."
        php "$SCRIPT_DIR/patch-publish.php" "--cve=$cve"
    else
        echo "Invalid selection."
    fi
    
    echo ""
    echo "Press any key to continue..."
    read -r
}

# Main loop
while true; do
    show_menu
    read -r choice
    
    case "$choice" in
        1) poll_cves ;;
        2) list_patches ;;
        3) list_drafts ;;
        4) draft_patch_interactive ;;
        5) review_draft ;;
        6) publish_draft ;;
        7) echo "Exiting."; exit 0 ;;
        *) echo "Invalid option."; sleep 1 ;;
    esac
done
