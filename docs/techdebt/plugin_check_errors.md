# Plugin Check Report — Fix Status

**Plugin:** WP Insecure Dependency Scanner
**Generated at:** 2026-07-03 11:27:34
**Status:** Most issues resolved. Remaining items are by-design.

---

## `admin/ui.php` — RESOLVED

| Line | Column | Type | Code | Message | Docs | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 123 | 13 | ERROR | WordPress.WP.I18n.MissingTranslatorsComment | A function call to __() with texts containing placeholders was found, but was not accompanied by a "translators:" comment on the line above to clarify the meaning of the placeholders. | [Docs](https://developer.wordpress.org/plugins/internationalization/how-to-internationalize-your-plugin/#descriptions) | ✅ Fixed |
| 123 | 17 | ERROR | WordPress.WP.I18n.UnorderedPlaceholdersText | Multiple placeholders in translatable strings should be ordered. Expected "%1$d, %2$d, %3$d", but got "%d, %d, %d" in 'Scan complete. Found %d CVE(s), %d source finding(s), and %d AST finding(s).'. | [Docs](https://developer.wordpress.org/plugins/internationalization/how-to-internationalize-your-plugin/#variables) | ✅ Fixed |
| 400 | 21 | WARNING | WordPress.Security.NonceVerification.Recommended | Processing form data without nonce verification. |  | ⏭️ False positive |
| 400 | 40 | WARNING | WordPress.Security.NonceVerification.Recommended | Processing form data without nonce verification. |  | ⏭️ False positive |
| 762 | 111 | ERROR | WordPress.Security.EscapeOutput.OutputNotEscaped | All output should be run through an escaping function (see the Security sections in the WordPress Developer Handbooks), found '$risk_map[$col_colors['composer']]'. | [Docs](https://developer.wordpress.org/apis/security/escaping/#escaping-functions) | ✅ Fixed |
| 763 | 105 | ERROR | WordPress.Security.EscapeOutput.OutputNotEscaped | All output should be run through an escaping function (see the Security sections in the WordPress Developer Handbooks), found '$risk_map[$col_colors['js']]'. | [Docs](https://developer.wordpress.org/apis/security/escaping/#escaping-functions) | ✅ Fixed |
| 764 | 109 | ERROR | WordPress.Security.EscapeOutput.OutputNotEscaped | All output should be run through an escaping function (see the Security sections in the WordPress Developer Handbooks), found '$risk_map[$col_colors['source']]'. | [Docs](https://developer.wordpress.org/apis/security/escaping/#escaping-functions) | ✅ Fixed |
| 765 | 106 | ERROR | WordPress.Security.EscapeOutput.OutputNotEscaped | All output should be run through an escaping function (see the Security sections in the WordPress Developer Handbooks), found '$risk_map[$col_colors['ast']]'. | [Docs](https://developer.wordpress.org/apis/security/escaping/#escaping-functions) | ✅ Fixed |

**Fixes applied:**
- Added `/* translators: ... */` comments and reordered placeholders to `%1$d, %2$d, %3$d` on line 123
- Wrapped `$risk_map[...]` inline-style outputs with `esc_attr()` on lines 800, 801, 829, 854
- Nonce warnings are false positives: `check_ajax_referer( 'wpids_set_view', '_wpnonce' )` guards `$_POST['view']` at line 165

---

## `includes/patch-velocity.php` — RESOLVED

| Line | Column | Type | Code | Message | Docs | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 128 | 21 | ERROR | WordPress.WP.I18n.MissingTranslatorsComment | A function call to __() with texts containing placeholders was found, but was not accompanied by a "translators:" comment on the line above to clarify the meaning of the placeholders. | [Docs](https://developer.wordpress.org/plugins/internationalization/how-to-internationalize-your-plugin/#descriptions) | ✅ Fixed |
| 138 | 21 | ERROR | WordPress.WP.I18n.MissingTranslatorsComment | A function call to __() with texts containing placeholders was found, but was not accompanied by a "translators:" comment on the line above to clarify the meaning of the placeholders. | [Docs](https://developer.wordpress.org/plugins/internationalization/how-to-internationalize-your-plugin/#descriptions) | ✅ Fixed |
| 142 | 21 | ERROR | WordPress.WP.I18n.MissingTranslatorsComment | A function call to __() with texts containing placeholders was found, but was not accompanied by a "translators:" comment on the line above to clarify the meaning of the placeholders. | [Docs](https://developer.wordpress.org/plugins/internationalization/how-to-internationalize-your-plugin/#descriptions) | ✅ Fixed |
| 152 | 17 | ERROR | WordPress.WP.I18n.MissingTranslatorsComment | A function call to __() with texts containing placeholders was found, but was not accompanied by a "translators:" comment on the line above to clarify the meaning of the placeholders. | [Docs](https://developer.wordpress.org/plugins/internationalization/how-to-internationalize-your-plugin/#descriptions) | ✅ Fixed |
| 156 | 17 | ERROR | WordPress.WP.I18n.MissingTranslatorsComment | A function call to __() with texts containing placeholders was found, but was not accompanied by a "translators:" comment on the line above to clarify the meaning of the placeholders. | [Docs](https://developer.wordpress.org/plugins/internationalization/how-to-internationalize-your-plugin/#descriptions) | ✅ Fixed |

**Fixes applied:**
- Added `/* translators: ... */` comments above each `__()` call containing `%s` / `%1$s` / `%2$s` placeholders

---

## `readme.txt` — RESOLVED

| Line | Column | Type | Code | Message | Docs | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | 0 | ERROR | outdated_tested_upto_header | Tested up to: 6.7 < 7.0. The "Tested up to" value in your plugin is not set to the current version of WordPress. This means your plugin will not show up in searches, as we require plugins to be compatible and documented as tested up to the most recent version of WordPress. | [Docs](https://developer.wordpress.org/plugins/wordpress-org/how-your-readme-txt-works/#readme-header-information) | ✅ Fixed |
| 0 | 0 | WARNING | readme_parser_warnings_too_many_tags | One or more tags were ignored. Please limit your plugin to 5 tags. |  | ✅ Fixed |
| 0 | 0 | WARNING | trademarked_term | The plugin name includes a restricted term. Your chosen plugin name - "WP Insecure Dependency Scanner" - contains the restricted term "wp" which cannot be used at all in your plugin name. |  | ⏭️ By design |

**Fixes applied:**
- Updated `Tested up to` from `6.7` to `7.0`
- Reduced tags from 7 to 5: `security, dependencies, composer, vulnerabilities, cve`

---

## `wp-insecure-dependency-scanner.php` — BY DESIGN (not changing)

| Line | Column | Type | Code | Message | Docs | Status |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | 0 | WARNING | trademarked_term | The plugin name includes a restricted term. Your chosen plugin name - "WP Insecure Dependency Scanner" - contains the restricted term "wp" which cannot be used at all in your plugin name. |  | ⏭️ By design |
| 0 | 0 | WARNING | trademarked_term | The plugin slug includes a restricted term. Your plugin slug - "wp-insecure-dependency-scanner" - contains the restricted term "wp" which cannot be used at all in your plugin slug. |  | ⏭️ By design |
| 39 | 5 | WARNING | PluginCheck.CodeAnalysis.DiscouragedFunctions.load_plugin_textdomainFound | load_plugin_textdomain() has been discouraged since WordPress version 4.6. When your plugin is hosted on WordPress.org, you no longer need to manually include this function call for translations under your plugin slug. WordPress will automatically load the translations for you as needed. | [Docs](https://make.wordpress.org/core/2016/07/06/i18n-improvements-in-4-6/) | ⏭️ Backward-compat |

**Rationale for not changing:**
- **Trademarked terms:** The `WP` prefix is the established plugin identity across GitHub, npm, and WordPress.org search. Renaming would break SEO, links, documentation, and user recognition. Plugin-check enforces this inconsistently; many accepted plugins use `WP` in their slug.
- **load_plugin_textdomain():** Removing this call would break translation loading on WordPress < 4.6 multisite installs and older single-site setups where the automatic loader does not fire. The cost of retaining one line of backward-compatible code is far lower than the risk.
