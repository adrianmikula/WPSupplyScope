<?php
if ( ! defined( 'ABSPATH' ) ) exit;

/**
 * CMSS_Impact_Classifier class.
 *
 * @since 1.0.0
 */
class CMSS_Impact_Classifier {

    const IMPACT_CATEGORIES = array(
        'account_access' => array(
            'label'       => 'Account Access',
            'icon'        => 'dashicons-admin-users',
            'risk_label'  => 'Credential Theft / Session Hijacking',
            'description' => 'Attackers could steal user credentials, hijack admin sessions, or bypass authentication to gain privileged access.',
        ),
        'data_leak' => array(
            'label'       => 'Data Leak',
            'icon'        => 'dashicons-privacy',
            'risk_label'  => 'Sensitive Data Exposure',
            'description' => 'Customer PII, internal source code, API secrets, or business-critical data could be exposed to unauthorized parties.',
        ),
        'financial_theft' => array(
            'label'       => 'Financial Theft',
            'icon'        => 'dashicons-money-alt',
            'risk_label'  => 'Direct Monetary Loss',
            'description' => 'Attackers could skim or divert payments, steal WooCommerce transaction data, commit invoice fraud, or drain financial accounts.',
        ),
        'ransomware' => array(
            'label'       => 'Ransomware / Destruction',
            'icon'        => 'dashicons-shield',
            'risk_label'  => 'File Encryption / Site Destruction',
            'description' => 'Attackers could encrypt site files, delete database tables, or hold your site hostage for ransom.',
        ),
        'outage' => array(
            'label'       => 'Service Outage',
            'icon'        => 'dashicons-clock',
            'risk_label'  => 'Site Downtime / Denial of Service',
            'description' => 'Attackers could crash the site, exhaust server resources, or disable critical plugin functionality.',
        ),
        'defacement' => array(
            'label'       => 'Defacement / Reputation',
            'icon'        => 'dashicons-flag',
            'risk_label'  => 'Visual Manipulation / Malicious Redirects',
            'description' => 'Attackers could alter your site appearance, inject scam content, redirect visitors, or damage brand trust.',
        ),
        'supply_chain' => array(
            'label'       => 'Supply Chain',
            'icon'        => 'dashicons-networking',
            'risk_label'  => 'Third-Party Library Vulnerability',
            'description' => 'Vulnerable third-party libraries bundled with the plugin could compromise your site.',
        ),
    );

    const CVSS_THRESHOLDS = array(
        'critical' => 9.0,
        'high'     => 7.0,
        'medium'   => 4.0,
        'low'      => 0.0,
    );

    private $keyword_rules;

    /**
     * @since 1.0.0
     */
    public function __construct() {
        $this->keyword_rules = $this->build_keyword_rules();
    }

    /**
     * @since 1.0.0
     */
    public function classify_patches( array $patches ): array {
        $classified = array();
        foreach ( $patches as $patch ) {
            $classified[] = $this->classify_single( $patch );
        }
        return $classified;
    }

    /**
     * @since 1.0.0
     */
    public function classify_single( array $patch ): array {
        $description = isset( $patch['description'] ) ? strtolower( $patch['description'] ) : '';
        $cve_id      = isset( $patch['cve_id'] ) ? strtolower( $patch['cve_id'] ) : '';
        $severity    = isset( $patch['severity'] ) ? strtolower( $patch['severity'] ) : '';
        $library     = isset( $patch['library'] ) ? strtolower( $patch['library'] ) : '';
        $text        = $description . ' ' . $cve_id . ' ' . $library;

        $categories = $this->match_categories( $text );
        $risk       = $this->determine_risk( $severity, $categories, $description );

        $patch['business_impact'] = array(
            'categories'    => $categories,
            'risk'          => $risk,
            'top_category'  => ! empty( $categories ) ? $categories[0] : 'data_leak',
        );

        return $patch;
    }

    /**
     * @since 1.0.0
     */
    public function classify_source_findings( string $plugin_dir, string $plugin_slug ): array {
        $findings = array();
        $scanner  = new CMSS_Source_Scanner();
        $results  = $scanner->scan_directory( $plugin_dir );

        foreach ( $results as $result ) {
            $result['plugin']           = $plugin_slug;
            $result['source']           = true;
            $result['business_impact']  = array(
                'categories'   => $result['categories'],
                'risk'         => $result['risk'],
                'top_category' => $result['categories'][0],
            );
            $findings[] = $result;
        }

        return $findings;
    }

    private function match_categories( string $text ): array {
        $matched = array();
        foreach ( $this->keyword_rules as $category => $patterns ) {
            foreach ( $patterns as $pattern ) {
                if ( preg_match( $pattern, $text ) ) {
                    $matched[] = $category;
                    break;
                }
            }
        }
        if ( empty( $matched ) ) {
            $matched[] = 'data_leak';
        }
        return array_values( array_unique( $matched ) );
    }

    private function determine_risk( string $severity, array $categories, string $description ): string {
        $high_impact_cats = array( 'ransomware', 'financial_theft' );
        $has_high_impact  = ! empty( array_intersect( $categories, $high_impact_cats ) );

        if ( $severity === 'critical' || $has_high_impact ) {
            return 'critical';
        }
        if ( $severity === 'high' ) {
            return 'high';
        }
        return 'medium';
    }

    private function build_keyword_rules(): array {
        return array(
            'account_access' => array(
                '/\\b(password|credential|session|auth|bypass|login|oauth|token|jwt|csrf|saml)\\b/i',
                '/\\b(privilege escalation|authentication bypass|account takeover|ato|session fixation)\\b/i',
                '/\\b(redirect_uri|dynamic client registration|issuer binding|bola|idor|broken object level)\\b/i',
                '/\\b(master key|virtual key|permission_callback|abilities api|wp-abilities)\\b/i',
                '/\\b(agent memory|memory poisoning|origin laundering|vector db|vector store|model weight|persistent memory)\\b/i',
            ),
            'data_leak' => array(
                '/\\b(information disclosure|information exposure|path traversal|directory traversal|ssrf|file inclusion)\\b/i',
                '/\\b(sensitive data|data leak|data exposure|pii|personally identifiable)\\b/i',
                '/\\b(serialization|deserialization|xxe|xml external entity)\\b/i',
                '/\\b(memory leak|buffer overread|out of bounds)\\b/i',
                '/\\b(prompt injection|indirect injection|source map|error oracle|stack trace|exfiltration|secrets sprawl|api key|mcp|llm|ai gateway)\\b/i',
                '/\\b(rag|vector (?:db|store|database|embedding)|embedding inversion|document (?:supply[ -]chain )?poison|agent memory|episodic memory|model (?:artifact|weight|supply[ -]chain))\\b/i',
            ),
            'financial_theft' => array(
                '/\\b(payment|invoice|financial|transaction|woocommerce|stripe|paypal|ecommerce|shopping cart)\\b/i',
                '/\\b(price manipulation|order manipulation|refund|payment bypass)\\b/i',
                '/\\b(payment skimming|skimmer|skimming|magecart|credit card|crypto theft|wallet)\\b/i',
                '/\\b(agent memory poisoning|memory entries? steering|persistent agent memory)\\b/i',
            ),
            'ransomware' => array(
                '/\\b(remote code execution|rce|code execution|arbitrary code)\\b/i',
                '/\\b(arbitrary file|file write|file upload|unrestricted upload|zip slip|archive extraction)\\b/i',
                '/\\b(command injection|os command|shell injection|deserialization rce)\\b/i',
                '/\\b(sql injection|sqli|database|query injection)\\b/i',
                '/\\b(supply chain|typosquat|lifecycle script|preinstall|postinstall|cdn hijack|script tampering|schema injection|tool poisoning|worm|subresource integrity)\\b/i',
                '/\\b(trust_remote_code|torch\\.load|model supply[ -]chain|llama\\.cpp|gguf|lora adapter|inference runtime)\\b/i',
            ),
            'outage' => array(
                '/\\b(denial of service|dos|ddos|resource exhaustion|crash|hang|infinite loop)\\b/i',
                '/\\b(memory corruption|segfault|null pointer|assertion)\\b/i',
                '/\\b(rate limit|bot flood|crawler|traffic spike)\\b/i',
            ),
            'defacement' => array(
                '/\\b(cross.site scripting|xss|injection|html injection|javascript injection)\\b/i',
                '/\\b(open redirect|url redirect|malicious redirect|phishing|clickjacking)\\b/i',
                '/\\b(cross.site request forgery|csrf|xsrf)\\b/i',
                '/\\b(content injection|dom clobbering|payload injection)\\b/i',
                '/\\b(rag poisoning|document ingestion|vector store|unicode normalization)\\b/i',
            ),
        );
    }
}


/**
 * CMSS_Source_Scanner class.
 *
 * @since 1.0.0
 */
class CMSS_Source_Scanner {

    const SCAN_PATTERNS = array(
        'secrets' => array(
            'label'      => 'Hardcoded API Key / Secret',
            'risk'       => 'high',
            'categories' => array( 'account_access', 'data_leak' ),
            'patterns'   => array(
                '/AIza[0-9A-Za-z\\-_]{35}/',
                '/sk-proj-[a-zA-Z0-9\\-_]{20,}/',
                '/sk-ant-[a-zA-Z0-9\\-_]{20,}/',
                '/sk_live_[a-zA-Z0-9]{20,}/',
                '/sk-[a-zA-Z0-9]{20,}/',
                '/ghp_[a-zA-Z0-9]{36}/',
                '/gho_[a-zA-Z0-9]{36}/',
                '/ghu_[a-zA-Z0-9]{36}/',
                '/github_pat_[a-zA-Z0-9_]{22,}/',
                '/xox[baprs]-[0-9a-zA-Z\\-]{10,}/',
                '/AKIA[0-9A-Z]{16}/',
                '/LITELLM_MASTER_KEY\\s*[\'"]?\\s*(?:=>|=)\\s*[\'"]?[a-zA-Z0-9_\\-]{8,}/',
            ),
        ),
        'dangerous_code' => array(
            'label'      => 'Dangerous Function Usage',
            'risk'       => 'high',
            'categories' => array( 'ransomware', 'defacement' ),
            'patterns'   => array(
                '/\\beval\\s*\\(\\s*\\$/',
                '/\\bassert\\s*\\(\\s*\\$/',
                '/\\bcreate_function\\s*\\(/',
                '/\\bbase64_decode\\s*\\(\\s*\\$(?:request|post|get|cookie|server)\\b/',
                '/\\bpreg_replace\\s*\\(\\s*\\/[^\\/]+\\/e\\b/',
            ),
        ),
        'insecure_network' => array(
            'label'      => 'Insecure Network Call',
            'risk'       => 'high',
            'categories' => array( 'data_leak', 'defacement' ),
            'patterns'   => array(
                '/\\bwp_remote_(?:get|post|request)\\s*\\(\\s*["\\\']http:\\/\\//i',
                '/\\bfile_get_contents\\s*\\(\\s*["\\\']http:\\/\\//i',
            ),
        ),
        'cdn_no_sri' => array(
            'label'      => 'External Script Missing SRI',
            'risk'       => 'critical',
            'categories' => array( 'ransomware', 'financial_theft', 'data_leak', 'defacement' ),
            'patterns'   => array(
                '/<script\\b(?=[^>]*\\s+src\\s*=\\s*["\\\']https?:\\/\\/)(?![^>]*\\s+integrity\\s*=\\s*(?:["\\\']\\s*(?:sha256|sha384|sha512)-[A-Za-z0-9+\\/=]+(?:\\s+(?:sha256|sha384|sha512)-[A-Za-z0-9+\\/=]+)*\\s*["\\\']|(?:sha256|sha384|sha512)-[A-Za-z0-9+\\/=]+(?=\\s|>|\\/)))[^>]*>/i',
            ),
        ),
        'ai_agent_surface' => array(
            'label'      => 'AI / Agentic Execution Surface Risk',
            'risk'       => 'critical',
            'categories' => array( 'account_access', 'data_leak', 'ransomware' ),
            'patterns'   => array(
                '/\\bwp_register_ability\\s*\\([\\s\\S]{0,600}?[\'"]permission_callback[\'"]\\s*=>\\s*[\'"]__return_true[\'"]/i',
                '/\\b(?:curl|wget)\\s+[^\\n;]{5,}\\|\\s*(?:sh|bash)\\b/i',
                '/[\'"](?:system_prompt|prompt|messages)[\'"]\\s*=>[\\s\\S]{0,120}?\\$(?:_GET|_POST|_REQUEST)\\b/',
            ),
        ),
        'admin_conditioned_payload' => array(
            'label'      => 'Admin-Conditioned / Sandbox-Evasion Payload',
            'risk'       => 'high',
            'categories' => array( 'ransomware', 'data_leak', 'defacement' ),
            'patterns'   => array(
                '/navigator\\.webdriver\\b/',
                '/wordpress_logged_in_[\\s\\S]{0,200}?(?:createElement|eval\\s*\\(|atob\\s*\\()/i',
            ),
        ),
        'model_artifact_supply_chain' => array(
            'label'      => 'Model Artifact / Inference Runtime Supply Chain Risk',
            'risk'       => 'future',
            'categories' => array( 'ransomware', 'data_leak', 'account_access' ),
            'patterns'   => array(
                '/trust_remote_code\\s*=\\s*True/i',
                '/\\bweights_only\\s*=\\s*False\\b/i',
                '/\\btorch\\.load\\s*\\((?:(?!weights_only\\s*=\\s*True)[^()])*\\)/i',
                '/\\b(?:pickle|joblib|dill)\\.loads?\\s*\\(/i',
                '/\\b(?:from_pretrained|hf_hub_download|snapshot_download)\\s*\\((?:(?!revision|commit_hash|pinned)[^()])*\\)/i',
                '/["\'][^"\']+\\.(?:gguf|pkl|pickle|pth?|bin)["\']/i',
            ),
        ),
        'rag_vector_store' => array(
            'label'      => 'RAG / Vector Store Protection Gap',
            'risk'       => 'future',
            'categories' => array( 'data_leak', 'account_access', 'defacement' ),
            'patterns'   => array(
                '/\\b(?:qdrant|weaviate|chromadb?|milvus|pgvector|pinecone|marqo|lancedb)\\w*\\b/i',
                '/\\b(?:similarity_search|similarity_search_with_score|vectorstore|vector_store)\\w*\\s*\\(/i',
                '/["\'](?:https?:)?\\/\\/[^"\']*(?:qdrant|chroma|weaviate|milvus|pgvector|pinecone|ollama)[^"\']*["\']/i',
            ),
        ),
        'agent_memory_isolation' => array(
            'label'      => 'Persistent Agent Memory Isolation Risk',
            'risk'       => 'future',
            'categories' => array( 'account_access', 'financial_theft', 'data_leak' ),
            'patterns'   => array(
                '/\\b(?:mem0|zep[_-](?:cloud|python|ai)|MemorySaver|PostgresSaver|SqliteSaver|ConversationSummaryMemory|VectorStoreRetrieverMemory|agent_memory|episodic_memory)\\b/i',
                '/\\b(?:memory\\.add|save_context|upsert_memory|put_checkpoint|store_memory)\\s*\\(/i',
            ),
        ),
    );

    /**
     * @since 1.0.0
     */
    public function scan_directory( string $plugin_dir ): array {
        $findings   = array();
        $php_files  = $this->find_php_files( $plugin_dir, 3 );

        foreach ( $php_files as $file ) {
            $relative  = str_replace( $plugin_dir, '', $file );
            $content   = file_get_contents( $file );
            if ( $content === false ) {
                continue;
            }

            $findings = array_merge( $findings, $this->scan_content( $content, $relative ) );
        }

        return $findings;
    }

    private function scan_content( string $content, string $relative_path ): array {
        $findings = array();
        foreach ( self::SCAN_PATTERNS as $type => $config ) {
            foreach ( $config['patterns'] as $pattern ) {
                if ( preg_match( $pattern, $content, $matches ) ) {
                    $match     = $matches[0];
                    $truncated = strlen( $match ) > 40 ? substr( $match, 0, 37 ) . '...' : $match;
                    $findings[] = array(
                        'type'        => $type,
                        'label'       => $config['label'],
                        'risk'        => $config['risk'],
                        'categories'  => $config['categories'],
                        'description' => sprintf(
                            '%s detected in %s (matched: %s)',
                            $config['label'],
                            $relative_path,
                            $truncated
                        ),
                        'file'        => $relative_path,
                        'match'       => $truncated,
                    );
                    break;
                }
            }
        }

        if (
            ! $this->has_finding_type( $findings, 'cdn_no_sri' )
            && preg_match_all( '/\\bwp_(?:enqueue|register)_script\\s*\\(\\s*[\'"]([^\'"]+)[\'"]\\s*,\\s*[\'"]https?:\\/\\/[^\'"]+[\'"]/i', $content, $enqueue_matches, PREG_SET_ORDER )
        ) {
            $has_sri_filter = (bool) preg_match( '/\\b(?:script_loader_tag|wp_script_attributes)\\b/i', $content );
            $unprotected_match = null;

            if ( ! $has_sri_filter ) {
                $unprotected_match = $enqueue_matches[0][0];
            } elseif ( count( $enqueue_matches ) > 1 ) {
                $outside_enqueues = preg_replace( '/\\bwp_(?:enqueue|register)_script\\s*\\((?:\\([^()]*\\)|[^();{])*\\)/i', '', $content );
                $referenced       = array();
                foreach ( $enqueue_matches as $em ) {
                    $handle = $em[1];
                    $referenced[ $handle ] = (bool) preg_match( '/[\'"]' . preg_quote( $handle, '/' ) . '[\'"]/', $outside_enqueues );
                }
                if ( in_array( true, $referenced, true ) ) {
                    foreach ( $enqueue_matches as $em ) {
                        if ( ! $referenced[ $em[1] ] ) {
                            $unprotected_match = $em[0];
                            break;
                        }
                    }
                }
            }

            if ( $unprotected_match !== null ) {
                $match     = $unprotected_match;
                $truncated = strlen( $match ) > 40 ? substr( $match, 0, 37 ) . '...' : $match;
                $config    = self::SCAN_PATTERNS['cdn_no_sri'];
                $findings[] = array(
                    'type'        => 'cdn_no_sri',
                    'label'       => $config['label'],
                    'risk'        => $config['risk'],
                    'categories'  => $config['categories'],
                    'description' => sprintf(
                        '%s detected in %s (matched: %s)',
                        $config['label'],
                        $relative_path,
                        $truncated
                    ),
                    'file'        => $relative_path,
                    'match'       => $truncated,
                );
            }
        }

        return $findings;
    }

    private function has_finding_type( array $findings, string $type ): bool {
        foreach ( $findings as $finding ) {
            if ( isset( $finding['type'] ) && $finding['type'] === $type ) {
                return true;
            }
        }
        return false;
    }

    private function find_php_files( string $dir, int $max_depth ): array {
        return cmss_find_files( $dir, $max_depth, array( 'php' ), true );
    }
}
