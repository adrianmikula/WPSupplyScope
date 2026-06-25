<?php

use Brain\Monkey;
use Brain\Monkey\Functions;
use PhpParser\Node;
use PhpParser\ParserFactory;

require_once __DIR__ . '/lib/ast-validator.php';

class PatchAstValidationTest extends PHPUnit\Framework\TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Monkey\setUp();
    }

    protected function tearDown(): void
    {
        Monkey\tearDown();
        parent::tearDown();
    }

    public function test_valid_php_passes_ast_validation()
    {
        $original = file_get_contents(__DIR__ . '/_fixtures/plugins/ast-test-plugin/ast-test-plugin.php');
        $result = wpids_validate_patch_ast($original, $original, 'ast-test-plugin.php');

        $this->assertTrue($result->passed);
        $this->assertStringContainsString('structurally valid', $result->message);
    }

    public function test_syntax_error_in_patched_content_fails_validation()
    {
        $original = '<?php class Foo { public function bar() { return 1; } }';
        $patched  = '<?php class Foo { public function bar() { return 1; ';

        $result = wpids_validate_patch_ast($original, $patched, 'test.php');

        $this->assertFalse($result->passed);
        $this->assertStringContainsString('parse error', $result->message);
    }

    public function test_missing_class_in_patch_fails_validation()
    {
        $original = '<?php class Foo { public function bar() { return 1; } } class Bar { public function baz() { return 2; } }';
        $patched  = '<?php class Foo { public function bar() { return 1; } }';

        $result = wpids_validate_patch_ast($original, $patched, 'test.php');

        $this->assertFalse($result->passed);
        $this->assertStringContainsString('Class count mismatch', $result->message);
    }

    public function test_missing_method_in_patch_fails_validation()
    {
        $original = '<?php class Foo { public function bar() { return 1; } public function baz() { return 2; } }';
        $patched  = '<?php class Foo { public function bar() { return 1; } }';

        $result = wpids_validate_patch_ast($original, $patched, 'test.php');

        $this->assertFalse($result->passed);
        $this->assertStringContainsString('method count mismatch', $result->message);
    }

    public function test_oversized_patch_fails_validation()
    {
        $original = '<?php class Foo { public function bar() { return 1; } }';
        $patched  = $original . str_repeat("\n/* padding */", 100);

        $result = wpids_validate_patch_ast($original, $patched, 'test.php');

        $this->assertFalse($result->passed);
        $this->assertStringContainsString('unreasonably different', $result->message);
    }

    public function test_small_replace_patch_passes_ast_validation()
    {
        $original = '<?php class Foo { public function bar() { return 1; } }';
        $patched  = '<?php class Foo { public function bar() { return 2; } }';

        $result = wpids_validate_patch_ast($original, $patched, 'test.php');

        $this->assertTrue($result->passed);
        $this->assertStringContainsString('structurally valid', $result->message);
    }

    public function test_diff_patch_produces_valid_ast()
    {
        $originalCode = file_get_contents(__DIR__ . '/_fixtures/plugins/ast-test-plugin/ast-test-plugin.php');
        $originalLines = explode("\n", $originalCode);

        $patchedLines = $originalLines;
        foreach ($patchedLines as $idx => $line) {
            if (strpos($line, 'Bearer ') !== false) {
                $patchedLines[$idx] = str_replace('Bearer ', 'Basic ', $patchedLines[$idx]);
                break;
            }
        }

        $patched = implode("\n", $patchedLines);

        $result = wpids_validate_patch_ast($originalCode, $patched, 'ast-test-plugin.php');

        $this->assertTrue($result->passed, $result->message);
        $this->assertStringContainsString('structurally valid', $result->message);
    }

    public function test_get_function_node_names_lists_methods()
    {
        $code = '<?php class Foo { public function bar() {} private function baz() {} public $prop; }';
        $class = wpids_parse_php($code, 'test.php');

        $this->assertNotNull($class);
        $names = wpids_get_function_node_names($class);

        $this->assertContains('$->bar', $names);
        $this->assertContains('$->baz', $names);
        $this->assertContains('$->prop', $names);
    }

    public function test_find_function_by_name_returns_method_node()
    {
        $code = '<?php class Foo { public function bar() { return 1; } public function baz() { return 2; } }';
        $class = wpids_parse_php($code, 'test.php');

        $this->assertNotNull($class);
        $method = wpids_find_function_by_name($class, 'baz');

        $this->assertNotNull($method);
        $this->assertInstanceOf(Node\Stmt\ClassMethod::class, $method);
        $this->assertEquals('baz', $method->name->toString());
    }

    public function test_empty_patched_content_fails_validation()
    {
        $original = '<?php class Foo { public function bar() { return 1; } }';
        $patched  = '<?php class Foo { public function bar() { return 1; ';

        $result = wpids_validate_patch_ast($original, $patched, 'test.php');

        $this->assertFalse($result->passed);
        $this->assertStringContainsString('parse error', $result->message);
    }

    public function test_non_php_content_fails_validation()
    {
        $original = '<?php class Foo { public function bar() { return 1; } }';
        $patched  = '#!/bin/bash\necho hello world';

        $result = wpids_validate_patch_ast($original, $patched, 'test.php');

        $this->assertFalse($result->passed);
    }

    public function test_ast_validation_reports_class_count_details()
    {
        $original = '<?php class Alpha {} class Beta {}';
        $patched  = '<?php class Alpha {}';

        $result = wpids_validate_patch_ast($original, $patched, 'test.php');

        $this->assertFalse($result->passed);
        $this->assertArrayHasKey('original_classes', $result->details);
        $this->assertArrayHasKey('patched_classes', $result->details);
        $this->assertEquals(2, $result->details['original_classes']);
        $this->assertEquals(1, $result->details['patched_classes']);
    }

    public function test_ast_validation_reports_size_delta()
    {
        $original = '<?php class Foo { public function bar() { return 1; } }';
        $patched  = '<?php class Foo { public function bar() { return 2; } }' . str_repeat("\n", 200);

        $result = wpids_validate_patch_ast($original, $patched, 'test.php');

        $this->assertFalse($result->passed);
        $this->assertArrayHasKey('delta_ratio', $result->details);
        $this->assertGreaterThan(0.80, $result->details['delta_ratio']);
    }

    public function test_adding_a_method_fails_class_method_count_check()
    {
        $original = '<?php class Foo { public function bar() { return 1; } }';
        $patched  = '<?php class Foo { public function bar() { return 1; } public function baz() { return 2; } }';

        $result = wpids_validate_patch_ast($original, $patched, 'test.php');

        $this->assertFalse($result->passed);
        $this->assertStringContainsString('method count mismatch', $result->message);
    }

    public function test_fixture_file_is_valid_php()
    {
        $code = file_get_contents(__DIR__ . '/_fixtures/plugins/ast-test-plugin/ast-test-plugin.php');

        $parser = (new ParserFactory)->createForHostVersion();
        $stmts = $parser->parse($code);

        $this->assertNotNull($stmts);

        $nodeFinder = new \PhpParser\NodeFinder();
        $classes = $nodeFinder->findInstanceOf($stmts, Node\Stmt\Class_::class);

        $this->assertNotEmpty($classes);
        $this->assertEquals('AstTest_Plugin', $classes[0]->name->toString());
    }
}
