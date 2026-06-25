<?php

use PhpParser\BuilderFactory;
use PhpParser\Error;
use PhpParser\Node;
use PhpParser\NodeDumper;
use PhpParser\ParserFactory;
use PhpParser\PhpVersion;

class AstValidationResult
{
    public bool $passed;
    public string $message;
    public array $details;
    public ?Node\Stmt\Class_ $originalRootClass;
    public ?Node\Stmt\Class_ $patchedRootClass;

    public function __construct(bool $passed, string $message, array $details = [])
    {
        $this->passed = $passed;
        $this->message = $message;
        $this->details = $details;
    }

    public static function fail(string $message, array $details = []): self
    {
        return new self(false, $message, $details);
    }

    public static function pass(string $message = 'OK', array $details = []): self
    {
        return new self(true, $message, $details);
    }
}

function wpids_parse_php(string $code, string $filePath): ?Node\Stmt\Class_
{
    try {
        $parser = (new ParserFactory)->createForHostVersion();
        $stmts = $parser->parse($code);

        if ($stmts === null) {
            return null;
        }

        $classes = [];
        $nodeFinder = new \PhpParser\NodeFinder();
        $classes = $nodeFinder->findInstanceOf($stmts, Node\Stmt\Class_::class);

        return $classes[0] ?? null;
    } catch (Error $e) {
        return null;
    }
}

function wpids_count_nodes(Node $node, string $class): int
{
    $count = 0;
    $nodeFinder = new \PhpParser\NodeFinder();
    $found = $nodeFinder->findInstanceOf($node, $class);

    return count($found);
}

function wpids_validate_patch_ast(string $originalContent, string $patchedContent, string $filePath): AstValidationResult
{
    $parser = (new ParserFactory)->createForHostVersion();

    $originalStmts = null;
    $patchedStmts = null;

    try {
        $originalStmts = $parser->parse($originalContent);
    } catch (Error $e) {
        return AstValidationResult::fail('Original file has a parse error: ' . $e->getMessage(), [
            'file' => $filePath,
            'stage' => 'original',
        ]);
    }

    try {
        $patchedStmts = $parser->parse($patchedContent);
    } catch (Error $e) {
        return AstValidationResult::fail('Patched file has a parse error (patch produced invalid PHP): ' . $e->getMessage(), [
            'file' => $filePath,
            'stage' => 'patched',
        ]);
    }

    $nodeFinder = new \PhpParser\NodeFinder();

    $originalClasses = $nodeFinder->findInstanceOf($originalStmts, Node\Stmt\Class_::class);
    $patchedClasses = $nodeFinder->findInstanceOf($patchedStmts, Node\Stmt\Class_::class);

    $originalFnCount = count($nodeFinder->findInstanceOf($originalStmts, Node\Stmt\Function_::class));
    $patchedFnCount = count($nodeFinder->findInstanceOf($patchedStmts, Node\Stmt\Function_::class));

    $originalMethodCount = count($nodeFinder->findInstanceOf($originalStmts, Node\Stmt\ClassMethod::class));
    $patchedMethodCount = count($nodeFinder->findInstanceOf($patchedStmts, Node\Stmt\ClassMethod::class));

    if (count($originalClasses) !== count($patchedClasses)) {
        return AstValidationResult::fail('Class count mismatch', [
            'original_classes' => count($originalClasses),
            'patched_classes' => count($patchedClasses),
        ]);
    }

    if ($originalFnCount !== $patchedFnCount) {
        return AstValidationResult::fail('Top-level function count mismatch', [
            'original' => $originalFnCount,
            'patched' => $patchedFnCount,
        ]);
    }

    if ($originalMethodCount !== $patchedMethodCount) {
        return AstValidationResult::fail('Class method count mismatch', [
            'original' => $originalMethodCount,
            'patched' => $patchedMethodCount,
        ]);
    }

    $originalTokenCount = substr_count($originalContent, "\n") + 1;
    $patchedTokenCount = substr_count($patchedContent, "\n") + 1;
    $deltaRatio = abs($patchedTokenCount - $originalTokenCount) / max($originalTokenCount, 1);

    if ($deltaRatio > 0.80) {
        return AstValidationResult::fail('Patched file is unreasonably different in size', [
            'original_lines' => $originalTokenCount,
            'patched_lines' => $patchedTokenCount,
            'delta_ratio' => round($deltaRatio, 4),
        ]);
    }

    return AstValidationResult::pass('AST structurally valid', [
        'original_classes' => count($originalClasses),
        'original_functions' => $originalFnCount,
        'original_methods' => $originalMethodCount,
    ]);
}

function wpids_get_function_node_names(Node\Stmt\Class_ $classNode): array
{
    $names = [];
    foreach ($classNode->stmts as $stmt) {
        if ($stmt instanceof Node\Stmt\ClassMethod) {
            $names[] = '$->' . $stmt->name->toString();
        } elseif ($stmt instanceof Node\Stmt\Property) {
            foreach ($stmt->props as $prop) {
                $names[] = '$->' . $prop->name->toString();
            }
        }
    }

    return $names;
}

function wpids_find_function_by_name(Node\Stmt\Class_ $classNode, string $methodName): ?Node\Stmt\ClassMethod
{
    foreach ($classNode->stmts as $stmt) {
        if ($stmt instanceof Node\Stmt\ClassMethod && $stmt->name->toString() === $methodName) {
            return $stmt;
        }
    }

    return null;
}
