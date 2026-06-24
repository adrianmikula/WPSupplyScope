<?php

class DiffTest extends PHPUnit\Framework\TestCase
{
    public function test_diff_line_ratio_returns_zero_for_identical_content()
    {
        $original = "line1\nline2\nline3\n";
        $patched  = "line1\nline2\nline3\n";

        $diff    = wpids_diff_from_strings($original, $patched, 'test.php');
        $ratio   = wpids_diff_line_ratio($diff, 3);

        $this->assertEquals(0.0, $ratio);
    }

    public function test_diff_line_ratio_counts_actual_changes()
    {
        $original = "line1\nline2\nline3\n";
        $patched  = "line1\nnewline2\nline3\n";

        $diff    = wpids_diff_from_strings($original, $patched, 'test.php');
        $ratio   = wpids_diff_line_ratio($diff, 3);

        $this->assertGreaterThan(0, $ratio);
        $this->assertLessThanOrEqual(1.0, $ratio);
    }

    public function test_diff_line_ratio_with_concrete_diff_string()
    {
        $diff = "-- a/test.php\n+++ b/test.php\n@@ -2,2 +2,2 @@\n context\n-old\n+new\n context\n";

        $ratio = wpids_diff_line_ratio($diff, 10);

        $this->assertGreaterThan(0, $ratio);
        $this->assertEquals(2 / 10, $ratio);
    }

    public function test_diff_line_ratio_returns_zero_for_zero_source_lines_empty_diff()
    {
        $diff = "--- test.php\n+++ test.php\n";

        $ratio = wpids_diff_line_ratio($diff, 0);

        $this->assertEquals(0.0, $ratio);
    }

    public function test_generate_unified_diff_produces_valid_format()
    {
        $original = ['<?php', 'function foo() {', '    return 1;', '}'];
        $patched  = ['<?php', 'function foo() {', '    return 2;', '}'];

        $diff = wpids_generate_unified_diff($original, $patched, 'src/Foo.php');

        $this->assertStringContainsString('--- src/Foo.php (vulnerable)', $diff);
        $this->assertStringContainsString('+++ src/Foo.php (patched)', $diff);
        $this->assertStringContainsString("@@", $diff);
        $this->assertStringContainsString("-    return 1;", $diff);
        $this->assertStringContainsString("+    return 2;", $diff);
    }

    public function test_generate_unified_diff_is_empty_for_identical_inputs()
    {
        $original = ['line1', 'line2', 'line3'];
        $patched  = ['line1', 'line2', 'line3'];

        $diff = wpids_generate_unified_diff($original, $patched, 'test.php');

        $this->assertStringNotContainsString("@@", $diff);
    }

    public function test_generate_unified_diff_handles_multiple_hunks()
    {
        $original = ['line1', 'old1', 'line2', 'old2', 'line3'];
        $patched  = ['line1', 'new1', 'line2', 'new2', 'line3'];

        $diff = wpids_generate_unified_diff($original, $patched, 'test.php');

        $this->assertGreaterThanOrEqual(1, preg_match_all("/@@/", $diff));
        $this->assertStringContainsString("-old1", $diff);
        $this->assertStringContainsString("+new1", $diff);
        $this->assertStringContainsString("-old2", $diff);
        $this->assertStringContainsString("+new2", $diff);
    }
}
