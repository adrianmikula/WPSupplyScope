<?php

use Brain\Monkey;
use Brain\Monkey\Functions;

class ZipBackupTest extends PHPUnit\Framework\TestCase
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

    public function test_constructor_sets_backup_dir()
    {
        $backup = new WPIDS_ZipBackup();
        $ref = new ReflectionClass($backup);
        $prop = $ref->getProperty('backup_dir');
        $prop->setAccessible(true);

        $expected = WP_CONTENT_DIR . '/wpids-backups/';
        $this->assertSame($expected, $prop->getValue($backup));
    }

    public function test_create_backup_returns_false_when_ziparchive_missing()
    {
        Functions\when('class_exists')->alias(function ($class) {
            return $class === 'ZipArchive' ? false : \class_exists($class);
        });

        $backup = new WPIDS_ZipBackup();
        $this->assertFalse($backup->create_backup());
    }

    public function test_restore_backup_returns_false_when_no_backup_option()
    {
        Functions\when('get_option')->justReturn('');

        $backup = new WPIDS_ZipBackup();
        $this->assertFalse($backup->restore_backup());
    }

    public function test_restore_backup_returns_false_when_backup_file_missing()
    {
        $calls = 0;
        Functions\when('get_option')->alias(function ($key) use (&$calls) {
            $calls++;
            if ($calls === 1) {
                return '/nonexistent/backup.zip';
            }
            return '';
        });
        Functions\when('file_exists')->justReturn(false);

        $backup = new WPIDS_ZipBackup();
        $this->assertFalse($backup->restore_backup());
    }

    /** @dataProvider traversalPaths */
    public function test_is_traversal_path_detects_traversal($path, $expected)
    {
        $backup = new WPIDS_ZipBackup();
        $ref = new ReflectionClass($backup);
        $method = $ref->getMethod('is_traversal_path');
        $method->setAccessible(true);

        $this->assertSame($expected, $method->invoke($backup, $path));
    }

    public static function traversalPaths()
    {
        return [
            'normal path'                => ['vendor/file.php', false],
            'simple dotdot'              => ['../file.php', true],
            'nested dotdot'              => ['vendor/../../file.php', true],
            'multiple dotdot'            => ['a/../../../b', true],
            'absolute path'              => ['/etc/passwd', true],
            'normal subdirectory'        => ['plugins/akismet/file.php', false],
            'dotdot at end'              => ['vendor/..', true],
            'single filename'            => ['readme.txt', false],
            'empty string'               => ['', false],
            'dotdot in middle'           => ['safe/../../etc/passwd', true],
        ];
    }
}
