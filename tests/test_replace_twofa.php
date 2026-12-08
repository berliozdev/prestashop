<?php
/**
 * Tests du remplacement d'un module tiers de double authentification par
 * berlioz_2fa : désinstallation sans suppression des fichiers, puis
 * réinstallation depuis ces fichiers (annulation).
 * Exécution : php tests/test_replace_twofa.php
 */
define('_PS_VERSION_', '8.0.0');
define('_PS_ROOT_DIR_', sys_get_temp_dir() . '/berlioz_replace_' . getmypid());
define('_PS_MODULE_DIR_', _PS_ROOT_DIR_ . '/modules/');

// Stub de Module : état installé en mémoire, compte les appels.
class Module
{
    public static $installed = [];
    public static $calls = [];
    public $name;

    public function __construct($name)
    {
        $this->name = $name;
    }

    public static function isInstalled($name)
    {
        return !empty(self::$installed[$name]);
    }

    public static function getInstanceByName($name)
    {
        return new self($name);
    }

    public function install()
    {
        self::$calls[] = 'install:' . $this->name;
        self::$installed[$this->name] = true;
        return true;
    }

    public function uninstall()
    {
        self::$calls[] = 'uninstall:' . $this->name;
        self::$installed[$this->name] = false;
        return true;
    }
}

require __DIR__ . '/../berliozdev/classes/BerliozCompat.php';
require __DIR__ . '/../berliozdev/classes/BerliozBackoffice.php';
require __DIR__ . '/../berliozdev/classes/BerliozInstaller.php';

$failures = 0;
function check(string $name, bool $ok, string $detail = ''): void
{
    global $failures;
    if ($ok) {
        echo "ok: {$name}\n";
    } else {
        ++$failures;
        echo "ÉCHEC: {$name}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
}

$dir = _PS_MODULE_DIR_ . 'admintwofa';
@mkdir($dir, 0777, true);
file_put_contents($dir . '/admintwofa.php', "<?php\n");
Module::$installed['admintwofa'] = true;

$r = BerliozBackoffice::run(['op' => 'uninstall_module',
    'params' => ['module_name' => 'admintwofa']]);
check('admintwofa désinstallé', $r['ok'] === true
    && Module::isInstalled('admintwofa') === false, json_encode($r));
check('fichiers d\'admintwofa conservés', is_file($dir . '/admintwofa.php')
    && !empty($r['files_kept']));
check('annulation = reinstall_module', isset($r['undo'])
    && $r['undo']['op'] === 'reinstall_module'
    && $r['undo']['params']['module_name'] === 'admintwofa');

$r = BerliozBackoffice::run(['op' => 'uninstall_module',
    'params' => ['module' => 'admintwofa']]);
check('désinstallation idempotente', $r['ok'] === true && !empty($r['noop']));

$r = BerliozBackoffice::run(['op' => 'reinstall_module',
    'params' => ['module_name' => 'admintwofa']]);
check('admintwofa réinstallé depuis ses fichiers', $r['ok'] === true
    && Module::isInstalled('admintwofa') === true, json_encode($r));

$r = BerliozBackoffice::run(['op' => 'reinstall_module',
    'params' => ['module_name' => 'admintwofa']]);
check('réinstallation idempotente', $r['ok'] === true && !empty($r['noop']));

Module::$installed['admintwofa'] = false;
unlink($dir . '/admintwofa.php');
$r = BerliozBackoffice::run(['op' => 'reinstall_module',
    'params' => ['module_name' => 'admintwofa']]);
check('réinstallation sans fichiers -> 409', $r['ok'] === false
    && $r['status'] === 409 && $r['error'] === 'module_files_missing');

@rmdir($dir);
@rmdir(_PS_MODULE_DIR_);
@rmdir(_PS_ROOT_DIR_);

exit($failures === 0 ? 0 : 1);
