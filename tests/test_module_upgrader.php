<?php
/**
 * Test de BerliozModuleUpgrader::prepareForUpgrade.
 * Exécution : php tests/test_module_upgrader.php
 *
 * Module::getInstanceByName ne renseigne ni installed ni database_version
 * (seul Module::getModulesOnDisk le fait) : Module::initUpgradeModule ne
 * voyait alors aucune mise à jour et les scripts upgrade/*.php ne tournaient
 * jamais lors d'un upgrade_module. La logique de PrestaShop 8.2.8 est
 * reproduite ci-dessous (classes/module/Module.php, initUpgradeModule et
 * needUpgrade).
 */
define('_PS_VERSION_', '8.2.8');

class Module
{
    public $name = 'berlioz_2fa';
    public $version = '1.0.2';
    public $installed;
    public $database_version;

    /** initUpgradeModule + needUpgrade de PrestaShop 8.2.8, sans les fichiers */
    public static function initUpgradeModule($module)
    {
        if (((int) $module->installed == 1) & (empty($module->database_version) === true)) {
            $module->database_version = $module->version; // upgradeModuleVersion
        }

        return $module->installed && version_compare($module->version, $module->database_version, '>');
    }
}

require __DIR__ . '/../berliozdev/classes/BerliozModuleUpgrader.php';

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

$module = new Module();
check('avant : aucune mise à jour vue (constat du 2026-12-01)', !Module::initUpgradeModule($module));

$module = new Module();
BerliozModuleUpgrader::prepareForUpgrade($module, '1.0.1');
check('version en base renseignée : mise à jour vue', Module::initUpgradeModule($module) === true);

$module = new Module();
BerliozModuleUpgrader::prepareForUpgrade($module, '1.0.2');
check('même version : rien à jouer', !Module::initUpgradeModule($module));

$module = new Module();
BerliozModuleUpgrader::prepareForUpgrade($module, null);
check('module absent de la base : laissé tel quel', $module->installed === null && $module->database_version === null);

echo $failures === 0 ? "\nTous les tests passent.\n" : "\n{$failures} échec(s).\n";
exit($failures === 0 ? 0 : 1);
