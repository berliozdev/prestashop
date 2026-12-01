<?php
/**
 * Tests du canal local de la mise à jour du cœur (archive officielle déposée
 * pour autoupgrade quand son canal en ligne écarte la version voulue).
 *
 * Exécution : php tests/test_core_upgrade_local.php
 * (aucune dépendance PrestaShop ni réseau : l'archive est déjà déposée.)
 *
 * Versant plateforme : berliozweb-backend/tests/test_core_upgrade_live.py
 */
$root = sys_get_temp_dir() . '/berlioz-coreup-' . getmypid();
define('_PS_VERSION_', '8.2.8');
define('_PS_ROOT_DIR_', $root);
require __DIR__ . '/../berliozdev/classes/BerliozCoreUpgrade.php';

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

$options = new ReflectionMethod('BerliozCoreUpgrade', 'channelOptions');
$options->setAccessible(true);
$call = static function (array $params) use ($options) {
    return $options->invoke(null, 'admin_shop', $params);
};

$download = $root . '/admin_shop/autoupgrade/download';
@mkdir($download, 0755, true);
file_put_contents($download . '/prestashop_8.2.9.zip', 'archive 8.2.9');
file_put_contents($download . '/8.2.9.xml', '<checksum_list/>');
$local = [
    'version' => '8.2.9',
    'zip_url' => 'https://api.prestashop-project.org/assets/prestashop/8.2.9/prestashop.zip',
    'xml_url' => 'https://api.prestashop-project.org/assets/prestashop/8.2.9/prestashop.xml',
    'zip_md5' => md5('archive 8.2.9'),
];

/* Sans archive : canal en ligne, comme avant */
$res = $call([]);
check('sans archive : canal en ligne', $res === ['options' => '--channel=online_recommended']);

/* Archive déjà déposée, md5 conforme : canal local, sans téléchargement */
$res = $call(['local' => $local]);
check('archive déposée : canal local',
    isset($res['options']) && strpos($res['options'], "--channel=local --zip='prestashop_8.2.9.zip' --xml='8.2.9.xml'") === 0,
    json_encode($res));

/* Archive venue d'ailleurs que l'API officielle : refus */
$res = $call(['local' => array_merge($local, ['zip_url' => 'https://exemple.com/prestashop.zip'])]);
check('archive hors API officielle : refus', isset($res['error']) && $res['error'] === 'local_archive_invalid');

/* Version ou md5 mal formés : refus */
$res = $call(['local' => array_merge($local, ['version' => "8.2.9'; rm -rf /"])]);
check('version mal formée : refus', isset($res['error']) && $res['error'] === 'local_archive_invalid');
$res = $call(['local' => array_merge($local, ['zip_md5' => 'abc'])]);
check('md5 mal formé : refus', isset($res['error']) && $res['error'] === 'local_archive_invalid');

array_map('unlink', glob($download . '/*'));
@rmdir($download);
@rmdir($root . '/admin_shop/autoupgrade');
@rmdir($root . '/admin_shop');
@rmdir($root);

if ($failures > 0) {
    echo "\n{$failures} échec(s)\n";
    exit(1);
}
echo "\nTous les tests passent\n";
