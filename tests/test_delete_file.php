<?php
/**
 * Tests de l'action delete (suppression d'un fichier sensible à la racine,
 * demandée par Tanguy via son outil delete_file).
 *
 * Exécution : php tests/test_delete_file.php
 * (aucune dépendance PrestaShop : apply() et rollback() sont exercés sur un
 * répertoire temporaire — Db/HealthCheck absents sont ignorés par l'applier.)
 *
 * Versant plateforme (liste fermée des fichiers supprimables, empreinte du
 * site réel) : berliozweb-backend/tests/test_agent_delete_file.py
 */
define('_PS_VERSION_', '8.0.0');
require __DIR__ . '/../berliozdev/classes/BerliozCompat.php';
require __DIR__ . '/../berliozdev/classes/BerliozChangesetApplier.php';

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

$root = sys_get_temp_dir() . '/berlioz-delete-' . getmypid();
@mkdir($root . '/var', 0755, true);
$info = "<?php phpinfo();\n";
file_put_contents($root . '/info.php', $info);
file_put_contents($root . '/dump.sql', str_repeat("INSERT INTO ps_customer VALUES (1);\n", 2000));
file_put_contents($root . '/index.php', "<?php // boutique\n");
$applier = new BerliozChangesetApplier($root);
$sha = static function ($path) use ($root) {
    return hash_file('sha256', $root . '/' . $path);
};

/* Empreinte différente de celle préparée : refus, rien n'est supprimé */
$res = $applier->apply(['changeset_id' => 'iv-1', 'clear_cache' => false, 'files' => [
    ['path' => 'info.php', 'action' => 'delete', 'sha256_before' => str_repeat('0', 64)],
]]);
check('fichier modifié depuis la préparation : refus 409', $res['status'] === 409 && is_file($root . '/info.php'));

/* Sans empreinte : refus */
$res = $applier->apply(['changeset_id' => 'iv-2', 'clear_cache' => false, 'files' => [
    ['path' => 'info.php', 'action' => 'delete'],
]]);
check('suppression sans empreinte : refus 409', $res['status'] === 409 && is_file($root . '/info.php'));

/* Fichier absent : refus */
$res = $applier->apply(['changeset_id' => 'iv-3', 'clear_cache' => false, 'files' => [
    ['path' => 'test.php', 'action' => 'delete', 'sha256_before' => str_repeat('0', 64)],
]]);
check('fichier absent : refus 409', $res['status'] === 409);

/* Chemins interdits */
foreach (['../ailleurs.sql', '.git/config', 'var/berliozdev/x', 'app/config/parameters.php'] as $bad) {
    $res = $applier->apply(['changeset_id' => 'iv-4', 'clear_cache' => false, 'files' => [
        ['path' => $bad, 'action' => 'delete', 'sha256_before' => str_repeat('0', 64)],
    ]]);
    check("chemin interdit refusé : {$bad}", $res['status'] === 400);
}

/* Suppression de deux fichiers sensibles, sauvegardés avant */
$dumpSha = $sha('dump.sql');
$res = $applier->apply(['changeset_id' => 'iv-5', 'clear_cache' => false, 'files' => [
    ['path' => 'info.php', 'action' => 'delete', 'sha256_before' => $sha('info.php')],
    ['path' => 'dump.sql', 'action' => 'delete', 'sha256_before' => $dumpSha],
]]);
check('suppression appliquée', !empty($res['ok']) && $res['applied']['files'] === 2, json_encode($res));
check('fichiers retirés de la racine', !file_exists($root . '/info.php') && !file_exists($root . '/dump.sql'));
check('le reste du site est intact', is_file($root . '/index.php'));
$backup = $root . '/var/berliozdev/backups/iv-5';
check('fichiers sauvegardés avant suppression', is_file($backup . '/files/info.php') && is_file($backup . '/files/dump.sql'));
$manifest = json_decode((string) file_get_contents($backup . '/manifest.json'), true);
check('manifeste : action delete, fichier existant', $manifest['files'][0]['action'] === 'delete' && $manifest['files'][0]['existed'] === true);

/* Restauration : les fichiers reviennent à l'identique */
$res = $applier->rollback('iv-5');
check('restauration réussie', !empty($res['ok']) && $res['files_restored'] === 2, json_encode($res));
check('contenu restauré à l\'identique', is_file($root . '/info.php') && file_get_contents($root . '/info.php') === $info
    && $sha('dump.sql') === $dumpSha);

/* Nettoyage */
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $item) {
    $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
}
@rmdir($root);

echo $failures === 0 ? "\nTous les tests passent.\n" : "\n{$failures} échec(s).\n";
exit($failures === 0 ? 0 : 1);
