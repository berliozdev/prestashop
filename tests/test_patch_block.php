<?php
/**
 * Tests de l'action patch_block (bloc Berlioz idempotent dans les .htaccess).
 *
 * Exécution : php tests/test_patch_block.php
 * (aucune dépendance PrestaShop : patchBlock est une méthode pure, et
 * apply() est exercé sur un répertoire temporaire — Db/HealthCheck absents
 * sont ignorés par l'applier.)
 *
 * Versant plateforme (détection du bloc, repli remplacement complet) :
 * berliozweb-backend/tests/test_htaccess_patch_block.py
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

$psHtaccess = "# ~~start~~ Do not remove this comment\n"
    . "RewriteEngine on\nRewriteRule . - [E=REWRITEBASE:/]\n"
    . "# ~~end~~ Do not remove this comment\n";
$rules = "<IfModule mod_headers.c>\nHeader set X-Frame-Options \"SAMEORIGIN\"\n</IfModule>";
$block = BerliozChangesetApplier::BLOCK_BEGIN . "\n" . $rules . "\n"
    . BerliozChangesetApplier::BLOCK_END . "\n";

/* ------------------------------------------------------------------ */
/* patchBlock (méthode pure)                                           */
/* ------------------------------------------------------------------ */

// Insertion en tête sur un .htaccess PrestaShop existant.
$patched = BerliozChangesetApplier::patchBlock($psHtaccess, $rules);
check('insertion en tête', $patched === $block . "\n" . $psHtaccess);

// Idempotence : ré-appliquer le même bloc ne change rien.
check('idempotence', BerliozChangesetApplier::patchBlock($patched, $rules) === $patched);

// Remplacement sur place : le bloc existant est mis à jour, le reste intact.
$updated = BerliozChangesetApplier::patchBlock($patched, "Header set X-New \"on\"");
$expected = BerliozChangesetApplier::BLOCK_BEGIN . "\nHeader set X-New \"on\"\n"
    . BerliozChangesetApplier::BLOCK_END . "\n\n" . $psHtaccess;
check('remplacement sur place', $updated === $expected);

// Le bloc au MILIEU du fichier est remplacé sur place (pas déplacé en tête).
$middle = "Options -Indexes\n" . $block . $psHtaccess;
$updatedMiddle = BerliozChangesetApplier::patchBlock($middle, "Header set X-Mid \"on\"");
check('bloc au milieu remplacé sur place',
    $updatedMiddle === "Options -Indexes\n"
        . BerliozChangesetApplier::BLOCK_BEGIN . "\nHeader set X-Mid \"on\"\n"
        . BerliozChangesetApplier::BLOCK_END . "\n" . $psHtaccess);

// Fichier absent/vide : le bloc constitue tout le fichier.
check('fichier vide', BerliozChangesetApplier::patchBlock('', $rules) === $block);

// Bloc interne vide : marqueurs seuls (neutralisation d'un bloc précédent).
check('bloc vide', BerliozChangesetApplier::patchBlock($patched, '')
    === BerliozChangesetApplier::BLOCK_BEGIN . "\n"
        . BerliozChangesetApplier::BLOCK_END . "\n\n" . $psHtaccess);

// Une ligne « # BEGIN Berlioz suffixé » n'est PAS un marqueur.
$notMarker = "# BEGIN Berlioz custom\nfoo\n# END Berlioz\n";
$p = BerliozChangesetApplier::patchBlock($notMarker, $rules);
check('marqueur suffixé ignoré', strpos($p, '# BEGIN Berlioz custom') !== false
    && strpos($p, $rules) !== false);

// Fins de ligne Windows sur le fichier existant : bloc remplacé quand même.
$crlf = BerliozChangesetApplier::BLOCK_BEGIN . "\r\nHeader set X-Old on\r\n"
    . BerliozChangesetApplier::BLOCK_END . "\r\n" . $psHtaccess;
$pCrlf = BerliozChangesetApplier::patchBlock($crlf, $rules);
check('marqueurs CRLF reconnus', strpos($pCrlf, 'X-Old') === false
    && strpos($pCrlf, $rules) !== false);

/* ------------------------------------------------------------------ */
/* apply() de bout en bout sur un répertoire temporaire                */
/* ------------------------------------------------------------------ */

$root = sys_get_temp_dir() . '/berlioz_patch_block_' . bin2hex(random_bytes(4));
mkdir($root . '/var/berliozdev/backups', 0755, true);

// Le fichier sur « le site » a DÉRIVÉ depuis la préparation (contenu
// différent de tout sha capturé) : patch_block doit réussir quand même.
$drifted = "# regénéré par PrestaShop après la préparation\n" . $psHtaccess;
file_put_contents($root . '/.htaccess', $drifted);

$applier = new BerliozChangesetApplier($root, $root . '/var/berliozdev/backups');
$result = $applier->apply([
    'changeset_id' => 'test-drift',
    'files' => [[
        'path' => '.htaccess',
        'action' => 'patch_block',
        'block_b64' => base64_encode($rules),
    ]],
]);
check('apply malgré la dérive', !empty($result['ok']),
    json_encode($result, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
$onDisk = (string) file_get_contents($root . '/.htaccess');
check('bloc posé sur le contenu ACTUEL',
    $onDisk === $block . "\n" . $drifted);

// Rollback : restaure le fichier tel qu'il était au moment de l'apply.
$rb = $applier->rollback('test-drift');
check('rollback', !empty($rb['ok'])
    && (string) file_get_contents($root . '/.htaccess') === $drifted,
    json_encode($rb, JSON_UNESCAPED_SLASHES));

// Fichier absent : patch_block le crée.
unlink($root . '/.htaccess');
$result = $applier->apply([
    'changeset_id' => 'test-create',
    'files' => [[
        'path' => '.htaccess',
        'action' => 'patch_block',
        'block_b64' => base64_encode($rules),
    ]],
]);
check('apply sur fichier absent', !empty($result['ok'])
    && (string) file_get_contents($root . '/.htaccess') === $block,
    json_encode($result, JSON_UNESCAPED_SLASHES));

// block_b64 manquant -> refus 400.
$result = $applier->apply([
    'changeset_id' => 'test-missing',
    'files' => [['path' => '.htaccess', 'action' => 'patch_block']],
]);
check('block_b64 manquant refusé', empty($result['ok'])
    && ($result['error'] ?? '') === 'missing_block');

// Les actions classiques gardent leur contrôle de dérive.
file_put_contents($root . '/.htaccess', $drifted);
$result = $applier->apply([
    'changeset_id' => 'test-legacy-drift',
    'files' => [[
        'path' => '.htaccess',
        'action' => 'replace',
        'sha256_before' => hash('sha256', 'autre contenu'),
        'content_b64' => base64_encode('x'),
    ]],
]);
check('replace détecte toujours la dérive', empty($result['ok'])
    && ($result['error'] ?? '') === 'drift_detected');

/* ------------------------------------------------------------------ */
/* Overrides : régénération de class_index                             */
/* ------------------------------------------------------------------ */
check('touchesOverrides détecte override/',
    BerliozChangesetApplier::touchesOverrides(
        ['themes/x/t.tpl', 'override/classes/Foo.php']) === true);
check('touchesOverrides ignore hors override',
    BerliozChangesetApplier::touchesOverrides(
        ['themes/x/t.tpl', 'modules/y/y.php']) === false);

// apply() d'un override crée le fichier ET supprime class_index (régénéré).
mkdir($root . '/var/cache/prod', 0755, true);
file_put_contents($root . '/var/cache/prod/class_index.php',
    "<?php // ancien index sans l'override");
$ovDir = $root . '/override/classes';
$result = $applier->apply([
    'changeset_id' => 'test-override',
    'files' => [[
        'path' => 'override/classes/Foo.php',
        'action' => 'create',
        'content_b64' => base64_encode(
            "<?php\nclass Foo extends FooCore { public function bar(){return 1;} }\n"),
    ]],
]);
check('apply override ok', !empty($result['ok']),
    json_encode($result, JSON_UNESCAPED_SLASHES));
check('fichier override écrit',
    is_file($root . '/override/classes/Foo.php'));
check('class_index supprimé (régénération)',
    !is_file($root . '/var/cache/prod/class_index.php'));

// Un changeset qui NE touche PAS override/ ne supprime pas class_index.
file_put_contents($root . '/var/cache/prod/class_index.php', "<?php // index");
file_put_contents($root . '/themes-marker.txt', 'x');
$applier->apply([
    'changeset_id' => 'test-no-override',
    'files' => [[
        'path' => 'themes-marker.txt', 'action' => 'replace',
        'sha256_before' => hash('sha256', 'x'),
        'content_b64' => base64_encode('y')]],
]);
check('class_index conservé si pas d\'override',
    is_file($root . '/var/cache/prod/class_index.php'));

/* ------------------------------------------------------------------ */
/* file_hashes (préflight de dérive avant proposition)                 */
/* ------------------------------------------------------------------ */

file_put_contents($root . '/.htaccess', $drifted);
$fh = $applier->fileHashes(['.htaccess', 'inexistant.php', '../evil']);
check('file_hashes ok', !empty($fh['ok']) && count($fh['files']) === 3);
check('file_hashes sha du fichier présent',
    $fh['files'][0]['exists'] === true
    && $fh['files'][0]['sha256'] === hash('sha256', $drifted));
check('file_hashes fichier absent',
    $fh['files'][1] === ['path' => 'inexistant.php', 'exists' => false]);
check('file_hashes chemin invalide',
    ($fh['files'][2]['error'] ?? '') === 'path_traversal');

$fh = $applier->fileHashes([]);
check('file_hashes liste vide refusée', empty($fh['ok'])
    && ($fh['error'] ?? '') === 'invalid_paths');
$fh = $applier->fileHashes(array_fill(0, 101, '.htaccess'));
check('file_hashes plafond de chemins', empty($fh['ok'])
    && ($fh['error'] ?? '') === 'invalid_paths');

/* nettoyage */
$it = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::CHILD_FIRST
);
foreach ($it as $f) {
    $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
}
rmdir($root);

exit($failures === 0 ? 0 : 1);
