<?php
/**
 * Tests du scan d'intégrité (BerliozIntegrity) sur une racine temporaire.
 * Exécution : php tests/test_integrity.php
 *
 * Reproduit l'intrusion du 2026-12-01 avec des fichiers synthétiques : une
 * porte dérobée ajoutée à un fichier de vendor/ (inclusion d'un flux
 * compress.zlib:// découpé par des espaces) et une charge gzip déposée en
 * img/p/.../index.pdf, toutes deux antidatées. Le scan par mtime ne voyait
 * ni l'une ni l'autre.
 */
define('_PS_VERSION_', '8.2.9');
$root = sys_get_temp_dir() . '/berlioz_integrity_' . getmypid();
define('_PS_ROOT_DIR_', $root);

require __DIR__ . '/../berliozdev/classes/BerliozExporter.php';
require __DIR__ . '/../berliozdev/classes/BerliozIntegrity.php';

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

function put(string $rel, string $content, ?int $mtime = null): void
{
    $abs = _PS_ROOT_DIR_ . '/' . $rel;
    @mkdir(dirname($abs), 0777, true);
    file_put_contents($abs, $content);
    if ($mtime !== null) {
        touch($abs, $mtime); // mtime antidatée, ctime = maintenant
    }
}

function flagsOf(array $result, string $path): ?array
{
    foreach ($result['reported'] as $entry) {
        if ($entry['path'] === $path) {
            return $entry['flags'];
        }
    }

    return null;
}

function cleanup(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $f) {
        $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
    }
    rmdir($dir);
}

/* ------------------------------------------------------------------ */
/* Motifs (méthodes pures)                                             */
/* ------------------------------------------------------------------ */
$backdoor = "<?php\nfunction http_build_url() {}\n\n"
    . "\$a = \"c omp re s s . zl i b://\";\n"
    . "\$b = \"/h ome/ sh op/ww w/im g/p/1/2/ index . pdf\";\n"
    . "\$a = str_replace(\" \",\"\",\$a);\n\$b = str_replace(\" \",\"\",\$b);\n"
    . "if (file_exists(\$b)) include_once \$a.\$b;\n";
check('flux découpé + inclusion calculée = stream_include',
    BerliozIntegrity::suspiciousPattern($backdoor) === 'stream_include');
check('flux en clair + inclusion recollée = stream_include',
    BerliozIntegrity::suspiciousPattern("<?php \$w = 'phar://'; include \$w . \$p;") === 'stream_include');
check('flux en clair + inclusion simple (code légitime) : rien',
    BerliozIntegrity::suspiciousPattern("<?php if (0 === strpos(\$f, 'phar://')) { return; } include \$file;") === null);
check('inclusion calculée sans flux : rien',
    BerliozIntegrity::suspiciousPattern("<?php include_once \$dir . \$file;") === null);

$gotos = '';
for ($i = 0; $i < 40; ++$i) {
    $gotos .= "goto L{$i}; L{$i}: \$x{$i} = {$i}; ";
}
check('eval( noyé dans les goto = goto_eval',
    BerliozIntegrity::suspiciousPattern("<?php {$gotos} eval(\$x);") === 'goto_eval');
check('quelques goto sans eval : rien', BerliozIntegrity::suspiciousPattern("<?php goto a; a: echo 1;") === null);
check('motif historique toujours vu',
    BerliozIntegrity::suspiciousPattern("<?php eval( base64_decode(\$_POST['x']));") === 'eval(base64_decode');

check('en-tête gzip = hidden_code gzip', BerliozIntegrity::hiddenCode(gzencode('<?php echo 1;')) === 'gzip');
check('balise PHP dans un .pdf = hidden_code php', BerliozIntegrity::hiddenCode("%PDF-1.4\n<?php system(1);") === 'php');
check('vrai PDF : rien', BerliozIntegrity::hiddenCode("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj") === null);

/* ------------------------------------------------------------------ */
/* Scan : fichiers antidatés retrouvés par la ctime                    */
/* ------------------------------------------------------------------ */
cleanup($root);
$old = strtotime('2017-05-01 15:36:40');
put('vendor/jakeasmith/http_build_url/src/http_build_url.php', $backdoor, $old);
put('img/p/1/2/index.pdf', gzencode("<?php {$gotos} eval(\$x);"), strtotime('2025-01-07 22:20:20'));
put('img/p/1/2/12-home_default.jpg', 'JPEGDATA');
put('img/cms/livraison.pdf', "%PDF-1.4\n%contenu");
put('classes/Product.php', "<?php class Product {}\n");
put('var/cache/prod/x.php', '<?php eval($_GET[1]);'); // exclu
$since = time() - 3600;
$result = BerliozIntegrity::scan($since);

check('porte dérobée antidatée remontée', flagsOf($result, 'vendor/jakeasmith/http_build_url/src/http_build_url.php') !== null);
check('porte dérobée : stream_include + antidatée',
    ($f = flagsOf($result, 'vendor/jakeasmith/http_build_url/src/http_build_url.php')) !== null
    && in_array('suspicious_code:stream_include', $f, true) && in_array('backdated', $f, true),
    json_encode($f ?? null));
check('charge gzip déguisée en .pdf : hidden_code:gzip',
    in_array('hidden_code:gzip', flagsOf($result, 'img/p/1/2/index.pdf') ?? [], true));
check('image ordinaire : aucun indicateur', flagsOf($result, 'img/p/1/2/12-home_default.jpg') === []);
check('vrai PDF de img/cms : aucun indicateur', flagsOf($result, 'img/cms/livraison.pdf') === []);
check('fichier récent ordinaire : aucun indicateur', flagsOf($result, 'classes/Product.php') === []);
check('cache exclu', flagsOf($result, 'var/cache/prod/x.php') === null);
check('ctime rapportée', ($result['reported'][0]['ctime'] ?? 0) >= $since);
check('scan complet', $result['complete'] === true && $result['truncated'] === false);

/* ------------------------------------------------------------------ */
/* Changement en masse (chmod -R, mise à jour du cœur) : suspects       */
/* d'abord, même au-delà de MAX_REPORTED                               */
/* ------------------------------------------------------------------ */
// Archive extraite : dates d'origine conservées, donc tous « antidatés »
for ($i = 0; $i < BerliozIntegrity::MAX_REPORTED + 50; ++$i) {
    put(sprintf('classes/mass/Mass%04d.php', $i), "<?php class Mass{$i} {}\n", $old);
}
$result = BerliozIntegrity::scan($since);
check('changement en masse : réponse tronquée', $result['truncated'] === true);
check('changement en masse : au plus MAX_REPORTED fichiers',
    count($result['reported']) === BerliozIntegrity::MAX_REPORTED);
check('changement en masse : les suspects restent dans la réponse',
    flagsOf($result, 'vendor/jakeasmith/http_build_url/src/http_build_url.php') !== null
    && flagsOf($result, 'img/p/1/2/index.pdf') !== null);
check('changement en masse : suspects en tête',
    array_diff($result['reported'][0]['flags'], ['backdated']) !== []
    && array_diff($result['reported'][1]['flags'], ['backdated']) !== []);

/* ------------------------------------------------------------------ */
/* Budget de temps dépassé : réponse partielle                         */
/* ------------------------------------------------------------------ */
$result = BerliozIntegrity::scan($since, -1);
check('budget dépassé : complete=false', $result['complete'] === false && $result['truncated'] === true);

/* ------------------------------------------------------------------ */
/* Rien de neuf depuis since                                           */
/* ------------------------------------------------------------------ */
$result = BerliozIntegrity::scan(time() + 60);
check('rien depuis since : aucun fichier', $result['reported'] === [] && $result['changed'] === 0);

cleanup($root);
echo $failures === 0 ? "\nTous les tests passent.\n" : "\n{$failures} échec(s).\n";
exit($failures === 0 ? 0 : 1);
