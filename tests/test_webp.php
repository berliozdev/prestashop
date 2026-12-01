<?php
/**
 * Tests du cœur d'encodage WebP (BerliozWebp), en isolation avec GD.
 * Exécution : php tests/test_webp.php
 *
 * On crée de vraies images JPEG/PNG en mémoire, on convertit, et on vérifie
 * que le .webp additif est produit (magic bytes RIFF/WEBP), que l'original
 * est intact, et que la conversion est idempotente. La glue PrestaShop
 * (hook, batch sur /img/p) n'est pas exerçable hors PS.
 */
require __DIR__ . '/../berlioz_imageopt/classes/BerliozWebp.php';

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

if (!function_exists('imagewebp')) {
    echo "SKIP: GD sans support WebP sur cet environnement\n";
    exit(0);
}

$dir = sys_get_temp_dir() . '/berlioz_webp_' . bin2hex(random_bytes(4));
mkdir($dir, 0755, true);

function is_webp(string $path): bool
{
    if (!is_file($path)) {
        return false;
    }
    $h = (string) file_get_contents($path, false, null, 0, 12);
    return substr($h, 0, 4) === 'RIFF' && substr($h, 8, 4) === 'WEBP';
}

/* ------------------------------------------------------------------ */
/* JPEG -> WebP additif                                                */
/* ------------------------------------------------------------------ */
$jpg = $dir . '/photo.jpg';
$im = imagecreatetruecolor(64, 48);
imagefilledrectangle($im, 0, 0, 63, 47, imagecolorallocate($im, 10, 120, 200));
imagejpeg($im, $jpg, 90);
imagedestroy($im);
$jpgHashBefore = md5_file($jpg);

$r = BerliozWebp::convert($jpg);
check('JPEG converti (created)', $r === 'created', "retour=$r");
check('.webp produit et valide', is_webp($dir . '/photo.webp'));
check('original JPEG intact', md5_file($jpg) === $jpgHashBefore);
check('nom de base conservé', BerliozWebp::webpPath($jpg) === $dir . '/photo.webp');

// Idempotence : .webp à jour -> skipped.
check('2e conversion = skipped (idempotent)',
    BerliozWebp::convert($jpg) === 'skipped');

/* ------------------------------------------------------------------ */
/* PNG avec transparence                                               */
/* ------------------------------------------------------------------ */
$png = $dir . '/logo.png';
$im = imagecreatetruecolor(32, 32);
imagesavealpha($im, true);
imagefill($im, 0, 0, imagecolorallocatealpha($im, 0, 0, 0, 127));
imagepng($im, $png);
imagedestroy($im);
check('PNG converti', BerliozWebp::convert($png) === 'created');
check('.webp PNG valide', is_webp($dir . '/logo.webp'));

/* ------------------------------------------------------------------ */
/* Non-images / erreurs                                                */
/* ------------------------------------------------------------------ */
file_put_contents($dir . '/notes.txt', 'coucou');
check('fichier non-image ignoré (skipped)',
    BerliozWebp::convert($dir . '/notes.txt') === 'skipped');
check('fichier absent -> failed',
    BerliozWebp::convert($dir . '/nope.jpg') === 'failed');

/* ------------------------------------------------------------------ */
/* scanAndConvert : lot + bornes                                       */
/* ------------------------------------------------------------------ */
$sub = $dir . '/p';
mkdir($sub, 0755, true);
for ($i = 0; $i < 5; $i++) {
    $im = imagecreatetruecolor(16, 16);
    imagejpeg($im, "$sub/img$i.jpg", 80);
    imagedestroy($im);
}
$res = BerliozWebp::scanAndConvert([$sub], 3);
check('lot borné à limit=3', $res['processed'] === 3 && $res['more'] === true,
    json_encode($res));
$res2 = BerliozWebp::scanAndConvert([$sub], 10);
check('reste converti au lot suivant', $res2['processed'] === 2
    && $res2['more'] === false, json_encode($res2));
$res3 = BerliozWebp::scanAndConvert([$sub], 10);
check('tout à jour -> 0 traité', $res3['processed'] === 0);

/* nettoyage */
$it = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $f) {
    $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
}
rmdir($dir);

exit($failures === 0 ? 0 : 1);
