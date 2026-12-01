<?php
/**
 * Tests de la compatibilité PrestaShop 1.6 / PHP 5.6 (BerliozCompat, journaux
 * FileLogger 1.6, gzip sans deflate_init). Exécution : php tests/test_compat.php
 */
define('_PS_VERSION_', '1.6.1.24');
define('_COOKIE_KEY_', 'cookie-key-de-test-0123456789abcdef');
$root = sys_get_temp_dir() . '/berlioz_compat_' . bin2hex(random_bytes(4));
mkdir($root . '/log', 0755, true);
define('_PS_ROOT_DIR_', $root);

class Tools
{
    public static function substr($str, $start, $length = null)
    {
        return $length === null ? mb_substr($str, $start) : mb_substr($str, $start, $length);
    }

    public static function getShopDomainSsl($withProtocol = false)
    {
        return ($withProtocol ? 'https://' : '') . 'shop.test';
    }
}

class FakeModule
{
    public function getApiKey()
    {
        return '';
    }
}

require __DIR__ . '/../berliozdev/classes/BerliozCompat.php';
require __DIR__ . '/../berliozdev/classes/BerliozErrorCapture.php';
require __DIR__ . '/../berliozdev/classes/BerliozExporter.php';

$failures = 0;
function check($name, $ok, $detail = '')
{
    global $failures;
    if ($ok) {
        echo "ok: {$name}\n";
    } else {
        ++$failures;
        echo "ÉCHEC: {$name}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
}

function invokePrivate($class, $method, array $args)
{
    $ref = new ReflectionMethod($class, $method);
    $ref->setAccessible(true);

    return $ref->invokeArgs(null, $args);
}

/* ------------------------------------------------------------------ */
/* Version / hooks                                                     */
/* ------------------------------------------------------------------ */

check('PS 1.6 détecté', BerliozCompat::isPs16());
check('hook pied de page 1.6 = displayFooter', BerliozCompat::footerHook() === 'displayFooter');
check('randomBytes longueur', strlen(BerliozCompat::randomBytes(32)) === 32);

/* ------------------------------------------------------------------ */
/* Chiffrement de repli (encv2)                                        */
/* ------------------------------------------------------------------ */

$cipher = BerliozCompat::encrypt('bw_secret_api_key');
check('chiffrement non vide et différent du clair', $cipher !== '' && strpos($cipher, 'bw_') === false);
check('déchiffrement aller-retour', BerliozCompat::decrypt($cipher) === 'bw_secret_api_key');
check('IV aléatoire (deux chiffrés différents)', BerliozCompat::encrypt('x') !== BerliozCompat::encrypt('x'));
$raw = base64_decode($cipher);
$tampered = base64_encode(substr($raw, 0, -1) . chr(ord(substr($raw, -1)) ^ 1));
check('chiffré altéré rejeté (HMAC)', BerliozCompat::decrypt($tampered) === '');
check('valeur illisible rejetée', BerliozCompat::decrypt('pas du base64 !') === '');

/* ------------------------------------------------------------------ */
/* Répertoire de travail protégé                                       */
/* ------------------------------------------------------------------ */

$dir = BerliozCompat::dataDir('backups');
check('dataDir crée le sous-dossier', is_dir($dir) && $dir === $root . '/var/berliozdev/backups');
check('dataDir protège var/berliozdev', is_file($root . '/var/berliozdev/.htaccess')
    && is_file($root . '/var/berliozdev/index.php'));

/* ------------------------------------------------------------------ */
/* Journaux FileLogger PrestaShop 1.6                                  */
/* ------------------------------------------------------------------ */

$err = invokePrivate('BerliozErrorCapture', 'parseLegacyLine',
    ["*ERROR* \t2026/09/10 - 11:48:21: PrestaShopException : Boom at line 12 in file classes/X.php\r\n"]);
check('ligne ERROR 1.6 captée', is_array($err)
    && $err['level'] === 'ERROR'
    && strpos($err['message'], 'PrestaShopException : Boom') === 0
    && $err['type'] === 'PrestaShop log.ERROR'
    && $err['timestamp'] === date('c', strtotime('2026-09-10 11:48:21')));
check('ligne WARNING 1.6 ignorée', invokePrivate('BerliozErrorCapture', 'parseLegacyLine',
    ["*WARNING* \t2026/09/10 - 11:48:21: meh\r\n"]) === null);
check('ligne Monolog non prise pour du 1.6', invokePrivate('BerliozErrorCapture', 'parseLegacyLine',
    ['[2026-09-10 11:48:21] app.ERROR: x []']) === null);

$logFile = $root . '/log/20260910_exception.log';
file_put_contents($logFile, "*ERROR* \t2026/09/10 - 11:48:21: un\r\n");
BerliozErrorCapture::scanLogFiles(new FakeModule());
$offsets = invokePrivate('BerliozErrorCapture', 'readState', ['logoffsets']);
check('offset 1.6 persisté sous log/', isset($offsets['log/20260910_exception.log'])
    && (int) $offsets['log/20260910_exception.log'] === filesize($logFile));
unlink($logFile);
BerliozErrorCapture::scanLogFiles(new FakeModule());
$offsets = invokePrivate('BerliozErrorCapture', 'readState', ['logoffsets']);
check('offset 1.6 de fichier disparu purgé', !isset($offsets['log/20260910_exception.log']));

/* ------------------------------------------------------------------ */
/* gzip sans deflate_init (PHP 5.6)                                    */
/* ------------------------------------------------------------------ */

$sql = '';
for ($i = 0; $i < 30000; ++$i) {
    $sql .= "INSERT INTO `t` VALUES ('" . $i . "','" . md5((string) $i) . "');\n";
}
$writeFallback = function ($path) use ($sql) {
    $fh = fopen($path, 'wb');
    $gz = ['ctx' => null, 'buf' => ''];
    foreach (str_split($sql, 70000) as $chunk) {
        invokePrivate('BerliozExporter', 'gzWrite', [$fh, &$gz, $chunk, false]);
    }
    invokePrivate('BerliozExporter', 'gzWrite', [$fh, &$gz, '', true]);
    fclose($fh);
};
$gzA = $root . '/a.sql.gz';
$gzB = $root . '/b.sql.gz';
$writeFallback($gzA);
$writeFallback($gzB);
$read = '';
$h = gzopen($gzA, 'rb');
while (!gzeof($h)) {
    $read .= gzread($h, 65536);
}
gzclose($h);
check('repli gzip relu à l\'identique (membres concaténés)', $read === $sql,
    strlen($read) . ' vs ' . strlen($sql));
check('repli gzip multi-membres', strlen($sql) > BerliozExporter::GZ_FALLBACK_CHUNK);
check('repli gzip déterministe (rejeu)', hash_file('sha256', $gzA) === hash_file('sha256', $gzB));

/* ------------------------------------------------------------------ */

exec('rm -rf ' . escapeshellarg($root));
echo $failures === 0 ? "\nTous les tests passent.\n" : "\n{$failures} échec(s).\n";
exit($failures === 0 ? 0 : 1);
