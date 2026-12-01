<?php
/**
 * Tests de BerliozErrorCapture (parties pures : parsing Monolog, dédup,
 * offsets de scan). Exécution : php tests/test_error_capture.php
 *
 * Les envois réseau (report -> ingest) ne sont pas exercés ici : un module
 * stub avec getApiKey()='' court-circuite l'envoi, ce qui permet de tester la
 * plomberie de scan sans PrestaShop ni HTTP.
 */
define('_PS_VERSION_', '8.0.0');
$root = sys_get_temp_dir() . '/berlioz_errcap_' . bin2hex(random_bytes(4));
mkdir($root . '/var/logs', 0755, true);
define('_PS_ROOT_DIR_', $root);

// Stub minimal de Tools (substr + domaine).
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

// Module stub : getApiKey vide -> report() s'arrête avant tout envoi.
class FakeModule
{
    public $sent = [];

    public function getApiKey(): string
    {
        return '';
    }

    public function buildClient()
    {
        throw new RuntimeException('ne doit pas être appelé quand api key vide');
    }
}

require __DIR__ . '/../berliozdev/classes/BerliozCompat.php';
require __DIR__ . '/../berliozdev/classes/BerliozErrorCapture.php';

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

function invokePrivate(string $method, array $args)
{
    $ref = new ReflectionMethod('BerliozErrorCapture', $method);
    $ref->setAccessible(true);

    return $ref->invokeArgs(null, $args);
}

/* ------------------------------------------------------------------ */
/* parseMonologLine                                                    */
/* ------------------------------------------------------------------ */

$err = invokePrivate('parseMonologLine',
    ['[2026-09-10 11:48:21] app.ERROR: Something exploded {"exception":"x"} []']);
check('ligne ERROR captée', is_array($err)
    && $err['level'] === 'ERROR'
    && strpos($err['message'], 'Something exploded') === 0
    && $err['type'] === 'Monolog app.ERROR'
    && $err['source'] === 'logfile');

$crit = invokePrivate('parseMonologLine',
    ['[2026-09-10 11:48:21] request.CRITICAL: Uncaught PrestaShopException []']);
check('ligne CRITICAL captée', is_array($crit) && $crit['level'] === 'CRITICAL');

$info = invokePrivate('parseMonologLine',
    ['[2026-09-10 11:48:21] php.INFO: User Deprecated: blah []']);
check('ligne INFO ignorée', $info === null);

$warn = invokePrivate('parseMonologLine',
    ['[2026-09-10 11:48:21] app.WARNING: mineur []']);
check('ligne WARNING ignorée', $warn === null);

$garbage = invokePrivate('parseMonologLine', ['pas une ligne monolog']);
check('ligne non-monolog ignorée', $garbage === null);

/* ------------------------------------------------------------------ */
/* Dédoublonnage (seenRecently / markSeen)                             */
/* ------------------------------------------------------------------ */

$hash = str_repeat('a', 64);
check('inconnu au départ', invokePrivate('seenRecently', [$hash]) === false);
invokePrivate('markSeen', [$hash]);
check('vu après markSeen', invokePrivate('seenRecently', [$hash]) === true);

// Empreinte expirée -> revue comme inconnue (on écrit un timestamp ancien).
$refState = new ReflectionMethod('BerliozErrorCapture', 'writeState');
$refState->setAccessible(true);
$refState->invoke(null, 'seen', [$hash => time() - 10000]);
check('empreinte expirée redevient inconnue',
    invokePrivate('seenRecently', [$hash]) === false);

/* ------------------------------------------------------------------ */
/* scanLogFiles : offsets et non-rejeu                                 */
/* ------------------------------------------------------------------ */

$logFile = $root . '/var/logs/prod-2026-09-10.log';
file_put_contents($logFile,
    "[2026-09-10 10:00:00] app.INFO: démarrage []\n" .
    "[2026-09-10 10:00:01] app.ERROR: première erreur []\n");

$module = new FakeModule();
// api key vide -> report() n'envoie rien, mais le scan avance les offsets.
BerliozErrorCapture::scanLogFiles($module);

$offsets = invokePrivate('readState', ['logoffsets']);
$firstOffset = $offsets['prod-2026-09-10.log'] ?? 0;
check('offset avancé après 1er scan', $firstOffset === filesize($logFile),
    "offset={$firstOffset} taille=" . filesize($logFile));

// Un 2e scan sans nouvelle ligne ne doit pas reculer l'offset.
BerliozErrorCapture::scanLogFiles($module);
$offsets2 = invokePrivate('readState', ['logoffsets']);
check('offset stable sans nouvelle ligne',
    ($offsets2['prod-2026-09-10.log'] ?? 0) === $firstOffset);

// Nouvelle ligne ERROR ajoutée -> offset repart de l'ancien et avance.
file_put_contents($logFile,
    "[2026-09-10 10:05:00] app.CRITICAL: seconde erreur []\n", FILE_APPEND);
BerliozErrorCapture::scanLogFiles($module);
$offsets3 = invokePrivate('readState', ['logoffsets']);
check('offset ré-avancé sur nouvelle ligne',
    ($offsets3['prod-2026-09-10.log'] ?? 0) === filesize($logFile));

// Offset d'un fichier disparu est purgé.
$refWrite = new ReflectionMethod('BerliozErrorCapture', 'writeState');
$refWrite->setAccessible(true);
$refWrite->invoke(null, 'logoffsets',
    array_merge($offsets3, ['vieux-fichier.log' => 999]));
BerliozErrorCapture::scanLogFiles($module);
$offsets4 = invokePrivate('readState', ['logoffsets']);
check('offset de fichier disparu purgé',
    !isset($offsets4['vieux-fichier.log']));

/* nettoyage */
array_map('unlink', glob($root . '/var/logs/*') ?: []);
array_map('unlink', glob($root . '/var/berliozdev/*') ?: []);
@rmdir($root . '/var/logs');
@rmdir($root . '/var/berliozdev');
@rmdir($root . '/var');
@rmdir($root);

exit($failures === 0 ? 0 : 1);
