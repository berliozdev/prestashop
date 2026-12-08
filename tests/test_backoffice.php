<?php
/**
 * Tests de BerliozBackoffice (parties pures : blocklist, routing d'op).
 * Exécution : php tests/test_backoffice.php
 *
 * Les opérations qui touchent PrestaShop (Module::enable/disable, cache) ne
 * sont pas exerçables hors PS ; elles sont vérifiées sur preprod lors de la
 * première intervention toggle_module. On teste ici les garde-fous et le
 * dispatch, qui sont la barrière de sécurité.
 */
define('_PS_VERSION_', '8.0.0');

// Stub minimal de Tools (strtolower).
class Tools
{
    public static function strtolower($s)
    {
        return mb_strtolower($s);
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

/* ------------------------------------------------------------------ */
/* Blocklist — la barrière qui protège paiement + connecteur          */
/* ------------------------------------------------------------------ */
check('paiement bloqué (stripe_official)',
    BerliozBackoffice::isBlockedModule('stripe_official') === true);
check('paiement bloqué (ps_checkout)',
    BerliozBackoffice::isBlockedModule('ps_checkout') === true);
check('paiement bloqué (payplug)',
    BerliozBackoffice::isBlockedModule('payplug') === true);
check('connecteur bloqué (berliozdev)',
    BerliozBackoffice::isBlockedModule('berliozdev') === true);
check('casse ignorée (PayPal)',
    BerliozBackoffice::isBlockedModule('PayPal') === true);
check('module normal autorisé (tm_bestsellers)',
    BerliozBackoffice::isBlockedModule('tm_bestsellers') === false);
check('module normal autorisé (ps_imageslider)',
    BerliozBackoffice::isBlockedModule('ps_imageslider') === false);

/* ------------------------------------------------------------------ */
/* Dispatch — op inconnue refusée en 400                              */
/* ------------------------------------------------------------------ */
$r = BerliozBackoffice::run(['op' => 'reindex_everything', 'params' => []]);
check('op inconnue -> 400 unknown_backoffice_op',
    $r['ok'] === false && $r['status'] === 400
    && $r['error'] === 'unknown_backoffice_op');

// toggle_module avec nom invalide -> 400 (barrière avant tout accès PS).
$r = BerliozBackoffice::run(['op' => 'toggle_module',
    'params' => ['module' => 'bad name!', 'enable' => false]]);
check('nom de module invalide -> 400',
    $r['ok'] === false && $r['status'] === 400
    && $r['error'] === 'invalid_module_name');

// toggle_module sur module de paiement -> 403 (avant tout accès PS).
$r = BerliozBackoffice::run(['op' => 'toggle_module',
    'params' => ['module' => 'stripe_official', 'enable' => false]]);
check('module protégé -> 403 blocked_module',
    $r['ok'] === false && $r['status'] === 403
    && $r['error'] === 'blocked_module');

/* ------------------------------------------------------------------ */
/* BerliozInstaller — bibliothèque : seuls les modules berlioz_*        */
/* ------------------------------------------------------------------ */
check('module bibliothèque reconnu (berlioz_imageopt)',
    BerliozInstaller::isLibraryModule('berlioz_imageopt') === true);
check('connecteur exclu de la bibliothèque (berliozdev)',
    BerliozInstaller::isLibraryModule('berliozdev') === false);
check('module externe refusé (ps_imageslider)',
    BerliozInstaller::isLibraryModule('ps_imageslider') === false);
check('module externe refusé (stripe_official)',
    BerliozInstaller::isLibraryModule('stripe_official') === false);

// Modules adoptés : installables mais PAS « library ».
check('autoupgrade installable (adopté)',
    BerliozInstaller::isInstallableModule('autoupgrade') === true
    && BerliozInstaller::isLibraryModule('autoupgrade') === false);
check('gsitemap installable (adopté)',
    BerliozInstaller::isInstallableModule('gsitemap') === true);
check('module externe non adopté refusé',
    BerliozInstaller::isInstallableModule('stripe_official') === false);
check('berlioz_ installable',
    BerliozInstaller::isInstallableModule('berlioz_imageopt') === true);

// install() : garde AVANT tout accès PrestaShop.
$r = BerliozInstaller::install(['module_name' => 'ps_imageslider',
    'zip_url' => 'https://s3/x', 'sha256' => str_repeat('d', 64)]);
check('install refusée hors bibliothèque -> 403',
    $r['ok'] === false && $r['status'] === 403
    && $r['error'] === 'not_installable_module');

$r = BerliozInstaller::install(['module_name' => 'berlioz_imageopt',
    'zip_url' => '', 'sha256' => 'court']);
check('install paquet invalide -> 400',
    $r['ok'] === false && $r['status'] === 400
    && $r['error'] === 'invalid_package');

$r = BerliozInstaller::uninstall(['module_name' => 'stripe_official']);
check('uninstall refusée hors bibliothèque -> 403',
    $r['ok'] === false && $r['status'] === 403);

// Routing via le dispatcher back-office.
$r = BerliozBackoffice::run(['op' => 'install_module',
    'params' => ['module_name' => 'ps_imageslider', 'zip_url' => 'x',
                 'sha256' => str_repeat('d', 64)]]);
check('dispatch install_module -> garde bibliothèque',
    $r['ok'] === false && $r['error'] === 'not_installable_module');

/* ------------------------------------------------------------------ */
/* Remplacement de la double authentification (admintwofa)            */
/* ------------------------------------------------------------------ */
check('admintwofa remplaçable mais pas installable',
    BerliozInstaller::isReplacedTwofaModule('admintwofa') === true
    && BerliozInstaller::isInstallableModule('admintwofa') === false);
check('module quelconque non remplaçable',
    BerliozInstaller::isReplacedTwofaModule('ps_imageslider') === false);

$r = BerliozBackoffice::run(['op' => 'reinstall_module',
    'params' => ['module_name' => 'stripe_official']]);
check('reinstall_module refusé hors liste -> 403',
    $r['ok'] === false && $r['status'] === 403
    && $r['error'] === 'not_reinstallable_module');

exit($failures === 0 ? 0 : 1);
