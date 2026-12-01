<?php
/**
 * Tests de BerliozSecurity : algorithme d'empreinte, dossiers
 * d'administration, fichiers oubliés à la racine et réglages.
 *
 * Exécution : php tests/test_security.php
 * (aucune dépendance PrestaShop : racine temporaire, Configuration simulée.)
 */
define('_PS_VERSION_', '8.0.0');
define('_PS_MODE_DEV_', true);
$root = sys_get_temp_dir() . '/berlioz_security_' . getmypid();
define('_PS_ROOT_DIR_', $root);

class Configuration
{
    public static $values = [];

    public static function get($key)
    {
        return array_key_exists($key, self::$values) ? self::$values[$key] : false;
    }
}

require __DIR__ . '/../berliozdev/classes/BerliozSecurity.php';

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

function adminDir(string $path): void
{
    mkdir($path, 0777, true);
    touch($path . '/init.php');
    touch($path . '/index.php');
    touch($path . '/ajax-tab.php');
}

// Empreintes
check('bcrypt', BerliozSecurity::hashAlgo('$2y$10$abcdefghijklmnopqrstuv') === 'bcrypt');
check('argon2', BerliozSecurity::hashAlgo('$argon2id$v=19$m=65536') === 'argon2');
check('md5 PS 1.6', BerliozSecurity::hashAlgo(md5('x')) === 'md5');
check('vide', BerliozSecurity::hashAlgo('') === null);

// Racine propre : un seul dossier d'administration au nom aléatoire
adminDir($root . '/admin7kq2xz9p');
mkdir($root . '/themes/classic', 0777, true);
touch($root . '/index.php');
touch($root . '/init.php');
Configuration::$values = ['PS_SSL_ENABLED' => '1', 'PS_SSL_ENABLED_EVERYWHERE' => '1'];
$h = BerliozSecurity::hardening();
check('un dossier admin', $h['admin_dirs'] === 1, json_encode($h));
check('nom non devinable', $h['admin_dir_guessable'] === false);
check('pas de dossier install', $h['install_dir'] === false);
check('aucun fichier oublié', $h['sensitive_files'] === []);
check('SSL actif', $h['ssl_enabled'] === true && $h['ssl_everywhere'] === true);
check('mode debug', $h['debug_mode'] === true);
check('politique absente (PS < 8.1)', $h['password_min_length'] === null);
check('nom du dossier jamais remonté', strpos(json_encode($h), 'admin7kq2xz9p') === false);

// Racine à risque
adminDir($root . '/admin');
mkdir($root . '/install');
mkdir($root . '/.git');
touch($root . '/dump_2024.sql.gz');
touch($root . '/phpinfo.php');
touch($root . '/robots.txt');
Configuration::$values = ['PS_SSL_ENABLED' => '0', 'PS_SECURITY_PASSWORD_POLICY_MINIMUM_LENGTH' => '5'];
$h = BerliozSecurity::hardening();
check('deux dossiers admin', $h['admin_dirs'] === 2);
check('« admin » devinable', $h['admin_dir_guessable'] === true);
check('dossier install', $h['install_dir'] === true);
sort($h['sensitive_files']);
check('fichiers oubliés', $h['sensitive_files'] === ['.git/', 'dump_2024.sql.gz', 'phpinfo.php'],
    json_encode($h['sensitive_files']));
check('SSL inactif', $h['ssl_enabled'] === false && $h['ssl_everywhere'] === null);
check('longueur mini', $h['password_min_length'] === 5);

// Message de connexion traduit (le back-office journalise dans sa langue)
$templates = [['Back office connection from ', ''], ['Connexion au back-office depuis ', ''],
    ['Anmeldung von ', ' am Back Office']];
check('anglais', BerliozSecurity::loginIp('Back office connection from 203.0.113.7', $templates) === '203.0.113.7');
check('anglais 1.6, casse', BerliozSecurity::loginIp('Back Office connection from 203.0.113.7', $templates) === '203.0.113.7');
check('français', BerliozSecurity::loginIp('Connexion au back-office depuis 2001:db8::1', $templates) === '2001:db8::1');
check('IP au milieu', BerliozSecurity::loginIp('Anmeldung von 198.51.100.9 am Back Office', $templates) === '198.51.100.9');
check('autre message', BerliozSecurity::loginIp('Connexion au back-office depuis la page produit', $templates) === null);
check('sans contexte : anglais seul', BerliozSecurity::loginTemplates() === [['Back office connection from ', '']]);

// Visites du back-office notées par le module (seule source en PrestaShop 9)
$now = 1795000000;
$visits = [];
for ($i = 0; $i < 120; ++$i) {
    $visits['1|10.0.0.' . $i] = ['e' => 1, 'ip' => '10.0.0.' . $i, 'n' => 1, 'day' => 'x', 't' => $now - $i * 60];
}
$visits['2|192.0.2.1'] = ['e' => 2, 'ip' => '192.0.2.1', 'n' => 3, 'day' => 'x', 't' => $now - 40 * 86400];
$pruned = BerliozSecurity::pruneVisits($visits, $now);
check('visites : 100 au plus', count($pruned) === 100);
check('visites : plus récentes gardées', isset($pruned['1|10.0.0.0']) && !isset($pruned['1|10.0.0.119']));
check('visites : plus de 30 jours purgées', !isset($pruned['2|192.0.2.1']));
$merged = BerliozSecurity::mergeLogins(
    [['employee_id' => 1, 'ip' => '203.0.113.7', 'count' => 4, 'last' => '2026-11-10T10:00:00+01:00']],
    [['employee_id' => 1, 'ip' => '203.0.113.7', 'count' => 2, 'last' => '2026-11-20T10:00:00+01:00'],
     ['employee_id' => 2, 'ip' => '198.51.100.9', 'count' => 1, 'last' => '2026-11-15T10:00:00+01:00']]);
check('fusion par (employé, IP)', count($merged) === 2 && $merged[0]['count'] === 4
    && $merged[0]['last'] === '2026-11-20T10:00:00+01:00', json_encode($merged));
check('fusion : ps_log illisible, visites seules', count(BerliozSecurity::mergeLogins(null, [$merged[1]])) === 1);
check('fusion : rien de lisible', BerliozSecurity::mergeLogins(null, []) === null);
$withDevice = BerliozSecurity::mergeLogins(
    [['employee_id' => 1, 'ip' => '203.0.113.7', 'count' => 4, 'last' => '2026-11-10T10:00:00+01:00']],
    [['employee_id' => 1, 'ip' => '203.0.113.7', 'count' => 2, 'last' => '2026-11-20T10:00:00+01:00',
      'devices' => ['Chrome · Windows']]]);
check('fusion : appareils des visites gardés', $withDevice[0]['devices'] === ['Chrome · Windows'], json_encode($withDevice));

// Appareil (navigateur · système) d'après le User-Agent
$ua = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36' => 'Chrome · Windows',
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0' => 'Edge · Windows',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15' => 'Safari · macOS',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1' => 'Safari · iOS',
    'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0' => 'Firefox · Linux',
    'Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36' => 'Samsung Internet · Android',
    'python-requests/2.32.3' => 'Script · autre système',
    // Intrus du 2026-12-01
    'Mozilla/5.0 (Windows NT 5.1; rv:128.0) Gecko/20100101 Goanna/6.7 Firefox/128.0 Basilisk/52.9.0' => 'Basilisk · Windows XP',
    'Mozilla/5.0 (Windows NT 6.0; rv:102.0) Gecko/20100101 Goanna/6.7 Firefox/102.0 PaleMoon/33.5.0' => 'Pale Moon · Windows Vista',
    'Mozilla/5.0 (Windows NT 6.1; rv:115.0) Gecko/20100101 Firefox/115.0' => 'Firefox · Windows',
];
foreach ($ua as $agent => $label) {
    check('appareil ' . $label, BerliozSecurity::deviceLabel($agent) === $label, (string) BerliozSecurity::deviceLabel($agent));
}
check('appareil inconnu', BerliozSecurity::deviceLabel('') === null);

exec('rm -rf ' . escapeshellarg($root));
echo $failures === 0 ? "\nTous les tests passent.\n" : "\n{$failures} échec(s).\n";
exit($failures === 0 ? 0 : 1);
