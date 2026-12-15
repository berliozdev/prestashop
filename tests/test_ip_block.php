<?php
/**
 * Tests de l'action block_ips (bloc « # BEGIN Berlioz IP » du .htaccess) et
 * de la détection de redirection externe du scan d'intégrité.
 *
 * Exécution : php tests/test_ip_block.php
 * (aucune dépendance PrestaShop : run() est exercé sur un répertoire
 * temporaire, externalRedirectHost est une méthode pure.)
 */
define('_PS_VERSION_', '8.0.0');
require __DIR__ . '/../berliozdev/classes/BerliozCompat.php';
require __DIR__ . '/../berliozdev/classes/BerliozChangesetApplier.php';
require __DIR__ . '/../berliozdev/classes/BerliozIpBlock.php';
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

$psHtaccess = "# ~~start~~ Do not remove this comment\n"
    . "RewriteEngine on\nRewriteRule . - [E=REWRITEBASE:/]\n"
    . "# ~~end~~ Do not remove this comment\n";

/* ------------------------------------------------------------------ */
/* Validation des IP                                                   */
/* ------------------------------------------------------------------ */

check('IPv4', BerliozIpBlock::normalize('203.0.113.7') === '203.0.113.7');
check('IPv4 avec espaces', BerliozIpBlock::normalize(' 203.0.113.7 ') === '203.0.113.7');
check('IPv6 canonique', BerliozIpBlock::normalize('2001:DB8:0:0::1') === '2001:db8::1');
check('CIDR v4', BerliozIpBlock::normalize('198.51.100.0/24') === '198.51.100.0/24');
check('CIDR v6', BerliozIpBlock::normalize('2001:db8::/32') === '2001:db8::/32');
check('/0 refusé', BerliozIpBlock::normalize('0.0.0.0/0') === null);
check('masque v4 > 32 refusé', BerliozIpBlock::normalize('10.0.0.0/33') === null);
check('masque non numérique refusé', BerliozIpBlock::normalize('10.0.0.0/a') === null);
check('IP invalide refusée', BerliozIpBlock::normalize('300.1.1.1') === null);
check('injection refusée', BerliozIpBlock::normalize("1.2.3.4\nRequire all denied") === null);
check('non-chaîne refusée', BerliozIpBlock::normalize(['1.2.3.4']) === null);

/* ------------------------------------------------------------------ */
/* applyBlock / parseBlocked (méthodes pures)                          */
/* ------------------------------------------------------------------ */

$withBlock = BerliozIpBlock::applyBlock($psHtaccess, ['203.0.113.7', '198.51.100.0/24']);
check('bloc inséré en tête', strpos($withBlock, BerliozIpBlock::BLOCK_BEGIN . "\n") === 0
    && substr($withBlock, -strlen($psHtaccess)) === $psHtaccess);
check('règles Apache 2.4', strpos($withBlock, "Require not ip 203.0.113.7\n") !== false
    && strpos($withBlock, "Require all granted") !== false);
check('règles Apache 2.2', strpos($withBlock, "Deny from 198.51.100.0/24\n") !== false
    && strpos($withBlock, "Order Allow,Deny") !== false);
check('relecture du bloc', BerliozIpBlock::parseBlocked($withBlock) === ['203.0.113.7', '198.51.100.0/24']);
check('idempotence', BerliozIpBlock::applyBlock($withBlock, ['203.0.113.7', '198.51.100.0/24']) === $withBlock);

$replaced = BerliozIpBlock::applyBlock($withBlock, ['203.0.113.9']);
check('remplacement sur place', BerliozIpBlock::parseBlocked($replaced) === ['203.0.113.9']
    && substr_count($replaced, BerliozIpBlock::BLOCK_BEGIN) === 1);
check('retrait complet si liste vide', BerliozIpBlock::applyBlock($withBlock, []) === $psHtaccess);
check('liste vide sans bloc : inchangé', BerliozIpBlock::applyBlock($psHtaccess, []) === $psHtaccess);

// Cohabitation avec le bloc des correctifs Tanguy (# BEGIN Berlioz).
$tanguy = BerliozChangesetApplier::patchBlock($psHtaccess, "Header set X-Frame-Options \"SAMEORIGIN\"");
$both = BerliozIpBlock::applyBlock($tanguy, ['203.0.113.7']);
check('bloc Tanguy intact', strpos($both, $tanguy) !== false);
$tanguyAgain = BerliozChangesetApplier::patchBlock($both, "Header set X-New \"on\"");
check('patchBlock ne touche pas le bloc IP',
    BerliozIpBlock::parseBlocked($tanguyAgain) === ['203.0.113.7']
    && strpos($tanguyAgain, "Header set X-New \"on\"") !== false
    && substr_count($tanguyAgain, BerliozChangesetApplier::BLOCK_BEGIN . "\n") === 1);
check('retrait du bloc IP laisse le bloc Tanguy', BerliozIpBlock::applyBlock($both, []) === $tanguy);

/* ------------------------------------------------------------------ */
/* run() sur un répertoire temporaire                                  */
/* ------------------------------------------------------------------ */

$root = sys_get_temp_dir() . '/berlioz-ipblock-' . getmypid();
$backups = $root . '-backups';
@mkdir($root, 0755, true);
file_put_contents($root . '/.htaccess', $psHtaccess);

$r = BerliozIpBlock::run([], $root, $backups, 'Apache/2.4.62 (Debian)');
check('lecture seule', $r['success'] && $r['blocked'] === [] && $r['applies'] === true
    && file_get_contents($root . '/.htaccess') === $psHtaccess && !is_dir($backups));

$r = BerliozIpBlock::run(['add' => ['203.0.113.7', 'pas-une-ip', '0.0.0.0/0', '203.0.113.7']], $root, $backups, 'Apache');
check('ajout', $r['success'] && $r['blocked'] === ['203.0.113.7']);
check('rejets renvoyés', $r['rejected'] === ['pas-une-ip', '0.0.0.0/0']);
check('sha256 du fichier écrit', $r['sha256'] === hash_file('sha256', $root . '/.htaccess'));
check('sauvegarde posée', count(glob($backups . '/htaccess-*.bak')) === 1);

$r = BerliozIpBlock::run(['add' => ['2001:db8::1'], 'remove' => ['203.0.113.7']], $root, $backups, 'nginx/1.24');
check('ajout + retrait', $r['blocked'] === ['2001:db8::1']);
check('nginx : applies=false', $r['applies'] === false && $r['server_software'] === 'nginx/1.24');

$r = BerliozIpBlock::run(['remove' => ['2001:db8::1']], $root, $backups, 'LiteSpeed');
check('liste vide : bloc retiré', $r['blocked'] === [] && $r['applies'] === true
    && file_get_contents($root . '/.htaccess') === $psHtaccess);
check('aucun fichier temporaire laissé', glob($root . '/.htaccess.berlioz-*') === []);

chmod($root . '/.htaccess', 0444);
$r = BerliozIpBlock::run(['add' => ['203.0.113.7']], $root, $backups, 'Apache');
$readOnly = !is_writable($root . '/.htaccess');
check('fichier non inscriptible : échec clair', !$readOnly
    || (!$r['success'] && strpos($r['error'], 'inscriptible') !== false && $r['blocked'] === []));
chmod($root . '/.htaccess', 0644);

array_map('unlink', glob($backups . '/*'));
@rmdir($backups);
array_map('unlink', glob($root . '/{,.}[!.]*', GLOB_BRACE));
@rmdir($root);

/* ------------------------------------------------------------------ */
/* Redirection externe (intégrité)                                     */
/* ------------------------------------------------------------------ */

$hosts = ['www.ma-boutique.fr', 'mon-autre-boutique.com'];
check('aucune redirection', BerliozIntegrity::externalRedirectHost($psHtaccess, $hosts) === null);
check('redirection interne (www ignoré)', BerliozIntegrity::externalRedirectHost(
    "Redirect 301 /old https://ma-boutique.fr/new\n", $hosts) === null);
check('RewriteRule vers une autre boutique', BerliozIntegrity::externalRedirectHost(
    "RewriteRule ^promo$ https://www.mon-autre-boutique.com/promo [R=301,L]\n", $hosts) === null);
check('RewriteRule %{HTTP_HOST}', BerliozIntegrity::externalRedirectHost(
    "RewriteRule ^(.*)$ https://%{HTTP_HOST}/$1 [R=301,L]\n", $hosts) === null);
check('Redirect externe', BerliozIntegrity::externalRedirectHost(
    "Redirect 302 / https://evil.example/landing\n", $hosts) === 'evil.example');
check('RedirectMatch externe', BerliozIntegrity::externalRedirectHost(
    "RedirectMatch 301 ^/(.*)$ http://www.spam-pharma.test:8080/$1\n", $hosts) === 'spam-pharma.test');
check('RewriteRule externe', BerliozIntegrity::externalRedirectHost(
    "RewriteCond %{HTTP_REFERER} google\nRewriteRule .* \"https://casino.example/\" [R,L]\n", $hosts) === 'casino.example');
check('commentaire ignoré', BerliozIntegrity::externalRedirectHost(
    "# Redirect 301 / https://evil.example/\n", $hosts) === null);
check('premier hôte externe seulement', BerliozIntegrity::externalRedirectHost(
    "Redirect / https://a.example/\nRedirect /b https://b.example/\n", $hosts) === 'a.example');
check('ErrorDocument externe', BerliozIntegrity::externalRedirectHost(
    "ErrorDocument 404 https://spam.example/\n", $hosts) === 'spam.example');
check('ErrorDocument local', BerliozIntegrity::externalRedirectHost(
    "ErrorDocument 404 /index.php?controller=404\n", $hosts) === null);

/* ------------------------------------------------------------------ */
/* Directives dangereuses (intégrité)                                  */
/* ------------------------------------------------------------------ */

$risk = function ($content) {
    return BerliozIntegrity::htaccessRisk($content);
};
// Fichiers réécrits par PrestaShop, les hébergeurs et les modules : rien
$psGenerated = "# ~~start~~ Do not remove this comment, Prestashop will keep automatically the code outside this comment when .htaccess will be generated again\n"
    . "<IfModule mod_rewrite.c>\nRewriteEngine on\nRewriteRule ^([0-9]+)(\\-[\\.*_a-zA-Z0-9-]*)?(-[0-9]+)?/.+\\.jpg$ %{ENV:REWRITEBASE}img/p/$1/$1$2$3.jpg [L]\n</IfModule>\n"
    . "<IfModule mod_mime.c>\nAddType application/vnd.ms-fontobject .eot\nAddType font/ttf .ttf\n</IfModule>\n"
    . "<Files composer.lock>\nRequire all denied\n</Files>\n";
check('.htaccess de PrestaShop : rien', $risk($psGenerated . $psHtaccess) === null);
check('cPanel : PHP 8.1 par défaut', $risk("<IfModule mime_module>\n  AddHandler application/x-httpd-ea-php81 .php .php8 .phtml\n</IfModule>\n") === null);
check('LiteSpeed dans un FilesMatch PHP', $risk("<FilesMatch \"\\.(php4|php5|php3|php2|php|phtml)$\">\nSetHandler application/x-lsphp74\n</FilesMatch>\n") === null);
check('site ancien : .html en PHP', $risk("AddType application/x-httpd-php .php .html\n") === null);
check('protection de dossier de module', $risk("<Files *.php>\norder allow,deny\ndeny from all\n</Files>\n") === null);
check('Wordfence', $risk("php_value auto_prepend_file '/var/www/wordfence-waf.php'\n") === null);
check('auto_prepend_file none', $risk("php_value auto_prepend_file none\n") === null);
check('robots indésirables bloqués', $risk("RewriteCond %{HTTP_USER_AGENT} (AhrefsBot|Baiduspider|YandexBot) [NC]\nRewriteRule .* - [F,L]\n") === null);
check('refus 403 par R=403', $risk("RewriteCond %{HTTP_USER_AGENT} yandex [NC]\nRewriteRule .* /x [R=403,L]\n") === null);
check('referer Google exclu', $risk("RewriteCond %{HTTP_REFERER} !google [NC]\nRewriteRule ^promo$ /index.php [L]\n") === null);
check('variable d\'environnement pour Googlebot', $risk("RewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule .* - [E=bot:1]\n") === null);
check('commentaire ignoré', $risk("# AddType application/x-httpd-php .jpg\n") === null);
check('php_value ordinaire (bloc Berlioz)', $risk("php_value memory_limit 512M\n") === null);
// Signatures d'intrusion
check('images exécutées comme du PHP', $risk("AddType application/x-httpd-php .jpg .png\n") === 'php_handler');
check('AddHandler sur .txt', $risk("AddHandler application/x-httpd-php5 .php .txt\n") === 'php_handler');
check('SetHandler PHP sur tout le dossier', $risk("SetHandler application/x-httpd-php\n") === 'php_handler');
check('SetHandler PHP sur des images', $risk("<FilesMatch \"\\.(jpe?g|gif)$\">\nSetHandler application/x-httpd-php\n</FilesMatch>\n") === 'php_handler');
check('ForceType PHP', $risk("<Files logo>\nForceType application/x-httpd-php\n</Files>\n") === 'php_handler');
check('auto_prepend_file', $risk("php_value auto_prepend_file \"/tmp/.x/inc.php\"\n") === 'auto_prepend');
check('auto_append_file', $risk("php_value auto_append_file img/p/1/index.pdf\n") === 'auto_prepend');
check('page cachée servie à Google', $risk("RewriteCond %{HTTP_USER_AGENT} (google|bing) [NC]\nRewriteRule ^(.*)$ cache/spam.php?p=$1 [L]\n") === 'cloaking');
check('visiteurs venus de Google détournés', $risk("RewriteCond %{HTTP_REFERER} .*yahoo.* [OR]\nRewriteCond %{HTTP_REFERER} .*google.*\nRewriteRule ^(.*)$ /upload/s.php [L]\n") === 'cloaking');

echo $failures === 0 ? "\nTous les tests passent.\n" : "\n{$failures} échec(s).\n";
exit($failures === 0 ? 0 : 1);
