<?php
/**
 * Berlioz Dev — blocage d'adresses IP par le .htaccess racine (action block_ips).
 *
 * Contre-mesure du mode détection de l'option Cybersécurité infra : sans
 * pare-feu CrowdSec sur le serveur, la plateforme demande au module de
 * refuser les IP d'attaque au niveau d'Apache (ou LiteSpeed). Sous nginx le
 * .htaccess n'est pas lu : la réponse le signale (applies=false).
 *
 * Les IP vivent dans un bloc à marqueurs dédié, DISTINCT du bloc des
 * correctifs Tanguy (# BEGIN Berlioz / # END Berlioz, voir
 * BerliozChangesetApplier::patchBlock — sa regex exige la fin de ligne après
 * « Berlioz », elle ne reconnaît donc pas ces marqueurs, et inversement) :
 *
 *   # BEGIN Berlioz IP
 *   ...règles Apache 2.2 et 2.4...
 *   # END Berlioz IP
 *
 * Le bloc est posé en tête de fichier (PrestaShop préserve tout ce qui est
 * hors de ses marqueurs ~~start~~/~~end~~ quand il régénère le .htaccess),
 * remplacé sur place s'il existe, retiré si la liste devient vide. La liste
 * de référence est celle du bloc, relue à chaque appel.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozIpBlock
{
    const BLOCK_BEGIN = '# BEGIN Berlioz IP';
    const BLOCK_END = '# END Berlioz IP';

    /** Nombre max d'entrées dans le bloc (au-delà : rejetées). */
    const MAX_ENTRIES = 500;

    /** Sauvegardes du .htaccess conservées. */
    const BACKUPS_KEPT = 5;

    /**
     * Action block_ips : {add?: [str], remove?: [str]} ; payload vide =
     * lecture seule.
     *
     * @param array $payload
     * @param string|null $rootDir racine PrestaShop (tests)
     * @param string|null $backupDir répertoire des sauvegardes (tests)
     * @param string|null $serverSoftware $_SERVER['SERVER_SOFTWARE'] (tests)
     *
     * @return array{success:bool,blocked:array,rejected:array,sha256:?string,server_software:string,applies:bool,error?:string}
     */
    public static function run(array $payload, $rootDir = null, $backupDir = null, $serverSoftware = null)
    {
        $rootDir = rtrim(isset($rootDir) ? $rootDir : _PS_ROOT_DIR_, '/');
        if ($serverSoftware === null) {
            $serverSoftware = isset($_SERVER['SERVER_SOFTWARE']) ? (string) $_SERVER['SERVER_SOFTWARE'] : '';
        }
        $file = $rootDir . '/.htaccess';
        $current = is_file($file) ? (string) @file_get_contents($file) : '';

        $rejected = [];
        $add = self::normalizeList(isset($payload['add']) ? $payload['add'] : [], $rejected);
        $remove = self::normalizeList(isset($payload['remove']) ? $payload['remove'] : [], $rejected);

        $blocked = self::parseBlocked($current);
        $next = array_values(array_diff($blocked, $remove));
        foreach ($add as $ip) {
            if (in_array($ip, $next, true) || in_array($ip, $remove, true)) {
                continue;
            }
            if (count($next) >= self::MAX_ENTRIES) {
                $rejected[] = $ip;
                continue;
            }
            $next[] = $ip;
        }

        $result = [
            'success' => true,
            'blocked' => $next,
            'rejected' => array_values(array_unique($rejected)),
            'sha256' => is_file($file) ? (@hash_file('sha256', $file) ?: null) : null,
            'server_software' => $serverSoftware,
            'applies' => self::htaccessApplies($serverSoftware),
        ];

        $updated = self::applyBlock($current, $next);
        if ($updated === $current) {
            return $result;
        }

        $error = self::writeAtomic($file, $updated, $current, $backupDir);
        if ($error !== null) {
            $result['success'] = false;
            $result['error'] = $error;
            $result['blocked'] = $blocked;

            return $result;
        }
        clearstatcache(true, $file);
        $result['sha256'] = @hash_file('sha256', $file) ?: null;

        return $result;
    }

    /**
     * Apache et LiteSpeed lisent le .htaccess ; nginx (ou serveur inconnu) non.
     */
    public static function htaccessApplies($serverSoftware)
    {
        $software = strtolower((string) $serverSoftware);

        return strpos($software, 'apache') !== false || strpos($software, 'litespeed') !== false;
    }

    /**
     * IP ou réseau CIDR normalisé (forme canonique), null si invalide.
     * /0 refusé (tout Internet).
     */
    public static function normalize($entry)
    {
        if (!is_string($entry)) {
            return null;
        }
        $entry = trim($entry);
        if ($entry === '' || strlen($entry) > 64) {
            return null;
        }
        $mask = null;
        if (strpos($entry, '/') !== false) {
            $parts = explode('/', $entry);
            if (count($parts) !== 2 || !ctype_digit($parts[1])) {
                return null;
            }
            $entry = $parts[0];
            $mask = (int) $parts[1];
        }
        $isV4 = filter_var($entry, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        $isV6 = !$isV4 && filter_var($entry, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
        if (!$isV4 && !$isV6) {
            return null;
        }
        $packed = @inet_pton($entry);
        $canonical = ($packed !== false) ? @inet_ntop($packed) : false;
        $ip = is_string($canonical) ? strtolower($canonical) : strtolower($entry);
        if ($mask === null) {
            return $ip;
        }
        if ($mask < 1 || $mask > ($isV4 ? 32 : 128)) {
            return null;
        }

        return $ip . '/' . $mask;
    }

    /**
     * IP présentes dans le bloc (lignes « Require not ip »), normalisées.
     */
    public static function parseBlocked($content)
    {
        $inner = self::extractInner($content);
        if ($inner === null) {
            return [];
        }
        $ips = [];
        foreach (preg_split('/\r?\n/', $inner) as $line) {
            if (preg_match('/^\s*Require\s+not\s+ip\s+(.+?)\s*$/i', $line, $m) !== 1) {
                continue;
            }
            foreach (preg_split('/\s+/', $m[1]) as $token) {
                $ip = self::normalize($token);
                if ($ip !== null && !in_array($ip, $ips, true)) {
                    $ips[] = $ip;
                }
            }
        }

        return $ips;
    }

    /**
     * Contenu du bloc pour une liste d'IP (sans les marqueurs).
     */
    public static function renderInner(array $ips)
    {
        $lines = ['<IfModule mod_authz_core.c>', '<RequireAll>', 'Require all granted'];
        foreach ($ips as $ip) {
            $lines[] = 'Require not ip ' . $ip;
        }
        $lines[] = '</RequireAll>';
        $lines[] = '</IfModule>';
        $lines[] = '<IfModule !mod_authz_core.c>';
        $lines[] = 'Order Allow,Deny';
        $lines[] = 'Allow from all';
        foreach ($ips as $ip) {
            $lines[] = 'Deny from ' . $ip;
        }
        $lines[] = '</IfModule>';

        return implode("\n", $lines);
    }

    /**
     * Pose, remplace ou retire le bloc (méthode pure, testable hors PrestaShop).
     */
    public static function applyBlock($current, array $ips)
    {
        $pattern = self::blockPattern();
        if ($ips === []) {
            if (preg_match($pattern, $current) !== 1) {
                return $current;
            }
            // Retire le bloc et la ligne vide qui le séparait du reste.
            return (string) preg_replace(substr($pattern, 0, -3) . '(?:\r?\n)?/ms', '', $current, 1);
        }
        $block = self::BLOCK_BEGIN . "\n" . self::renderInner($ips) . "\n" . self::BLOCK_END . "\n";
        if (preg_match($pattern, $current) === 1) {
            return (string) preg_replace($pattern, $block, $current, 1);
        }
        if ($current === '') {
            return $block;
        }

        return $block . "\n" . $current;
    }

    private static function blockPattern()
    {
        return '/^[ \t]*' . preg_quote(self::BLOCK_BEGIN, '/')
            . '[ \t]*\r?$.*?^[ \t]*' . preg_quote(self::BLOCK_END, '/')
            . '[ \t]*\r?\n?/ms';
    }

    private static function extractInner($content)
    {
        $pattern = '/^[ \t]*' . preg_quote(self::BLOCK_BEGIN, '/')
            . '[ \t]*\r?\n(.*?)^[ \t]*' . preg_quote(self::BLOCK_END, '/') . '[ \t]*\r?$/ms';
        if (preg_match($pattern, (string) $content, $m) !== 1) {
            return null;
        }

        return $m[1];
    }

    private static function normalizeList($values, array &$rejected)
    {
        $out = [];
        if (!is_array($values)) {
            return $out;
        }
        foreach ($values as $value) {
            $ip = self::normalize($value);
            if ($ip === null) {
                $rejected[] = is_scalar($value) ? substr((string) $value, 0, 64) : '';
                continue;
            }
            if (!in_array($ip, $out, true)) {
                $out[] = $ip;
            }
        }

        return $out;
    }

    /**
     * Sauvegarde puis écriture atomique (fichier temporaire + rename).
     *
     * @return string|null message d'erreur, null si succès
     */
    private static function writeAtomic($file, $content, $previous, $backupDir)
    {
        $dir = dirname($file);
        $exists = is_file($file);
        if ($exists ? !is_writable($file) : !is_writable($dir)) {
            return 'Le fichier .htaccess de la boutique n\'est pas inscriptible par PHP '
                . '(droits du fichier ou du répertoire racine) : blocage impossible.';
        }

        if ($exists) {
            self::backup($previous, $backupDir);
        }

        if (is_writable($dir)) {
            $tmp = $dir . '/.htaccess.berlioz-' . bin2hex(BerliozCompat::randomBytes(4));
            if (@file_put_contents($tmp, $content) === strlen($content)) {
                if ($exists) {
                    $perms = @fileperms($file);
                    if ($perms !== false) {
                        @chmod($tmp, $perms & 0777);
                    }
                }
                if (@rename($tmp, $file)) {
                    return null;
                }
            }
            @unlink($tmp);
        }
        // Répertoire racine non inscriptible mais fichier inscriptible :
        // écriture en place sous verrou.
        if ($exists && @file_put_contents($file, $content, LOCK_EX) === strlen($content)) {
            return null;
        }

        return 'Écriture du fichier .htaccess impossible : blocage non appliqué.';
    }

    private static function backup($content, $backupDir)
    {
        if ($backupDir === null) {
            if (!defined('_PS_ROOT_DIR_') || !class_exists('BerliozCompat')) {
                return;
            }
            $backupDir = BerliozCompat::dataDir('backups/ip-block');
        }
        if (!is_dir($backupDir)) {
            @mkdir($backupDir, 0755, true);
        }
        @file_put_contents($backupDir . '/htaccess-' . date('Ymd-His') . '-' . mt_rand(1000, 9999) . '.bak', $content);
        $files = glob($backupDir . '/htaccess-*.bak');
        if (is_array($files) && count($files) > self::BACKUPS_KEPT) {
            sort($files);
            foreach (array_slice($files, 0, count($files) - self::BACKUPS_KEPT) as $old) {
                @unlink($old);
            }
        }
    }
}
