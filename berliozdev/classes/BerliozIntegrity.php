<?php
/**
 * Berlioz Dev — scan d'intégrité des fichiers.
 *
 * Scan incrémental piloté par la plateforme (action integrity_scan) :
 * remonte les fichiers modifiés/créés depuis un horodatage donné (mtime),
 * avec pour chacun sa taille, son sha256 et des indicateurs de suspicion :
 * - php_in_writable_dir : fichier PHP dans un répertoire d'upload/média où
 *   du code n'a rien à faire (motif webshell classique) ;
 * - suspicious_code : motif de code obfusqué/dangereux dans le contenu
 *   (eval(base64_decode(...)), system($_GET...), ...) ;
 * - core_file : fichier sensible à la racine ou .htaccess modifié ;
 * - external_redirect:<hôte> : .htaccess qui redirige vers un domaine
 *   étranger à l'installation (détournement de trafic classique après
 *   intrusion).
 *
 * La CLASSIFICATION (constats, alertes, suggestion de quarantaine) est du
 * ressort de la plateforme — le module observe et rapporte, il ne juge pas.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozIntegrity
{
    /** Nombre max de fichiers détaillés dans une réponse. */
    const MAX_REPORTED = 400;

    /** Taille max lue par fichier pour la recherche de motifs (octets). */
    const MAX_SIGNATURE_SCAN_BYTES = 524288;

    /** Extensions de code exécutables côté serveur. */
    const PHP_EXTENSIONS = ['php', 'php3', 'php4', 'php5', 'php7', 'phtml', 'phar'];

    /**
     * Répertoires de premier niveau où un fichier PHP est un signal fort
     * (uploads, médias, caches).
     */
    const NO_PHP_DIRS = ['img', 'upload', 'download'];

    /**
     * Motifs suspects, recherchés dans le contenu débarrassé de ses espaces
     * (l'obfuscation insère volontiers espaces et retours à la ligne).
     */
    const SUSPICIOUS_PATTERNS = [
        'eval(base64_decode',
        'eval(gzinflate',
        'eval(gzuncompress',
        'eval(str_rot13',
        'eval($_',
        'assert($_',
        'system($_',
        'shell_exec($_',
        'passthru($_',
        'exec($_',
        'popen($_',
        'call_user_func($_',
        'create_function($_',
        'file_put_contents($_',
        'fromCharCode',
        'base64_decode(strrev(',
    ];

    /** Fichiers sensibles (relatifs à la racine) suivis individuellement. */
    const CORE_FILES = ['index.php', '.htaccess', 'init.php'];

    /**
     * Répertoires exclus du scan : gros churn légitime sans valeur de
     * détection (caches compilés, sessions, logs) + état du module.
     */
    const SCAN_EXCLUDES = [
        'var/cache',
        'var/logs',
        'var/sessions',
        'var/berliozdev',
        'img/tmp',
    ];

    /**
     * Scan incrémental des fichiers modifiés depuis $since.
     *
     * @param int $since Horodatage Unix : ne rapporte que mtime > $since
     *
     * @return array{scanned:int,changed:int,reported:array,truncated:bool,duration_ms:int,scan_started:int}
     */
    public static function scan($since)
    {
        $started = microtime(true);
        $scanStarted = time();
        $rootDir = rtrim(_PS_ROOT_DIR_, '/');

        $scanned = 0;
        $changed = 0;
        $reported = [];
        $truncated = false;

        $stack = [''];
        while ($stack !== []) {
            $relDir = array_pop($stack);
            $absDir = ($relDir === '') ? $rootDir : $rootDir . '/' . $relDir;
            $items = @scandir($absDir);
            if ($items === false) {
                continue;
            }
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $rel = ($relDir === '') ? $item : $relDir . '/' . $item;
                if (BerliozExporter::isExcluded($rel, $item, self::SCAN_EXCLUDES)) {
                    continue;
                }
                $abs = $absDir . '/' . $item;
                if (is_link($abs)) {
                    continue;
                }
                if (is_dir($abs)) {
                    $stack[] = $rel;
                    continue;
                }
                if (!is_file($abs)) {
                    continue;
                }
                ++$scanned;
                $mtime = @filemtime($abs);
                if ($mtime === false || $mtime <= $since) {
                    continue;
                }
                ++$changed;
                if (count($reported) >= self::MAX_REPORTED) {
                    $truncated = true;
                    continue;
                }
                $reported[] = self::describeFile($rel, $abs, (int) $mtime);
            }
        }

        return [
            'scanned' => $scanned,
            'changed' => $changed,
            'reported' => $reported,
            'truncated' => $truncated,
            'duration_ms' => (int) round((microtime(true) - $started) * 1000),
            'scan_started' => $scanStarted,
        ];
    }

    /**
     * Décrit un fichier modifié : hash + indicateurs de suspicion.
     *
     * @return array{path:string,size:int,mtime:int,sha256:?string,flags:array}
     */
    private static function describeFile($rel, $abs, $mtime)
    {
        $size = @filesize($abs);
        $size = ($size === false) ? 0 : (int) $size;
        $flags = [];

        $extension = strtolower((string) pathinfo($rel, PATHINFO_EXTENSION));
        $isPhp = in_array($extension, self::PHP_EXTENSIONS, true);

        if ($isPhp && self::isWritableDir($rel)) {
            $flags[] = 'php_in_writable_dir';
        }
        if (in_array($rel, self::CORE_FILES, true) || basename($rel) === '.htaccess') {
            $flags[] = 'core_file';
        }
        if (basename($rel) === '.htaccess') {
            $content = @file_get_contents($abs, false, null, 0, self::MAX_SIGNATURE_SCAN_BYTES);
            $host = ($content === false) ? null
                : self::externalRedirectHost($content, self::shopHosts());
            if ($host !== null) {
                $flags[] = 'external_redirect:' . $host;
            }
        }

        // Recherche de motifs uniquement sur du code (php/js) modifié
        if ($isPhp || $extension === 'js') {
            $pattern = self::matchSuspiciousPattern($abs);
            if ($pattern !== null) {
                $flags[] = 'suspicious_code:' . $pattern;
            }
        }

        return [
            'path' => $rel,
            'size' => $size,
            'mtime' => $mtime,
            'sha256' => @hash_file('sha256', $abs) ?: null,
            'flags' => $flags,
        ];
    }

    /**
     * Premier hôte externe vers lequel un .htaccess redirige (Redirect,
     * RedirectMatch, RedirectPermanent, RedirectTemp, ou RewriteRule vers une
     * URL absolue http(s)), null si toutes les cibles restent sur les
     * boutiques de l'installation. Méthode pure (testable hors PrestaShop).
     *
     * @param string $content contenu du .htaccess
     * @param array $shopHosts hôtes des boutiques (comparés sans « www. »)
     *
     * @return string|null
     */
    public static function externalRedirectHost($content, array $shopHosts)
    {
        $known = [];
        foreach ($shopHosts as $host) {
            $host = self::normalizeHost($host);
            if ($host !== '') {
                $known[$host] = true;
            }
        }
        foreach (preg_split('/\r?\n/', (string) $content) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            $tokens = preg_split('/\s+/', $line);
            $directive = strtolower($tokens[0]);
            if (in_array($directive, ['redirect', 'redirectmatch', 'redirectpermanent', 'redirecttemp'], true)) {
                $targets = array_slice($tokens, 1);
            } elseif ($directive === 'rewriterule' && isset($tokens[2])) {
                $targets = [$tokens[2]];
            } else {
                continue;
            }
            foreach ($targets as $target) {
                $target = trim($target, '"\'');
                if (preg_match('#^https?://([^/:?\#\s]+)#i', $target, $m) !== 1) {
                    continue;
                }
                // Hôte calculé (%{HTTP_HOST}, $1...) : reste sur la boutique
                if (strpos($m[1], '%') !== false || strpos($m[1], '$') !== false) {
                    continue;
                }
                $host = self::normalizeHost($m[1]);
                if ($host !== '' && !isset($known[$host])) {
                    return $host;
                }
            }
        }

        return null;
    }

    private static function normalizeHost($host)
    {
        $host = strtolower(trim((string) $host));
        $host = preg_replace('/:\d+$/', '', $host);

        return (strpos($host, 'www.') === 0) ? substr($host, 4) : $host;
    }

    /** Domaines (http et https) de toutes les boutiques de l'installation. */
    private static function shopHosts()
    {
        static $hosts = null;
        if ($hosts !== null) {
            return $hosts;
        }
        $hosts = [];
        if (class_exists('Shop')) {
            try {
                foreach (Shop::getShops(false) as $shop) {
                    foreach (['domain', 'domain_ssl'] as $key) {
                        if (!empty($shop[$key])) {
                            $hosts[] = (string) $shop[$key];
                        }
                    }
                }
            } catch (Exception $e) {
                $hosts = [];
            }
        }

        return $hosts;
    }

    /** Le chemin relève-t-il d'un répertoire où le PHP est anormal ? */
    private static function isWritableDir($rel)
    {
        foreach (self::NO_PHP_DIRS as $dir) {
            if (strpos($rel, $dir . '/') === 0) {
                return true;
            }
        }
        // caches de thèmes (PS 1.6/8 selon config smarty)
        if (preg_match('#^themes/[^/]+/cache/#', $rel) === 1) {
            return true;
        }

        return false;
    }

    /**
     * Cherche un motif suspect dans le début du fichier (espaces retirés).
     *
     * @return string|null Le motif trouvé, ou null
     */
    private static function matchSuspiciousPattern($abs)
    {
        $content = @file_get_contents($abs, false, null, 0, self::MAX_SIGNATURE_SCAN_BYTES);
        if ($content === false || $content === '') {
            return null;
        }
        $normalized = preg_replace('/\s+/', '', $content);
        if ($normalized === null) {
            $normalized = $content;
        }
        foreach (self::SUSPICIOUS_PATTERNS as $pattern) {
            if (stripos($normalized, $pattern) !== false) {
                return $pattern;
            }
        }

        return null;
    }
}
