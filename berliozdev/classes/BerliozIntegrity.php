<?php
/**
 * Berlioz Dev — scan d'intégrité des fichiers.
 *
 * Scan incrémental piloté par la plateforme (action integrity_scan) :
 * remonte les fichiers modifiés/créés depuis un horodatage donné, avec pour
 * chacun sa taille, son sha256 et des indicateurs de suspicion :
 * - php_in_writable_dir : fichier PHP dans un répertoire d'upload/média où
 *   du code n'a rien à faire (motif webshell classique) ;
 * - suspicious_code : motif de code obfusqué/dangereux dans le contenu
 *   (eval(base64_decode(...)), system($_GET...), inclusion d'un flux
 *   compress.zlib:// ou phar:// par une variable...) ;
 * - hidden_code:<gzip|php> : fichier d'un répertoire média (hors images)
 *   qui contient du PHP ou une archive gzip sous une autre extension
 *   (charge déguisée en .pdf, .txt, .po...) ;
 * - backdated : date de modification antérieure de plus d'un jour à la date
 *   de changement d'inode (touch -d / touch -r pour cacher un dépôt) ;
 * - core_file : fichier sensible à la racine ou .htaccess modifié ;
 * - external_redirect:<hôte> : .htaccess qui redirige vers un domaine
 *   étranger à l'installation (détournement de trafic classique après
 *   intrusion) ;
 * - htaccess_risk:<php_handler|auto_prepend|cloaking> : .htaccess porteur
 *   d'une directive dangereuse (voir htaccessRisk).
 *
 * Date retenue : la plus récente de mtime et ctime. La mtime seule se
 * falsifie sans droits particuliers ; la ctime non. Cas réel du 2026-12-01 :
 * porte dérobée ajoutée à un fichier de vendor/ et charge gzip déposée en
 * img/p/.../index.pdf, toutes deux antidatées (2017, 2025) : invisibles au
 * scan par mtime. Revers : un chmod -R, une mise à jour du cœur ou une
 * restauration changent la ctime de milliers de fichiers. Les fichiers
 * porteurs d'un indicateur passent donc toujours avant les autres dans la
 * réponse, et le scan s'arrête au bout de SCAN_TIME_BUDGET secondes
 * (complete=false : la plateforme rejoue la même fenêtre).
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

    /**
     * Flux qu'une porte dérobée inclut pour exécuter une charge cachée
     * (compress.zlib:// lit un fichier gzip comme du PHP). Suspects quand le
     * même fichier inclut un chemin calculé (include $a . $b).
     */
    const INCLUDE_STREAMS = ['compress.zlib://', 'compress.bzip2://', 'phar://', 'zip://', 'data://', 'php://input'];

    /** Obfuscation par sauts : au moins autant de goto avec un eval(. */
    const GOTO_OBFUSCATION_MIN = 30;

    /** Extensions d'images : pas de lecture d'en-tête (trop nombreuses). */
    const IMAGE_EXTENSIONS = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'svg', 'ico', 'bmp'];

    /** Octets lus en tête d'un fichier média pour y chercher du code caché. */
    const HEADER_BYTES = 1024;

    /** Écart mtime / ctime au-delà duquel un fichier est dit antidaté. */
    const BACKDATE_MARGIN = 86400;

    /** Durée max d'un scan (secondes) : au-delà, réponse partielle. */
    const SCAN_TIME_BUDGET = 150;

    /** Fichiers sensibles (relatifs à la racine) suivis individuellement. */
    const CORE_FILES = ['index.php', '.htaccess', 'init.php'];

    /**
     * Extensions qu'un .htaccess peut confier au moteur PHP sans soupçon :
     * celles de PHP (php8, phtml...) et les pages HTML des sites anciens.
     */
    const PHP_HANDLER_EXTENSIONS = '/^\.?(php\d*|phtml|phar|pht|phps|s?html?)$/i';

    /** Extensions non PHP visées par un bloc <Files> / <FilesMatch>. */
    const NON_PHP_IN_PATTERN = '/\b(jpe?g|png|gif|webp|ico|bmp|svg|txt|pdf|css|js|log|zip|xml|json)\b/i';

    /** Moteurs de recherche visés par un contenu servi aux seuls robots. */
    const SEARCH_ENGINES = '/google|bing|yahoo|yandex|baidu|duckduck/i';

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
     * @param int $since Horodatage Unix : ne rapporte que max(mtime, ctime) > $since
     * @param int $timeBudget secondes avant une réponse partielle
     *
     * @return array{scanned:int,changed:int,reported:array,truncated:bool,complete:bool,duration_ms:int,scan_started:int}
     */
    public static function scan($since, $timeBudget = self::SCAN_TIME_BUDGET)
    {
        $started = microtime(true);
        $scanStarted = time();
        $rootDir = rtrim(_PS_ROOT_DIR_, '/');
        @set_time_limit((int) $timeBudget + 60);

        $scanned = 0;
        $changed = 0;
        // Fichiers porteurs d'un indicateur d'abord, puis les autres
        $flagged = [];
        $plain = [];
        $truncated = false;
        $complete = true;

        $stack = [''];
        while ($stack !== []) {
            if (microtime(true) - $started > $timeBudget) {
                $complete = false;
                $truncated = true;
                break;
            }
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
                if ($mtime === false) {
                    continue;
                }
                $ctime = @filectime($abs);
                $ctime = ($ctime === false) ? (int) $mtime : (int) $ctime;
                if (max((int) $mtime, $ctime) <= $since) {
                    continue;
                }
                ++$changed;
                $flags = self::flagsFor($rel, $abs, (int) $mtime, $ctime);
                // « antidaté » seul ne fait pas passer devant : une archive
                // extraite (mise à jour du cœur, restauration) garde ses dates
                // d'origine et le serait tout entière
                if (array_diff($flags, ['backdated']) !== []) {
                    if (count($flagged) < self::MAX_REPORTED) {
                        $flagged[] = self::entry($rel, $abs, (int) $mtime, $ctime, $flags);
                    } else {
                        $truncated = true;
                    }
                } elseif (count($plain) < self::MAX_REPORTED) {
                    $plain[] = self::entry($rel, $abs, (int) $mtime, $ctime, $flags);
                } else {
                    $truncated = true;
                }
            }
        }

        $room = max(0, self::MAX_REPORTED - count($flagged));
        if (count($plain) > $room) {
            $truncated = true;
        }

        return [
            'scanned' => $scanned,
            'changed' => $changed,
            'reported' => array_merge($flagged, array_slice($plain, 0, $room)),
            'truncated' => $truncated,
            'complete' => $complete,
            'duration_ms' => (int) round((microtime(true) - $started) * 1000),
            'scan_started' => $scanStarted,
        ];
    }

    /** @return array{path:string,size:int,mtime:int,ctime:int,sha256:?string,flags:array} */
    private static function entry($rel, $abs, $mtime, $ctime, array $flags)
    {
        $size = @filesize($abs);

        return [
            'path' => $rel,
            'size' => ($size === false) ? 0 : (int) $size,
            'mtime' => $mtime,
            'ctime' => $ctime,
            'sha256' => @hash_file('sha256', $abs) ?: null,
            'flags' => $flags,
        ];
    }

    /**
     * Indicateurs de suspicion d'un fichier modifié.
     *
     * @return string[]
     */
    public static function flagsFor($rel, $abs, $mtime, $ctime)
    {
        $flags = [];

        $extension = strtolower((string) pathinfo($rel, PATHINFO_EXTENSION));
        $isPhp = in_array($extension, self::PHP_EXTENSIONS, true);
        $inWritableDir = self::isWritableDir($rel);

        if ($isPhp && $inWritableDir) {
            $flags[] = 'php_in_writable_dir';
        }
        if ($inWritableDir && !$isPhp && !in_array($extension, self::IMAGE_EXTENSIONS, true)) {
            $hidden = self::hiddenCode(@file_get_contents($abs, false, null, 0, self::HEADER_BYTES));
            if ($hidden !== null) {
                $flags[] = 'hidden_code:' . $hidden;
            }
        }
        if ($ctime - $mtime > self::BACKDATE_MARGIN) {
            $flags[] = 'backdated';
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
            $risk = ($content === false) ? null : self::htaccessRisk($content);
            if ($risk !== null) {
                $flags[] = 'htaccess_risk:' . $risk;
            }
        }

        // Recherche de motifs uniquement sur du code (php/js) modifié
        if ($isPhp || $extension === 'js') {
            $content = @file_get_contents($abs, false, null, 0, self::MAX_SIGNATURE_SCAN_BYTES);
            $pattern = ($content === false) ? null : self::suspiciousPattern($content);
            if ($pattern !== null) {
                $flags[] = 'suspicious_code:' . $pattern;
            }
        }

        return $flags;
    }

    /**
     * Code caché dans l'en-tête d'un fichier média : 'gzip' (archive sous
     * une autre extension, lisible par include compress.zlib://), 'php'
     * (balise PHP), null sinon. Méthode pure (testable hors PrestaShop).
     *
     * @param string|false $header premiers octets du fichier
     *
     * @return string|null
     */
    public static function hiddenCode($header)
    {
        if (!is_string($header) || $header === '') {
            return null;
        }
        if (strncmp($header, "\x1f\x8b", 2) === 0) {
            return 'gzip';
        }
        if (stripos($header, '<?php') !== false || strpos($header, '<?=') !== false) {
            return 'php';
        }

        return null;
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
            } elseif (in_array($directive, ['rewriterule', 'errordocument'], true) && isset($tokens[2])) {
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

    /**
     * Directive dangereuse d'un .htaccess, null sinon. Le CMS et les modules
     * réécrivent ces fichiers sans cesse : seul leur contenu est un signal.
     * Méthode pure (testable hors PrestaShop).
     *
     * - 'php_handler' : AddType / AddHandler qui confie au moteur PHP une
     *   extension non PHP (.jpg, .txt...), ou SetHandler / ForceType PHP hors
     *   d'un bloc <Files> / <FilesMatch> limité aux fichiers PHP : une image
     *   déposée devient un webshell ;
     * - 'auto_prepend' : php_value auto_prepend_file / auto_append_file, du
     *   code ajouté à chaque page (sauf le pare-feu de Wordfence) ;
     * - 'cloaking' : RewriteCond sur le navigateur ou le site d'origine qui
     *   vise un moteur de recherche, suivie d'une RewriteRule qui sert autre
     *   chose au lieu de bloquer (spam SEO montré aux seuls robots).
     *
     * @param string $content contenu du .htaccess
     *
     * @return string|null
     */
    public static function htaccessRisk($content)
    {
        $filesPattern = null;
        $engineCondition = false;
        foreach (preg_split('/\r?\n/', (string) $content) as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            if (preg_match('#^<Files(?:Match)?\s+(.*)>$#i', $line, $m) === 1) {
                $filesPattern = $m[1];
                continue;
            }
            if (preg_match('#^</Files(?:Match)?>#i', $line) === 1) {
                $filesPattern = null;
                continue;
            }
            $tokens = preg_split('/\s+/', $line);
            $directive = strtolower($tokens[0]);
            $args = array_slice($tokens, 1);
            if (in_array($directive, ['addtype', 'addhandler'], true) && isset($args[1])
                && stripos($args[0], 'php') !== false) {
                foreach (array_slice($args, 1) as $extension) {
                    if (preg_match(self::PHP_HANDLER_EXTENSIONS, trim($extension, '"\'')) !== 1) {
                        return 'php_handler';
                    }
                }
            } elseif (in_array($directive, ['sethandler', 'forcetype'], true) && isset($args[0])
                && stripos($args[0], 'php') !== false) {
                if ($filesPattern === null || stripos($filesPattern, 'ph') === false
                    || preg_match(self::NON_PHP_IN_PATTERN, $filesPattern) === 1) {
                    return 'php_handler';
                }
            } elseif (in_array($directive, ['php_value', 'php_admin_value'], true) && isset($args[1])
                && in_array(strtolower($args[0]), ['auto_prepend_file', 'auto_append_file'], true)) {
                $target = strtolower(trim($args[1], '"\''));
                if ($target !== 'none' && basename($target) !== 'wordfence-waf.php') {
                    return 'auto_prepend';
                }
            } elseif ($directive === 'rewritecond' && isset($args[1])) {
                if (preg_match('#%\{HTTP_(USER_AGENT|REFERER)\}#i', $args[0]) === 1
                    && $args[1][0] !== '!' && preg_match(self::SEARCH_ENGINES, $args[1]) === 1) {
                    $engineCondition = true;
                }
            } elseif ($directive === 'rewriterule') {
                if ($engineCondition && isset($args[1]) && $args[1] !== '-'
                    && !self::rewriteBlocks(isset($args[2]) ? $args[2] : '')) {
                    return 'cloaking';
                }
                $engineCondition = false;
            }
        }

        return null;
    }

    /** Une RewriteRule qui refuse la requête ([F], [G], R=4xx) ? */
    private static function rewriteBlocks($flags)
    {
        return preg_match('/[\[,]\s*(F|G|forbidden|gone|R=4\d\d)\s*[,\]]/i', $flags) === 1;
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
     * Motif suspect dans un contenu de code (espaces retirés), null sinon.
     * Méthode pure (testable hors PrestaShop).
     *
     * - les motifs de SUSPICIOUS_PATTERNS ;
     * - 'stream_include' : un flux de INCLUDE_STREAMS et une inclusion d'un
     *   chemin calculé (include_once $a . $b) dans le même fichier. Le flux
     *   peut être découpé par des espaces (« c omp re s s . zl i b:// »
     *   recollé par str_replace) : la recherche se fait sans espaces ;
     * - 'goto_eval' : eval( au milieu d'au moins GOTO_OBFUSCATION_MIN goto
     *   (obfuscation par sauts des webshells).
     *
     * @param string $content
     *
     * @return string|null Le motif trouvé, ou null
     */
    public static function suspiciousPattern($content)
    {
        if (!is_string($content) || $content === '') {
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
        if (preg_match('/\b(?:include|require)(?:_once)?\s*\(?\s*\$/i', $content) === 1) {
            foreach (self::INCLUDE_STREAMS as $stream) {
                // Flux découpé par des espaces (n'existe qu'une fois les
                // espaces retirés) : jamais dans du code légitime. Flux en
                // clair : seulement avec une inclusion recollée ($a . $b).
                $hidden = stripos($normalized, $stream) !== false && stripos($content, $stream) === false;
                $glued = stripos($content, $stream) !== false
                    && preg_match('/\b(?:include|require)(?:_once)?\s*\(?\s*\$\w+\s*\.\s*\$\w+/i', $content) === 1;
                if ($hidden || $glued) {
                    return 'stream_include';
                }
            }
        }
        if (stripos($normalized, 'eval(') !== false
                && preg_match_all('/\bgoto\s+\w+\s*;/i', $content) >= self::GOTO_OBFUSCATION_MIN) {
            return 'goto_eval';
        }

        return null;
    }
}
