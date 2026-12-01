<?php
/**
 * Berlioz Dev — état de sécurité de l'installation, remonté dans
 * l'inventaire (clé `security`) : comptes du back-office et réglages de
 * durcissement. La plateforme en tire les constats (surveillance/shop_security.py).
 *
 * Rien de secret ne sort : ni empreinte de mot de passe (seulement son
 * algorithme), ni nom du dossier d'administration (seulement s'il est
 * devinable). Chaque bloc est indépendant et jamais fatal.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozSecurity
{
    /** Fenêtre des connexions au back-office lues dans ps_log (jours). */
    const LOGIN_WINDOW_DAYS = 30;

    /** Nombre max de couples (employé, IP) remontés. */
    const MAX_LOGINS = 100;

    /** Dernières lignes de ps_log examinées. */
    const LOG_SCAN_ROWS = 50000;

    /** Adresses IP vues sur le back-office (JSON en configuration globale). */
    const CONF_BO_IPS = 'BERLIOZDEV_BO_IPS';

    /** Appareils (navigateur · système) retenus par couple (employé, IP). */
    const MAX_DEVICES = 3;

    /** Noms de dossier d'administration essayés en premier par les robots. */
    const GUESSABLE_ADMIN_DIRS = [
        'admin', 'admin1', 'admin123', 'administration', 'administrator', 'adm',
        'backoffice', 'back-office', 'bo', 'admin-dev', 'adminps', 'psadmin',
        'manager', 'gestion',
    ];

    /** Fichiers oubliés à la racine qui exposent la configuration ou des données. */
    const SENSITIVE_FILES = [
        'phpinfo.php', 'info.php', 'test.php', 'php.php', 'adminer.php',
        '.env', 'config.php.bak', 'settings.inc.php.bak', 'dump.sql',
    ];

    /** Extensions d'archive ou de sauvegarde à la racine. */
    const BACKUP_EXTENSIONS = ['sql', 'sql.gz', 'sql.zip', 'zip', 'tar', 'tar.gz', 'tgz', 'gz', 'bak', '7z', 'rar'];

    public static function collect()
    {
        return [
            'admins' => self::admins(),
            'logins' => self::mergeLogins(self::recentLogins(), self::backOfficeVisits()),
            'hardening' => self::hardening(),
        ];
    }

    /**
     * Employés du back-office. `hash` = algorithme de l'empreinte du mot de
     * passe (bcrypt/argon2 ou md5 hérité de PrestaShop 1.6), jamais l'empreinte.
     */
    public static function admins()
    {
        $prefix = _DB_PREFIX_;
        try {
            $rows = Db::getInstance()->executeS(
                'SELECT e.*, pl.`name` AS profile_name FROM `' . $prefix . 'employee` e '
                . 'LEFT JOIN `' . $prefix . 'profile_lang` pl ON pl.`id_profile` = e.`id_profile` '
                . 'AND pl.`id_lang` = ' . (int) Configuration::get('PS_LANG_DEFAULT') . ' '
                . 'ORDER BY e.`id_employee`'
            );
        } catch (Throwable $e) {
            return null;
        } catch (Exception $e) {
            return null;
        }
        if (!is_array($rows)) {
            return null;
        }
        $superProfile = defined('_PS_ADMIN_PROFILE_') ? (int) _PS_ADMIN_PROFILE_ : 1;
        $out = [];
        foreach ($rows as $row) {
            $get = static function ($key) use ($row) {
                return isset($row[$key]) ? (string) $row[$key] : '';
            };
            $out[] = [
                'id' => (int) $get('id_employee'),
                'email' => $get('email'),
                'firstname' => $get('firstname'),
                'lastname' => $get('lastname'),
                'profile_id' => (int) $get('id_profile'),
                'profile' => $get('profile_name'),
                'super_admin' => (int) $get('id_profile') === $superProfile,
                'active' => (int) $get('active') === 1,
                'last_connection' => self::date($get('last_connection_date')),
                'password_changed' => self::date($get('last_passwd_gen')),
                'hash' => self::hashAlgo($get('passwd')),
            ];
        }

        return $out;
    }

    /**
     * Connexions réussies au back-office, regroupées par employé et adresse.
     * PrestaShop (1.6 à 9) journalise « Back office connection from <ip> »
     * TRADUIT dans la langue du back-office (« Connexion au back-office
     * depuis <ip> »...) : le message est cherché dans chaque langue installée.
     */
    public static function recentLogins()
    {
        $templates = self::loginTemplates();
        $clauses = [];
        foreach ($templates as $template) {
            $clauses[] = "`message` LIKE '" . self::likeEscape($template[0]) . '%'
                . self::likeEscape($template[1]) . "'";
        }
        try {
            $db = Db::getInstance();
            $table = '`' . _DB_PREFIX_ . 'log`';
            // ps_log n'a pas d'index sur date_add : borne par la clé primaire
            // pour ne jamais parcourir toute la table à chaque heartbeat.
            $maxId = (int) $db->getValue('SELECT MAX(`id_log`) FROM ' . $table);
            $rows = $db->executeS(
                'SELECT `id_employee`, `message`, COUNT(*) AS n, MAX(`date_add`) AS last '
                . 'FROM ' . $table . ' '
                . 'WHERE `id_log` > ' . max(0, $maxId - self::LOG_SCAN_ROWS) . ' '
                . 'AND (' . implode(' OR ', $clauses) . ') '
                . 'AND `date_add` >= DATE_SUB(NOW(), INTERVAL ' . (int) self::LOGIN_WINDOW_DAYS . ' DAY) '
                . 'GROUP BY `id_employee`, `message` ORDER BY last DESC '
                . 'LIMIT ' . (int) self::MAX_LOGINS
            );
        } catch (Throwable $e) {
            return null;
        } catch (Exception $e) {
            return null;
        }
        if (!is_array($rows)) {
            return null;
        }
        $out = [];
        foreach ($rows as $row) {
            $ip = self::loginIp((string) $row['message'], $templates);
            if ($ip === null) {
                continue;
            }
            $out[] = [
                'employee_id' => (int) $row['id_employee'],
                'ip' => substr($ip, 0, 64),
                'count' => (int) $row['n'],
                'last' => self::date((string) $row['last']),
            ];
        }

        return $out;
    }

    /**
     * Note (employé, IP) du back-office avec l'appareil utilisé : au plus une
     * écriture par jour et par couple (ou à l'apparition d'un nouvel
     * appareil), entrées de plus de LOGIN_WINDOW_DAYS jours purgées,
     * MAX_LOGINS au plus (les plus anciennes sortent).
     */
    public static function recordBackOfficeVisit()
    {
        $context = Context::getContext();
        $employeeId = (isset($context->employee) && $context->employee) ? (int) $context->employee->id : 0;
        $ip = (string) Tools::getRemoteAddr();
        if ($employeeId <= 0 || filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return;
        }
        $device = self::deviceLabel(isset($_SERVER['HTTP_USER_AGENT']) ? (string) $_SERVER['HTTP_USER_AGENT'] : '');
        $visits = self::storedVisits();
        $key = $employeeId . '|' . $ip;
        $today = date('Y-m-d');
        $devices = (isset($visits[$key]['d']) && is_array($visits[$key]['d'])) ? $visits[$key]['d'] : [];
        $newDevice = $device !== null && !in_array($device, $devices, true);
        if (isset($visits[$key]) && $visits[$key]['day'] === $today && !$newDevice) {
            return;
        }
        if ($newDevice) {
            $devices = array_slice(array_merge([$device], $devices), 0, self::MAX_DEVICES);
        }
        $sameDay = isset($visits[$key]) && $visits[$key]['day'] === $today;
        $visits[$key] = [
            'e' => $employeeId,
            'ip' => substr($ip, 0, 64),
            'n' => isset($visits[$key]) ? (int) $visits[$key]['n'] + ($sameDay ? 0 : 1) : 1,
            'day' => $today,
            't' => time(),
            'd' => $devices,
        ];
        $visits = self::pruneVisits($visits, time());
        Configuration::updateGlobalValue(self::CONF_BO_IPS, json_encode($visits));
    }

    /** Visites purgées : récentes seulement, MAX_LOGINS au plus. */
    public static function pruneVisits(array $visits, $now)
    {
        $limit = $now - self::LOGIN_WINDOW_DAYS * 86400;
        $visits = array_filter($visits, static function ($v) use ($limit) {
            return isset($v['t']) && (int) $v['t'] >= $limit;
        });
        uasort($visits, static function ($a, $b) {
            return (int) $b['t'] - (int) $a['t'];
        });

        return array_slice($visits, 0, self::MAX_LOGINS, true);
    }

    private static function storedVisits()
    {
        $raw = (string) Configuration::getGlobalValue(self::CONF_BO_IPS);
        $visits = ($raw !== '') ? json_decode($raw, true) : [];

        return is_array($visits) ? $visits : [];
    }

    /** Visites du back-office au format des connexions. */
    public static function backOfficeVisits()
    {
        try {
            $visits = self::pruneVisits(self::storedVisits(), time());
        } catch (Throwable $e) {
            return [];
        } catch (Exception $e) {
            return [];
        }
        $out = [];
        foreach ($visits as $v) {
            $out[] = [
                'employee_id' => (int) $v['e'],
                'ip' => (string) $v['ip'],
                'count' => (int) $v['n'],
                'last' => date('c', (int) $v['t']),
                'devices' => (isset($v['d']) && is_array($v['d'])) ? array_values($v['d']) : [],
            ];
        }

        return $out;
    }

    /**
     * Connexions de ps_log (historique, 1.6 à 8) et visites notées par le
     * module (toutes versions, seule source en 9) réunies par (employé, IP).
     * null si aucune des deux sources n'a pu être lue.
     */
    public static function mergeLogins($fromLog, array $visits)
    {
        if ($fromLog === null && $visits === []) {
            return null;
        }
        $merged = [];
        foreach (array_merge((array) $fromLog, $visits) as $row) {
            $key = $row['employee_id'] . '|' . $row['ip'];
            if (!isset($merged[$key])) {
                $merged[$key] = $row;
                continue;
            }
            $merged[$key]['count'] = max($merged[$key]['count'], $row['count']);
            if (!empty($row['devices'])) {
                $merged[$key]['devices'] = $row['devices'];
            }
            if ((string) $row['last'] > (string) $merged[$key]['last']) {
                $merged[$key]['last'] = $row['last'];
            }
        }
        usort($merged, static function ($a, $b) {
            return strcmp((string) $b['last'], (string) $a['last']);
        });

        return array_slice(array_values($merged), 0, self::MAX_LOGINS);
    }

    /**
     * Message de connexion au back-office dans chaque langue installée,
     * découpé autour de l'adresse IP : [[avant, après], ...]. L'anglais
     * (1.7+ et 1.6 « Back Office connection from %s ») est toujours inclus ;
     * LIKE ignore la casse.
     */
    public static function loginTemplates()
    {
        $templates = [['Back office connection from ', '']];
        try {
            $context = Context::getContext();
            $translator = method_exists($context, 'getTranslator') ? $context->getTranslator() : null;
            if ($translator === null) {
                return $templates;
            }
            foreach (Language::getLanguages(false) as $lang) {
                $locale = !empty($lang['locale']) ? $lang['locale'] : (isset($lang['language_code']) ? $lang['language_code'] : '');
                if ($locale === '') {
                    continue;
                }
                $text = (string) $translator->trans(
                    'Back office connection from %ip%',
                    ['%ip%' => '@@IP@@'],
                    'Admin.Advparameters.Feature',
                    $locale
                );
                $parts = explode('@@IP@@', $text);
                if (count($parts) === 2 && trim($parts[0] . $parts[1]) !== ''
                    && !in_array($parts, $templates, true)) {
                    $templates[] = $parts;
                }
            }
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }

        return $templates;
    }

    /**
     * Adresse IP d'un message de connexion, null s'il ne correspond à aucun
     * modèle ou si l'adresse n'est pas une IP.
     */
    public static function loginIp($message, array $templates)
    {
        foreach ($templates as $template) {
            $before = $template[0];
            $after = $template[1];
            if (strlen($message) < strlen($before) + strlen($after)
                || strcasecmp(substr($message, 0, strlen($before)), $before) !== 0
                || ($after !== '' && strcasecmp(substr($message, -strlen($after)), $after) !== 0)) {
                continue;
            }
            $ip = trim(substr($message, strlen($before), strlen($message) - strlen($before) - strlen($after)));
            if (filter_var($ip, FILTER_VALIDATE_IP) !== false) {
                return substr($ip, 0, 64);
            }
        }

        return null;
    }

    /**
     * « Navigateur · système » d'un User-Agent (ex. « Chrome · Windows »),
     * null s'il est vide. Volontairement grossier : sert à repérer un appareil
     * nouveau pour un employé, pas à l'identifier ; le User-Agent brut ne sort pas.
     * Windows XP / Vista et les navigateurs Goanna (Basilisk, Pale Moon) sont
     * nommés : l'intrus du 2026-12-01 venait de Basilisk sous Windows XP, lu
     * jusque-là « Firefox · Windows ».
     */
    public static function deviceLabel($userAgent)
    {
        $ua = (string) $userAgent;
        if (trim($ua) === '') {
            return null;
        }
        $browsers = [
            '/Edg(e|A|iOS)?\//' => 'Edge', '/OPR\/|Opera/' => 'Opera', '/SamsungBrowser/' => 'Samsung Internet',
            '/Basilisk\//' => 'Basilisk', '/PaleMoon\//' => 'Pale Moon',
            '/Firefox\/|FxiOS/' => 'Firefox', '/Chrome\/|CriOS/' => 'Chrome', '/Safari\//' => 'Safari',
            '/curl|wget|python|Go-http|okhttp|Java\//i' => 'Script',
        ];
        $systems = [
            '/Windows NT 5\./' => 'Windows XP', '/Windows NT 6\.0/' => 'Windows Vista',
            '/Windows/' => 'Windows', '/iPhone|iPad|iPod/' => 'iOS', '/Android/' => 'Android',
            '/Mac OS X|Macintosh/' => 'macOS', '/CrOS/' => 'ChromeOS', '/Linux/' => 'Linux',
        ];
        $browser = 'Autre navigateur';
        foreach ($browsers as $pattern => $name) {
            if (preg_match($pattern, $ua)) {
                $browser = $name;
                break;
            }
        }
        $system = 'autre système';
        foreach ($systems as $pattern => $name) {
            if (preg_match($pattern, $ua)) {
                $system = $name;
                break;
            }
        }

        return $browser . ' · ' . $system;
    }

    /** Un « _ » ou « % » de la traduction ne fait qu'élargir le LIKE : loginIp() trie. */
    private static function likeEscape($text)
    {
        return pSQL($text);
    }

    /**
     * Réglages de durcissement. null pour une valeur illisible.
     */
    public static function hardening()
    {
        $root = rtrim(_PS_ROOT_DIR_, '/');
        $adminDirs = self::adminDirs($root);
        $guessable = false;
        foreach ($adminDirs as $dir) {
            if (in_array(strtolower($dir), self::GUESSABLE_ADMIN_DIRS, true) || strlen($dir) < 6) {
                $guessable = true;
            }
        }

        return [
            'debug_mode' => defined('_PS_MODE_DEV_') ? (bool) _PS_MODE_DEV_ : null,
            'display_errors' => self::displayErrors(),
            'ssl_enabled' => self::config('PS_SSL_ENABLED'),
            'ssl_everywhere' => self::config('PS_SSL_ENABLED_EVERYWHERE'),
            'install_dir' => @is_dir($root . '/install') || @is_dir($root . '/install-dev'),
            'admin_dirs' => count($adminDirs),
            'admin_dir_guessable' => $guessable,
            'sensitive_files' => self::sensitiveFiles($root),
            'cookie_check_ip' => self::config('PS_COOKIE_CHECKIP'),
            'password_min_length' => self::configInt('PS_SECURITY_PASSWORD_POLICY_MINIMUM_LENGTH'),
            'password_min_score' => self::configInt('PS_SECURITY_PASSWORD_POLICY_MINIMUM_SCORE'),
        ];
    }

    /**
     * Dossiers d'administration à la racine (plusieurs = anciennes copies
     * oubliées, chacune un back-office joignable). Noms jamais remontés.
     */
    private static function adminDirs($root)
    {
        if (defined('_PS_ADMIN_DIR_')) {
            $current = basename(_PS_ADMIN_DIR_);
        }
        $found = [];
        $entries = @scandir($root);
        if (!is_array($entries)) {
            return isset($current) ? [$current] : [];
        }
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..' || !@is_dir($root . '/' . $entry)) {
                continue;
            }
            $dir = $root . '/' . $entry;
            if (@is_file($dir . '/init.php') && @is_file($dir . '/index.php')
                && (@is_file($dir . '/get-file-admin.php') || @is_file($dir . '/ajax-tab.php')
                    || @is_dir($dir . '/themes/new-theme') || @is_dir($dir . '/filemanager'))) {
                $found[] = $entry;
            }
        }
        if (isset($current) && !in_array($current, $found, true)) {
            $found[] = $current;
        }

        return $found;
    }

    private static function sensitiveFiles($root)
    {
        $found = [];
        $entries = @scandir($root);
        if (!is_array($entries)) {
            return null;
        }
        foreach ($entries as $entry) {
            $path = $root . '/' . $entry;
            $lower = strtolower($entry);
            if ($entry === '.git' && @is_dir($path)) {
                $found[] = '.git/';
                continue;
            }
            if (!@is_file($path)) {
                continue;
            }
            if (in_array($lower, self::SENSITIVE_FILES, true)) {
                $found[] = $entry;
                continue;
            }
            foreach (self::BACKUP_EXTENSIONS as $ext) {
                if (substr($lower, -strlen($ext) - 1) === '.' . $ext) {
                    $found[] = $entry;
                    break;
                }
            }
            if (count($found) >= 20) {
                break;
            }
        }

        return $found;
    }

    private static function displayErrors()
    {
        if (!function_exists('ini_get')) {
            return null;
        }
        $value = strtolower(trim((string) @ini_get('display_errors')));

        return in_array($value, ['1', 'on', 'true', 'stdout'], true);
    }

    private static function config($key)
    {
        try {
            $value = Configuration::get($key);
        } catch (Throwable $e) {
            return null;
        } catch (Exception $e) {
            return null;
        }

        return ($value === false || $value === null) ? null : (bool) (int) $value;
    }

    private static function configInt($key)
    {
        try {
            $value = Configuration::get($key);
        } catch (Throwable $e) {
            return null;
        } catch (Exception $e) {
            return null;
        }

        return ($value === false || $value === null || $value === '') ? null : (int) $value;
    }

    /**
     * Algorithme d'une empreinte de mot de passe : bcrypt, argon2, md5
     * (PrestaShop 1.6 : md5(_COOKIE_KEY_ . mot de passe)), autre, ou null.
     */
    public static function hashAlgo($hash)
    {
        if ($hash === '') {
            return null;
        }
        if (strpos($hash, '$2y$') === 0 || strpos($hash, '$2a$') === 0 || strpos($hash, '$2b$') === 0) {
            return 'bcrypt';
        }
        if (strpos($hash, '$argon2') === 0) {
            return 'argon2';
        }
        if (preg_match('/^[a-f0-9]{32}$/i', $hash)) {
            return 'md5';
        }

        return 'other';
    }

    /** Date SQL en ISO 8601, null pour vide ou « 0000-00-00 ». */
    private static function date($value)
    {
        if ($value === '' || strpos($value, '0000-00-00') === 0) {
            return null;
        }
        $ts = strtotime($value);

        return ($ts !== false) ? date('c', $ts) : null;
    }
}
