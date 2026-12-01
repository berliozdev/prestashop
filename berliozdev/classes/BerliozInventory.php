<?php
/**
 * Berlioz Dev — collecte d'inventaire du site (multiboutique) et lecture
 * des erreurs de la table ps_log pour la remontée vers /api/v1/ingest.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozInventory
{
    /** Sévérité minimale remontée (3 = erreur, 4 = majeur). */
    const MIN_SEVERITY = 3;

    /**
     * Inventaire complet de l'installation.
     */
    public static function collect($moduleVersion)
    {
        $mysqlVersion = null;
        try {
            $mysqlVersion = Db::getInstance()->getVersion();
        } catch (Throwable $e) {
            // Base injoignable : on remonte quand même le reste.
        } catch (Exception $e) {
            // Base injoignable : on remonte quand même le reste.
        }

        $theme = null;
        try {
            $context = Context::getContext();
            $shop = isset($context->shop) ? $context->shop : null;
            if ($shop !== null && !empty($shop->theme_name)) {
                $theme = $shop->theme_name;
            } elseif (defined('_THEME_NAME_')) {
                $theme = _THEME_NAME_;
            }
        } catch (Throwable $e) {
            $theme = defined('_THEME_NAME_') ? _THEME_NAME_ : null;
        } catch (Exception $e) {
            $theme = defined('_THEME_NAME_') ? _THEME_NAME_ : null;
        }

        $diskFree = @disk_free_space(_PS_ROOT_DIR_);
        $diskTotal = @disk_total_space(_PS_ROOT_DIR_);

        return [
            'connector' => [
                'name' => 'berliozdev',
                'version' => $moduleVersion,
                'platform' => 'prestashop',
            ],
            'prestashop_version' => _PS_VERSION_,
            'php_version' => PHP_VERSION,
            'php_extensions' => get_loaded_extensions(),
            'mysql_version' => $mysqlVersion,
            'db_prefix' => _DB_PREFIX_,
            'modules' => self::modules(),
            'composer_lock' => self::composerLock(),
            'theme' => $theme,
            'multishop' => (bool) Shop::isFeatureActive(),
            'shops' => self::shops(),
            'shop_url' => self::mainShopUrl(),
            'disk_free_bytes' => ($diskFree !== false) ? (int) $diskFree : null,
            'disk_total_bytes' => ($diskTotal !== false) ? (int) $diskTotal : null,
            'server' => self::serverFacts(),
            'db_size_bytes' => self::dbSizeBytes(),
            'activity_24h' => self::activityCounters(),
            'security' => BerliozSecurity::collect(),
            'storage' => self::storage(),
            'timestamp' => date('c'),
        ];
    }

    /**
     * Stockage du client (bucket S3 réglé dans le module) : son existence et
     * son nom, jamais ses clés.
     */
    public static function storage()
    {
        try {
            $module = Module::getInstanceByName('berliozdev');
            if ($module && method_exists($module, 'buildStorage')) {
                return $module->buildStorage()->info();
            }
        } catch (Throwable $e) {
            // Non configuré ci-dessous.
        } catch (Exception $e) {
            // Non configuré ci-dessous.
        }

        return ['configured' => false];
    }

    /**
     * Faits sur le serveur d'hébergement, pour que la plateforme qualifie
     * l'offre (mutualisé vs VPS/dédié). Chaque valeur est null (ou false pour
     * les booléens) en cas d'indisponibilité ; jamais fatal, même avec des
     * fonctions désactivées par l'hébergeur (disable_functions).
     *
     * @return array{hostname:?string,os:?string,server_software:?string,sapi:?string,server_addr:?string,open_basedir:bool,disable_functions:bool}
     */
    public static function serverFacts()
    {
        $str = static function ($value) {
            if (!is_string($value)) {
                return null;
            }
            $value = trim($value);
            if ($value === '') {
                return null;
            }

            return (strlen($value) > 255) ? substr($value, 0, 255) : $value;
        };

        $facts = [
            'hostname' => null,
            'os' => null,
            'server_software' => null,
            'sapi' => null,
            'server_addr' => null,
            'open_basedir' => false,
            'disable_functions' => false,
        ];

        try {
            if (function_exists('gethostname')) {
                $facts['hostname'] = $str(@gethostname());
            }
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }

        try {
            if (function_exists('php_uname')) {
                $facts['os'] = $str(@php_uname('s') . ' ' . @php_uname('r'));
            }
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }

        try {
            if (isset($_SERVER['SERVER_SOFTWARE'])) {
                $facts['server_software'] = $str($_SERVER['SERVER_SOFTWARE']);
            }
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }

        try {
            if (function_exists('php_sapi_name')) {
                $facts['sapi'] = $str(php_sapi_name());
            } elseif (defined('PHP_SAPI')) {
                $facts['sapi'] = $str(PHP_SAPI);
            }
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }

        try {
            if (isset($_SERVER['SERVER_ADDR'])) {
                $facts['server_addr'] = $str($_SERVER['SERVER_ADDR']);
            }
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }

        try {
            if (function_exists('ini_get')) {
                $facts['open_basedir'] = (bool) @ini_get('open_basedir');
                $facts['disable_functions'] = trim((string) @ini_get('disable_functions')) !== '';
            }
        } catch (Throwable $e) {
        } catch (Exception $e) {
        }

        return $facts;
    }

    /**
     * Taille de la base (data + index) en octets, null si indisponible.
     */
    public static function dbSizeBytes()
    {
        try {
            $value = Db::getInstance()->getValue(
                'SELECT SUM(data_length + index_length) '
                . 'FROM information_schema.tables '
                . 'WHERE table_schema = DATABASE()'
            );

            return ($value !== false && $value !== null) ? (int) $value : null;
        } catch (Throwable $e) {
            return null;
        } catch (Exception $e) {
            return null;
        }
    }

    /**
     * Compteurs d'activité des dernières 24 h (détection de pics de spam
     * côté plateforme) : comptes clients créés, fils de contact ouverts,
     * commandes. null par compteur en cas d'échec.
     *
     * @return array{customers:?int,messages:?int,orders:?int}
     */
    public static function activityCounters()
    {
        $count = static function ($table) {
            try {
                $value = Db::getInstance()->getValue(
                    'SELECT COUNT(*) FROM `' . _DB_PREFIX_ . pSQL($table)
                    . '` WHERE date_add >= DATE_SUB(NOW(), INTERVAL 24 HOUR)'
                );

                return ($value !== false && $value !== null) ? (int) $value : null;
            } catch (Throwable $e) {
                return null;
            } catch (Exception $e) {
                return null;
            }
        };

        return [
            'customers' => $count('customer'),
            'messages' => $count('customer_thread'),
            'orders' => $count('orders'),
        ];
    }

    /**
     * composer.lock de l'installation, compressé (gzip) puis base64, pour le
     * scan des failles des librairies PHP tierces côté plateforme (Trivy :
     * surveillance/infra_vuln_scanner.py). null si absent, illisible, trop
     * volumineux, ou si zlib n'est pas disponible — jamais fatal.
     *
     * Format attendu par la plateforme : base64(gzencode(contenu)).
     * Garde-fou de taille sur la charge COMPRESSÉE (un composer.lock géant ne
     * doit pas gonfler le heartbeat). Un lock PrestaShop normal pèse quelques
     * dizaines de Ko une fois compressé.
     *
     * @return string|null
     */
    public static function composerLock()
    {
        // Taille maxi de la charge compressée+encodée remontée (~1,5 Mo).
        $maxEncoded = 1500000;
        try {
            if (!function_exists('gzencode')) {
                return null;
            }
            $path = _PS_ROOT_DIR_ . '/composer.lock';
            if (!@is_readable($path)) {
                return null;
            }
            $raw = @file_get_contents($path);
            if ($raw === false || $raw === '') {
                return null;
            }
            $gz = @gzencode($raw, 6);
            if ($gz === false) {
                return null;
            }
            $encoded = base64_encode($gz);
            if (strlen($encoded) > $maxEncoded) {
                return null;
            }

            return $encoded;
        } catch (Throwable $e) {
            return null;
        } catch (Exception $e) {
            return null;
        }
    }

    /**
     * Modules installés : [{name, version, active}].
     *
     * `active` = RÉELLEMENT servi sur au moins une boutique. Attention :
     * `module.active` (colonne globale) ne suffit PAS — un module désactivé
     * via le back-office peut garder active=1 sans aucune ligne `module_shop`
     * (multiboutique). L'état canonique = active=1 ET présence dans
     * module_shop. (Sinon axepta désactivé depuis des mois apparaît « actif ».)
     */
    public static function modules()
    {
        $prefix = _DB_PREFIX_;
        try {
            $rows = Db::getInstance()->executeS(
                'SELECT m.`name`, m.`version`, m.`active`, '
                . 'COUNT(ms.`id_module`) AS shop_count '
                . 'FROM `' . $prefix . 'module` m '
                . 'LEFT JOIN `' . $prefix . 'module_shop` ms '
                . 'ON ms.`id_module` = m.`id_module` '
                . 'GROUP BY m.`id_module`, m.`name`, m.`version`, m.`active` '
                . 'ORDER BY m.`name`'
            );
        } catch (Throwable $e) {
            return [];
        } catch (Exception $e) {
            return [];
        }
        if (!is_array($rows)) {
            return [];
        }
        $out = [];
        foreach ($rows as $row) {
            $enabled = ((int) $row['active'] === 1)
                && ((int) (isset($row['shop_count']) ? $row['shop_count'] : 0) > 0);
            $out[] = [
                'name' => (string) $row['name'],
                'version' => (string) $row['version'],
                'active' => $enabled,
            ];
        }

        return $out;
    }

    /**
     * Toutes les boutiques de l'installation (multiboutique obligatoire) :
     * [{id_shop, name, url, active}].
     */
    public static function shops()
    {
        try {
            $shops = Shop::getShops(false);
        } catch (Throwable $e) {
            return [];
        } catch (Exception $e) {
            return [];
        }
        $out = [];
        foreach ($shops as $shop) {
            $out[] = [
                'id_shop' => (int) (isset($shop['id_shop']) ? $shop['id_shop'] : 0),
                'name' => (string) (isset($shop['name']) ? $shop['name'] : ''),
                'url' => self::shopUrlFromRow($shop),
                'active' => (bool) (int) (isset($shop['active']) ? $shop['active'] : 0),
            ];
        }

        return $out;
    }

    /**
     * URL principale (première boutique active, sinon première boutique).
     */
    public static function mainShopUrl()
    {
        $shops = self::shops();
        foreach ($shops as $shop) {
            if ($shop['active'] && $shop['url'] !== '') {
                return $shop['url'];
            }
        }

        return isset($shops[0]['url']) ? $shops[0]['url'] : '';
    }

    /**
     * Construit l'URL d'une boutique depuis une ligne Shop::getShops().
     */
    public static function shopUrlFromRow(array $shop)
    {
        $domainSsl = (string) (isset($shop['domain_ssl']) ? $shop['domain_ssl'] : '');
        $domain = (string) (isset($shop['domain']) ? $shop['domain'] : '');
        $uri = (string) (isset($shop['uri']) ? $shop['uri'] : (isset($shop['physical_uri']) ? $shop['physical_uri'] : '/'));
        if ($domainSsl !== '') {
            return 'https://' . $domainSsl . $uri;
        }
        if ($domain !== '') {
            return 'http://' . $domain . $uri;
        }

        return '';
    }

    /**
     * Lit les entrées de ps_log postérieures à $sinceId avec severity >= 3.
     *
     * @return array lignes brutes de la table log
     */
    public static function collectLogs($sinceId, $limit = 20)
    {
        try {
            $rows = Db::getInstance()->executeS(
                'SELECT * FROM `' . _DB_PREFIX_ . 'log`'
                . ' WHERE `id_log` > ' . (int) $sinceId
                . ' AND `severity` >= ' . (int) self::MIN_SEVERITY
                . ' ORDER BY `id_log` ASC'
                . ' LIMIT ' . (int) $limit
            );
        } catch (Throwable $e) {
            return [];
        } catch (Exception $e) {
            return [];
        }

        return is_array($rows) ? $rows : [];
    }

    /**
     * Formate une ligne de ps_log au format attendu par /api/v1/ingest.
     */
    public static function formatLogEvent(array $row)
    {
        $message = (string) (isset($row['message']) ? $row['message'] : '');
        $severity = (int) (isset($row['severity']) ? $row['severity'] : 0);
        $ts = strtotime((string) (isset($row['date_add']) ? $row['date_add'] : ''));

        return [
            'timestamp' => date('c', ($ts !== false) ? $ts : time()),
            'error_id' => 'ps_log_' . (int) (isset($row['id_log']) ? $row['id_log'] : 0),
            'microservice' => 'prestashop',
            'error_category' => ($severity >= 4) ? 'critical' : 'error',
            'error_hash' => hash('sha256', $message . '|' . $severity),
            'exception' => [
                'type' => (isset($row['object_type']) ? $row['object_type'] : '') !== '' ? (string) $row['object_type'] : 'PrestaShopLog',
                'message' => $message,
            ],
            'environment' => [
                'prestashop_version' => _PS_VERSION_,
                'php_version' => PHP_VERSION,
                'shop_url' => self::mainShopUrl(),
            ],
            // Multiboutique : id_shop dans le contexte additionnel (colonne
            // absente de ps_log sur certaines versions, d'où le null).
            'additional_context' => [
                'id_shop' => isset($row['id_shop']) ? (int) $row['id_shop'] : null,
                'error_code' => isset($row['error_code']) ? (int) $row['error_code'] : null,
                'object_id' => isset($row['object_id']) ? (int) $row['object_id'] : null,
                'severity' => $severity,
            ],
        ];
    }
}
