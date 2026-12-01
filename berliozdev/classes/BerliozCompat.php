<?php
/**
 * Berlioz Dev — couche de compatibilité PrestaShop 1.6.1 → 9.x, PHP 5.6 → 8.5.
 *
 * Regroupe les écarts de plateforme pour que le reste du module reste
 * identique d'une version à l'autre :
 *  - PrestaShop 1.6 : pas de var/ (ni son .htaccess), pas de
 *    Tools::clearAllCache(), pas de hook displayBeforeBodyClosingTag, pas de
 *    PhpEncryption ;
 *  - PHP 5.6 : pas de random_bytes(), pas de deflate_init() (voir
 *    BerliozExporter), pas de Throwable (d'où les doubles
 *    catch (Throwable) / catch (Exception) dans tout le module).
 *
 * Tout le code du module doit rester analysable par PHP 5.6 : une erreur de
 * syntaxe dans un module chargé à chaque page casse toute la boutique.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozCompat
{
    /** PrestaShop 1.6.x (antérieur à la refonte Symfony 1.7). */
    public static function isPs16()
    {
        return version_compare(_PS_VERSION_, '1.7.0.0', '<');
    }

    /**
     * Hook front où injecter le capteur JS : displayBeforeBodyClosingTag
     * n'existe qu'à partir de 1.7 ; en 1.6, displayFooter est rendu en pied
     * de <body> par tous les thèmes.
     */
    public static function footerHook()
    {
        return self::isPs16() ? 'displayFooter' : 'displayBeforeBodyClosingTag';
    }

    /**
     * Octets aléatoires cryptographiquement sûrs (random_bytes en PHP >= 7,
     * OpenSSL en PHP 5.6). Lève une exception plutôt que de dégrader.
     */
    public static function randomBytes($length)
    {
        if (function_exists('random_bytes')) {
            return random_bytes($length);
        }
        if (function_exists('openssl_random_pseudo_bytes')) {
            $strong = false;
            $bytes = openssl_random_pseudo_bytes($length, $strong);
            if (is_string($bytes) && strlen($bytes) === $length && $strong) {
                return $bytes;
            }
        }
        throw new RuntimeException('Aucune source aléatoire sûre disponible');
    }

    /**
     * Répertoire de travail var/berliozdev[/sous-dossier], créé à la volée et
     * protégé : PrestaShop 8 livre var/.htaccess, PrestaShop 1.6 n'a même pas
     * de var/ — sans protection, backups et dumps seraient lisibles en HTTP.
     */
    public static function dataDir($sub = '')
    {
        $base = rtrim(_PS_ROOT_DIR_, '/') . '/var/berliozdev';
        if (!is_dir($base)) {
            @mkdir($base, 0755, true);
        }
        self::protectDir($base);
        if ($sub === '') {
            return $base;
        }
        $dir = $base . '/' . $sub;
        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }

        return $dir;
    }

    /** Pose .htaccess (deny, Apache 2.2 et 2.4) + index.php si absents. */
    public static function protectDir($dir)
    {
        if (!is_dir($dir)) {
            return;
        }
        $htaccess = $dir . '/.htaccess';
        if (!is_file($htaccess)) {
            @file_put_contents($htaccess, "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
        }
        $index = $dir . '/index.php';
        if (!is_file($index)) {
            @file_put_contents($index, "<?php\nheader('HTTP/1.1 404 Not Found');\nexit;\n");
        }
    }

    /**
     * Vide les caches applicatifs. PrestaShop >= 1.7 : Tools::clearAllCache().
     * PrestaShop 1.6 : équivalent du bouton « Vider le cache » (Smarty, XML,
     * CCC, index des classes).
     */
    public static function clearCache()
    {
        try {
            if (!class_exists('Tools')) {
                return;
            }
            if (method_exists('Tools', 'clearAllCache')) {
                Tools::clearAllCache();

                return;
            }
            if (method_exists('Tools', 'clearSmartyCache')) {
                Tools::clearSmartyCache();
            }
            if (method_exists('Tools', 'clearXMLCache')) {
                Tools::clearXMLCache();
            }
            if (class_exists('Media') && method_exists('Media', 'clearCache')) {
                Media::clearCache();
            }
            if (method_exists('Tools', 'generateIndex')) {
                Tools::generateIndex();
            }
        } catch (Throwable $e) {
            // Le cache se reconstruit au prochain hit.
        } catch (Exception $e) {
            // Le cache se reconstruit au prochain hit.
        }
    }

    /**
     * Chiffrement de configuration hors PhpEncryption (absent de PS 1.6) :
     * AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC), clés dérivées de
     * _COOKIE_KEY_. Renvoie '' si OpenSSL ou la clé manquent.
     */
    public static function encrypt($plain)
    {
        $keys = self::cryptoKeys();
        if ($keys === null) {
            return '';
        }
        $iv = self::randomBytes(16);
        $cipher = openssl_encrypt($plain, 'AES-256-CBC', $keys['enc'], OPENSSL_RAW_DATA, $iv);
        if (!is_string($cipher)) {
            return '';
        }
        $mac = hash_hmac('sha256', $iv . $cipher, $keys['mac'], true);

        return base64_encode($iv . $mac . $cipher);
    }

    /** Inverse de encrypt() ; '' si la valeur est altérée ou illisible. */
    public static function decrypt($encoded)
    {
        $keys = self::cryptoKeys();
        $raw = base64_decode((string) $encoded, true);
        if ($keys === null || !is_string($raw) || strlen($raw) < 64) {
            return '';
        }
        $iv = substr($raw, 0, 16);
        $mac = substr($raw, 16, 32);
        $cipher = substr($raw, 48);
        if (!hash_equals(hash_hmac('sha256', $iv . $cipher, $keys['mac'], true), $mac)) {
            return '';
        }
        $plain = openssl_decrypt($cipher, 'AES-256-CBC', $keys['enc'], OPENSSL_RAW_DATA, $iv);

        return is_string($plain) ? $plain : '';
    }

    private static function cryptoKeys()
    {
        if (!function_exists('openssl_encrypt') || !defined('_COOKIE_KEY_') || _COOKIE_KEY_ === '') {
            return null;
        }
        $base = hash('sha256', 'berliozdev|' . _COOKIE_KEY_, true);

        return [
            'enc' => hash_hmac('sha256', 'enc', $base, true),
            'mac' => hash_hmac('sha256', 'mac', $base, true),
        ];
    }
}
