<?php
/**
 * Berlioz Dev — capture des erreurs pour alimenter Tanguy.
 *
 * Le canal historique (recopie de ps_log severity >= 3 au heartbeat) ne voit
 * QUE ce que PrestaShop journalise volontairement : il rate les vrais 500
 * (fatals PHP jamais écrits dans ps_log) et les erreurs de back-office. Cette
 * classe ajoute trois filets complémentaires, TOUS best effort et enveloppés
 * (jamais casser la boutique) :
 *
 *  1. register_shutdown_function -> error_get_last() : capte les FATALS
 *     (E_ERROR, E_PARSE, mémoire, timeout...) — le seul moyen. Envoi immédiat.
 *  2. set_exception_handler CHAÎNÉ (préserve celui de Symfony/PS) : exceptions
 *     non rattrapées côté legacy/front.
 *  3. scanLogFiles() : lit var/logs/*.log (Monolog — où Symfony écrit les
 *     exceptions du back-office qu'il intercepte lui-même ; log/*.log en
 *     PrestaShop 1.6) à partir d'un
 *     offset persistant, et remonte les niveaux ERROR et au-delà. Déclenché
 *     depuis hookActionDispatcher (throttle court), indépendant du heartbeat.
 *
 * Dédoublonnage par empreinte sur une courte fenêtre : un même crash sur
 * chaque page ne génère qu'un envoi périodique.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozErrorCapture
{
    /** Fenêtre de dédoublonnage d'une même empreinte (secondes). */
    const DEDUP_TTL = 600;

    /** Plafond de lignes de log traitées par passage (anti-flood). */
    const MAX_LINES_PER_SCAN = 50;

    /** Tronque les messages volumineux. */
    const MAX_MESSAGE = 4000;

    /** Niveaux Monolog remontés (ERROR et au-delà). */
    const LOG_LEVELS = ['ERROR', 'CRITICAL', 'ALERT', 'EMERGENCY'];

    /** @var bool handlers déjà posés dans ce process */
    private static $installed = false;

    /** @var Berliozdev|null instance porteuse du client API */
    private static $module = null;

    /** @var bool garde anti-réentrance pendant l'envoi */
    private static $sending = false;

    /**
     * Pose les handlers fatals/exceptions. Idempotent par process.
     * Appelée depuis le constructeur du module (donc sur les requêtes front
     * ET back-office où PrestaShop instancie les modules).
     */
    public static function install($module)
    {
        if (self::$installed) {
            return;
        }
        self::$installed = true;
        self::$module = $module;

        register_shutdown_function([self::class, 'onShutdown']);

        // Chaînage non destructif : on préserve un éventuel handler existant
        // (Symfony en back-office) au lieu de l'écraser.
        $previous = set_exception_handler(null);
        set_exception_handler(static function ($e) use ($previous) {
            try {
                BerliozErrorCapture::reportThrowable($e);
            } catch (Throwable $ignored) {
            } catch (Exception $ignored) {
            }
            if ($previous !== null) {
                call_user_func($previous, $e);
            }
        });
    }

    /** Handler de fin de requête : ne remonte que les erreurs FATALES. */
    public static function onShutdown()
    {
        try {
            $err = error_get_last();
            if ($err === null) {
                return;
            }
            $fatalTypes = [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR,
                E_USER_ERROR, E_RECOVERABLE_ERROR];
            if (!in_array($err['type'], $fatalTypes, true)) {
                return;
            }
            self::report([
                'source' => 'fatal',
                'type' => 'PHP Fatal Error',
                'message' => (string) (isset($err['message']) ? $err['message'] : ''),
                'file' => (string) (isset($err['file']) ? $err['file'] : ''),
                'line' => (int) (isset($err['line']) ? $err['line'] : 0),
            ]);
        } catch (Throwable $ignored) {
            // Un handler de shutdown ne doit jamais lever.
        } catch (Exception $ignored) {
            // Un handler de shutdown ne doit jamais lever.
        }
    }

    /** Remonte une exception non rattrapée. */
    public static function reportThrowable($e)
    {
        if (!($e instanceof Throwable) && !($e instanceof Exception)) {
            return;
        }
        self::report([
            'source' => 'exception',
            'type' => get_class($e),
            'message' => $e->getMessage(),
            'file' => $e->getFile(),
            'line' => $e->getLine(),
            'trace' => $e->getTraceAsString(),
        ]);
    }

    /**
     * Lit les nouvelles lignes ERROR+ des journaux et les remonte : Monolog
     * (var/logs/*.log, PrestaShop >= 1.7) et FileLogger (log/*.log, PrestaShop
     * 1.6 : exceptions journalisées par PrestaShopException::logError). Offset
     * persistant par fichier pour ne rien renvoyer deux fois. Best effort, à
     * appeler depuis le dispatcher (throttlé en amont).
     */
    public static function scanLogFiles($module)
    {
        self::$module = $module;
        $root = rtrim(_PS_ROOT_DIR_, '/');
        // [répertoire, préfixe de clé d'offset, parseur]. Clés Monolog sans
        // préfixe (compatibilité avec les offsets déjà persistés).
        $sources = [
            [$root . '/var/logs', '', 'parseMonologLine'],
            [$root . '/log', 'log/', 'parseLegacyLine'],
        ];
        $offsets = self::readState('logoffsets');
        $budget = self::MAX_LINES_PER_SCAN;
        foreach ($sources as $source) {
            list($dir, $keyPrefix, $parser) = $source;
            if (!is_dir($dir)) {
                continue;
            }
            $files = glob($dir . '/*.log') ?: [];
            // Ne traiter que les fichiers récents (rotation quotidienne) : le
            // plus récemment modifié suffit très généralement.
            usort($files, static function ($a, $b) {
                $ma = (int) @filemtime($a);
                $mb = (int) @filemtime($b);

                return ($ma === $mb) ? 0 : (($ma < $mb) ? 1 : -1);
            });
            $files = array_slice($files, 0, 2);

            foreach ($files as $file) {
                if ($budget <= 0) {
                    break;
                }
                $key = $keyPrefix . basename($file);
                $size = @filesize($file);
                if ($size === false) {
                    continue;
                }
                $offset = isset($offsets[$key]) ? (int) $offsets[$key] : null;
                // Nouveau fichier (rotation) : on démarre à la fin pour ne pas
                // rejouer tout l'historique, sauf s'il est petit.
                if ($offset === null) {
                    $offset = ($size > 200000) ? $size : 0;
                }
                if ($offset > $size) {
                    $offset = 0; // fichier tronqué/rétabli
                }
                $fh = @fopen($file, 'rb');
                if ($fh === false) {
                    continue;
                }
                @fseek($fh, $offset);
                while ($budget > 0 && ($line = fgets($fh)) !== false) {
                    $event = self::$parser($line);
                    if ($event !== null) {
                        self::report($event);
                        --$budget;
                    }
                }
                $offsets[$key] = ftell($fh);
                @fclose($fh);
            }
            // Purge des offsets de fichiers disparus (de cette source).
            foreach (array_keys($offsets) as $key) {
                $isSource = ($keyPrefix === '')
                    ? (strpos($key, '/') === false)
                    : (strpos($key, $keyPrefix) === 0);
                if ($isSource && !is_file($dir . '/' . substr($key, strlen($keyPrefix)))) {
                    unset($offsets[$key]);
                }
            }
        }
        self::writeState('logoffsets', $offsets);
    }

    /**
     * Parse une ligne FileLogger PrestaShop 1.6 :
     * `*ERROR* \t2026/09/10 - 11:48:21: message`
     * Ne renvoie un event que pour les niveaux ERROR et au-delà.
     */
    private static function parseLegacyLine($line)
    {
        if (!preg_match(
            '/^\*(?<level>[A-Z]+)\*\s+(?<date>\d{4}\/\d{2}\/\d{2} - \d{2}:\d{2}:\d{2}): (?<msg>.*)$/s',
            trim($line),
            $m
        )) {
            return null;
        }
        if (!in_array($m['level'], self::LOG_LEVELS, true)) {
            return null;
        }
        $ts = strtotime(str_replace(' - ', ' ', $m['date']));

        return [
            'source' => 'logfile',
            'type' => 'PrestaShop log.' . $m['level'],
            'message' => $m['msg'],
            'level' => $m['level'],
            'timestamp' => date('c', ($ts !== false) ? $ts : time()),
        ];
    }

    /**
     * Parse une ligne Monolog PrestaShop 8 :
     * `[2026-09-10 11:48:21] app.ERROR: message {context} {extra}`
     * Ne renvoie un event que pour les niveaux ERROR et au-delà.
     */
    private static function parseMonologLine($line)
    {
        if (!preg_match(
            '/^\[(?<date>[^\]]+)\] (?<channel>[\w.\-]+)\.(?<level>[A-Z]+): (?<msg>.*)$/s',
            trim($line),
            $m
        )) {
            return null;
        }
        if (!in_array($m['level'], self::LOG_LEVELS, true)) {
            return null;
        }
        $ts = strtotime($m['date']);

        return [
            'source' => 'logfile',
            'type' => 'Monolog ' . $m['channel'] . '.' . $m['level'],
            'message' => $m['msg'],
            'level' => $m['level'],
            'timestamp' => date('c', ($ts !== false) ? $ts : time()),
        ];
    }

    /**
     * Construit le payload d'ingestion et l'envoie (dédoublonné, best effort).
     *
     * @param array $data source/type/message/file?/line?/trace?/level?/timestamp?
     */
    private static function report(array $data)
    {
        if (self::$sending) {
            return; // anti-réentrance (une erreur pendant l'envoi)
        }
        try {
            $module = self::$module;
            if ($module === null) {
                return;
            }
            $apiKey = '';
            try {
                $apiKey = $module->getApiKey();
            } catch (Throwable $ignored) {
            } catch (Exception $ignored) {
            }
            if ($apiKey === '') {
                return; // module non rattaché à la plateforme
            }

            $message = (string) (isset($data['message']) ? $data['message'] : '');
            if ($message === '') {
                return;
            }
            $type = (string) (isset($data['type']) ? $data['type'] : 'Error');
            $file = (string) (isset($data['file']) ? $data['file'] : '');
            $line = (int) (isset($data['line']) ? $data['line'] : 0);
            $hash = hash('sha256', $type . '|' . $message . '|' . $file . '|' . $line);

            if (self::seenRecently($hash)) {
                return;
            }

            $level = (string) (isset($data['level']) ? $data['level'] : '');
            $category = ($level === '' || in_array($level,
                ['CRITICAL', 'ALERT', 'EMERGENCY'], true) || $data['source'] === 'fatal')
                ? 'critical' : 'error';

            $traceback = isset($data['trace']) ? (string) $data['trace'] : null;
            if ($traceback === null && $file !== '') {
                $traceback = $file . ':' . $line;
            }

            $event = [
                'timestamp' => (string) (isset($data['timestamp']) ? $data['timestamp'] : date('c')),
                'error_id' => 'ps_' . $data['source'] . '_' . substr($hash, 0, 16),
                'microservice' => 'prestashop',
                'error_category' => $category,
                'error_hash' => $hash,
                'exception' => [
                    'type' => $type,
                    'message' => Tools::substr($message, 0, self::MAX_MESSAGE),
                    'traceback' => $traceback,
                ],
                'environment' => [
                    'prestashop_version' => _PS_VERSION_,
                    'php_version' => PHP_VERSION,
                    'shop_url' => self::shopUrl(),
                ],
                'request' => self::requestContext(),
                'additional_context' => [
                    'source' => $data['source'],
                    'file' => $file,
                    'line' => $line,
                    'http_category' => '5xx',
                    'monolog_level' => $level ?: null,
                ],
            ];

            self::$sending = true;
            try {
                $module->buildClient()->ingest($event);
            } finally {
                self::$sending = false;
            }
            self::markSeen($hash);
        } catch (Throwable $ignored) {
            self::$sending = false;
        } catch (Exception $ignored) {
            self::$sending = false;
        }
    }

    /* ------------------------------------------------------------------ */
    /* Contexte requête (best effort, sans données sensibles)              */
    /* ------------------------------------------------------------------ */

    private static function requestContext()
    {
        $host = isset($_SERVER['HTTP_HOST']) ? $_SERVER['HTTP_HOST'] : '';
        $uri = isset($_SERVER['REQUEST_URI']) ? $_SERVER['REQUEST_URI'] : '';
        $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';

        return [
            'method' => isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : ($host === '' ? 'CLI' : 'GET'),
            'url' => $host !== '' ? $scheme . '://' . $host . $uri : '',
            'path' => strtok((string) $uri, '?') ?: '',
        ];
    }

    private static function shopUrl()
    {
        try {
            if (class_exists('Tools') && method_exists('Tools', 'getShopDomainSsl')) {
                return Tools::getShopDomainSsl(true);
            }
        } catch (Throwable $ignored) {
        } catch (Exception $ignored) {
        }

        return isset($_SERVER['HTTP_HOST']) ? $_SERVER['HTTP_HOST'] : '';
    }

    /* ------------------------------------------------------------------ */
    /* Dédoublonnage + offsets : petit état JSON sous var/berliozdev/       */
    /* ------------------------------------------------------------------ */

    private static function statePath($name)
    {
        return BerliozCompat::dataDir() . '/errcap_' . $name . '.json';
    }

    private static function readState($name)
    {
        $path = self::statePath($name);
        if (!is_file($path)) {
            return [];
        }
        $data = json_decode((string) @file_get_contents($path), true);

        return is_array($data) ? $data : [];
    }

    private static function writeState($name, array $data)
    {
        @file_put_contents(self::statePath($name),
            json_encode($data, JSON_UNESCAPED_SLASHES), LOCK_EX);
    }

    private static function seenRecently($hash)
    {
        $seen = self::readState('seen');
        $now = time();
        if (isset($seen[$hash]) && ($now - (int) $seen[$hash]) < self::DEDUP_TTL) {
            return true;
        }

        return false;
    }

    private static function markSeen($hash)
    {
        $seen = self::readState('seen');
        $now = time();
        $seen[$hash] = $now;
        // Purge des empreintes expirées (garde le fichier borné).
        foreach ($seen as $h => $ts) {
            if (($now - (int) $ts) >= self::DEDUP_TTL) {
                unset($seen[$h]);
            }
        }
        self::writeState('seen', $seen);
    }
}
