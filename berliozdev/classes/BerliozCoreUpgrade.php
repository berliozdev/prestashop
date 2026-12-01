<?php
/**
 * Berlioz Dev — mise à jour du cœur PrestaShop sur le SITE RÉEL, en pilotant
 * le module officiel autoupgrade (adopté dans la bibliothèque Berlioz).
 *
 * Contrainte : un upgrade cœur dure 20-40 min, or le connecteur ne s'exécute
 * que dans une requête web courte. Modèle (Voie A) : la plateforme d'abord
 * SONDE la capacité (core_upgrade_probe), fait le PRÉ-VOL (core_upgrade_
 * precheck, lecture seule), puis LANCE un process DÉTACHÉ sur l'hôte
 * (core_upgrade_start) et SONDE son avancement (core_upgrade_status). Si
 * l'hébergeur interdit l'exécution en arrière-plan, la sonde le dit et la
 * plateforme ESCALADE — jamais d'échec silencieux ni de requête tenue.
 *
 * Sauvegarde : autoupgrade `backup:create` enchaîne fichiers puis base dans UN
 * seul process → sur mutualisé, la connexion MySQL idle pendant le backup
 * fichiers et meurt (2006) avant le backup base. On ne l'utilise donc PAS : la
 * PLATEFORME prend son propre snapshot S3 (code+base) avant l'upgrade, et en
 * cas d'échec ESCALADE (le snapshot sert de point de reprise). L'auto-
 * restauration live sera un chantier ultérieur. `update:start --chain` reste
 * utilisé tel quel : il relance chaque étape dans un nouveau process (connexion
 * fraîche), donc pas d'idle. core_upgrade_rollback (backup:restore) demeure
 * disponible mais inopérant sans backup natif (non appelé par la plateforme).
 *
 * Sécurité : le connecteur ne DÉCIDE pas (pas de parsing de compat ici) —
 * il exécute et remonte les sorties brutes ; c'est la plateforme qui applique
 * l'arrêt dur paiement (utils/core_upgrade.build_verdict) et le périmètre
 * strict. Le pré-vol et le lancement ne partent JAMAIS sans un ordre signé.
 *
 * Canal local : autoupgrade ne propose en ligne que les versions dont la plage
 * PHP déclarée contient le PHP du site (8.2.9 s'arrête à PHP 8.1). Quand la
 * plateforme passe `local` (version, archive officielle et son md5), le
 * connecteur dépose l'archive dans le dossier de téléchargement d'autoupgrade
 * et le pilote en `--channel=local`.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozCoreUpgrade
{
    const CONSOLE_REL = 'modules/autoupgrade/bin/console';
    const STATE_DIR = _PS_ROOT_DIR_ . '/var/berliozdev';
    const LOG = self::STATE_DIR . '/coreupgrade.log';
    const DONE = self::STATE_DIR . '/coreupgrade.done';
    const CONSOLE_TIMEOUT = 120; // secondes pour les commandes check-*
    const ARCHIVE_URL_PREFIX = 'https://api.prestashop-project.org/assets/';
    const DOWNLOAD_TIMEOUT = 240;

    /** Dossier cœur exclus de la détection du back-office. */
    const CORE_DIRS = ['app', 'bin', 'cache', 'classes', 'config',
        'controllers', 'docs', 'download', 'img', 'js', 'localization', 'mails',
        'modules', 'override', 'pdf', 'src', 'templates', 'themes', 'tools',
        'translations', 'upload', 'var', 'vendor', 'webservice'];

    public static function run($op, array $params)
    {
        switch ($op) {
            case 'core_upgrade_probe':
                return self::probe();
            case 'core_upgrade_precheck':
                return self::precheck($params);
            case 'core_upgrade_start':
                return self::start($params);
            case 'core_upgrade_status':
                return self::status();
            case 'core_upgrade_rollback':
                return self::rollback();
            default:
                return ['ok' => false, 'status' => 400,
                    'error' => 'unknown_core_upgrade_op'];
        }
    }

    /* ------------------------------------------------------------------ */

    /** Détecte le dossier du back-office (signature init.php, hors cœur). */
    private static function adminDir()
    {
        $root = rtrim(_PS_ROOT_DIR_, '/');
        foreach (glob($root . '/*', GLOB_ONLYDIR) ?: [] as $dir) {
            $name = basename($dir);
            if (in_array($name, self::CORE_DIRS, true)) {
                continue;
            }
            if (is_file($dir . '/init.php')
                    && preg_match('/^[A-Za-z0-9_-]+$/', $name)) {
                return $name;
            }
        }
        return '';
    }

    /** Binaire PHP CLI utilisable, ou '' si introuvable. */
    public static function phpBinary()
    {
        $candidates = [];
        if (defined('PHP_BINARY') && PHP_BINARY
                && strpos(PHP_BINARY, 'fpm') === false) {
            $candidates[] = PHP_BINARY;
        }
        $candidates = array_merge($candidates,
            ['php', '/usr/bin/php', '/usr/local/bin/php']);
        foreach ($candidates as $bin) {
            $out = @self::execCapture(escapeshellarg($bin) . ' -v', 10);
            if ($out !== null && stripos($out, 'PHP ') !== false) {
                return $bin;
            }
        }
        return '';
    }

    /** exec/proc_open disponibles (non listés dans disable_functions). */
    public static function bgExecAvailable()
    {
        $disabled = array_map('trim',
            explode(',', (string) ini_get('disable_functions')));
        foreach (['exec', 'proc_open'] as $fn) {
            if (!function_exists($fn) || in_array($fn, $disabled, true)) {
                return false;
            }
        }
        return true;
    }

    /** Exécute une commande courte et renvoie sa sortie (ou null). */
    private static function execCapture($cmd, $timeout = self::CONSOLE_TIMEOUT)
    {
        if (!self::bgExecAvailable()) {
            return null;
        }
        $descriptors = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
        $proc = @proc_open($cmd, $descriptors, $pipes, _PS_ROOT_DIR_);
        if (!is_resource($proc)) {
            return null;
        }
        stream_set_blocking($pipes[1], false);
        stream_set_blocking($pipes[2], false);
        $out = '';
        $deadline = time() + $timeout;
        do {
            $out .= (string) stream_get_contents($pipes[1]);
            $out .= (string) stream_get_contents($pipes[2]);
            $st = proc_get_status($proc);
            if (!$st['running']) {
                break;
            }
            usleep(200000);
        } while (time() < $deadline);
        $out .= (string) stream_get_contents($pipes[1]);
        $out .= (string) stream_get_contents($pipes[2]);
        foreach ($pipes as $p) {
            @fclose($p);
        }
        @proc_terminate($proc);
        @proc_close($proc);
        return $out;
    }

    private static function console($sub, $admin, $extra = '')
    {
        $php = self::phpBinary();
        return $php . ' ' . escapeshellarg(_PS_ROOT_DIR_ . '/' . self::CONSOLE_REL)
            . ' ' . $sub . ' ' . escapeshellarg($admin)
            . ' --no-interaction ' . $extra;
    }

    /**
     * Options du canal d'autoupgrade : en ligne par défaut, local quand la
     * plateforme fournit l'archive officielle (params['local']). L'archive
     * est téléchargée une fois, son md5 vérifié à chaque appel.
     *
     * @return array ['options' => string] ou ['error' => string]
     */
    private static function channelOptions($admin, array $params)
    {
        if (empty($params['local'])) {
            return ['options' => '--channel=online_recommended'];
        }
        $local = (array) $params['local'];
        $version = isset($local['version']) ? (string) $local['version'] : '';
        $zipUrl = isset($local['zip_url']) ? (string) $local['zip_url'] : '';
        $xmlUrl = isset($local['xml_url']) ? (string) $local['xml_url'] : '';
        $md5 = isset($local['zip_md5']) ? strtolower((string) $local['zip_md5']) : '';
        if (!preg_match('/^\d+\.\d+\.\d+(\.\d+)?$/', $version)
                || !preg_match('/^[a-f0-9]{32}$/', $md5)
                || strpos($zipUrl, self::ARCHIVE_URL_PREFIX) !== 0
                || strpos($xmlUrl, self::ARCHIVE_URL_PREFIX) !== 0) {
            return ['error' => 'local_archive_invalid'];
        }
        $dir = _PS_ROOT_DIR_ . '/' . $admin . '/autoupgrade/download';
        if (!is_dir($dir) && !@mkdir($dir, 0755, true)) {
            return ['error' => 'download_dir_not_writable'];
        }
        $zip = 'prestashop_' . $version . '.zip';
        $xml = $version . '.xml';
        if (!is_file($dir . '/' . $zip) || md5_file($dir . '/' . $zip) !== $md5) {
            if (!self::download($zipUrl, $dir . '/' . $zip)) {
                return ['error' => 'archive_download_failed'];
            }
            if (md5_file($dir . '/' . $zip) !== $md5) {
                @unlink($dir . '/' . $zip);
                return ['error' => 'archive_md5_mismatch'];
            }
        }
        if (!is_file($dir . '/' . $xml) && !self::download($xmlUrl, $dir . '/' . $xml)) {
            return ['error' => 'xml_download_failed'];
        }

        return ['options' => '--channel=local --zip=' . escapeshellarg($zip)
            . ' --xml=' . escapeshellarg($xml)];
    }

    /** Télécharge $url dans $dest (fichier .part puis renommage). */
    private static function download($url, $dest)
    {
        @set_time_limit(0);
        $tmp = $dest . '.part';
        $ok = false;
        if (function_exists('curl_init')) {
            $fh = @fopen($tmp, 'wb');
            if ($fh) {
                $ch = curl_init($url);
                curl_setopt_array($ch, [
                    CURLOPT_FILE => $fh,
                    CURLOPT_FOLLOWLOCATION => true,
                    CURLOPT_FAILONERROR => true,
                    CURLOPT_CONNECTTIMEOUT => 20,
                    CURLOPT_TIMEOUT => self::DOWNLOAD_TIMEOUT,
                ]);
                $ok = curl_exec($ch) !== false;
                curl_close($ch);
                fclose($fh);
            }
        } else {
            $ctx = stream_context_create(['http' => ['timeout' => self::DOWNLOAD_TIMEOUT]]);
            $ok = @copy($url, $tmp, $ctx);
        }
        if (!$ok || !@rename($tmp, $dest)) {
            @unlink($tmp);
            return false;
        }
        return true;
    }

    /* ------------------------------------------------------------------ */

    public static function probe()
    {
        $consolePath = _PS_ROOT_DIR_ . '/' . self::CONSOLE_REL;
        $bg = self::bgExecAvailable();
        $php = $bg ? self::phpBinary() : '';
        $free = @disk_free_space(_PS_ROOT_DIR_);

        return [
            'ok' => true, 'status' => 200,
            'autoupgrade_present' => is_file($consolePath),
            'bg_exec_available' => $bg,
            'php_cli' => $php !== '',
            'admin_dir' => self::adminDir(),
            'ps_version' => _PS_VERSION_,
            'disk_free_mb' => is_int($free) || is_float($free)
                ? (int) round($free / 1048576) : null,
            // Capable = tout est réuni pour piloter l'upgrade sans intervention
            // manuelle. Sinon la plateforme ESCALADE.
            'capable' => (is_file($consolePath) && $bg && $php !== ''
                && self::adminDir() !== ''),
        ];
    }

    /** Pré-vol : exécute les commandes de contrôle (lecture seule) et remonte
     * les sorties BRUTES (la plateforme décide). */
    public static function precheck(array $params = [])
    {
        if (!self::bgExecAvailable()) {
            return ['ok' => false, 'status' => 409, 'error' => 'exec_unavailable'];
        }
        $admin = self::adminDir();
        if ($admin === '') {
            return ['ok' => false, 'status' => 409, 'error' => 'admin_dir_not_found'];
        }
        $options = self::channelOptions($admin, $params);
        if (isset($options['error'])) {
            return ['ok' => false, 'status' => 409, 'error' => $options['error']];
        }
        $channel = $options['options'];

        return [
            'ok' => true, 'status' => 200,
            'ps_version' => _PS_VERSION_,
            'admin_dir' => $admin,
            'channel' => empty($params['local']) ? 'online_recommended' : 'local',
            'check_new_version' => (string) self::execCapture(
                self::console('update:check-new-version', $admin), 60),
            'check_requirements' => (string) self::execCapture(
                self::console('update:check-requirements', $admin, $channel)),
            'check_modules' => (string) self::execCapture(
                self::console('update:check-modules', $admin, $channel)),
            // État RÉEL (pas l'inventaire, potentiellement périmé) : un module
            // protégé incompatible mais désactivé ne bloque pas la mise à jour.
            'disabled_modules' => self::disabledModules(),
        ];
    }

    /**
     * Noms des modules DÉSACTIVÉS (ne servent sur AUCUNE boutique). État
     * canonique multiboutique : désactivé = active=0 OU aucune ligne
     * module_shop (module.active seul est trompeur — cf. BerliozInventory).
     */
    private static function disabledModules()
    {
        $prefix = _DB_PREFIX_;
        try {
            $rows = Db::getInstance()->executeS(
                'SELECT m.`name` FROM `' . $prefix . 'module` m '
                . 'LEFT JOIN `' . $prefix . 'module_shop` ms '
                . 'ON ms.`id_module` = m.`id_module` '
                . 'GROUP BY m.`id_module`, m.`name`, m.`active` '
                . 'HAVING m.`active` = 0 OR COUNT(ms.`id_module`) = 0');
            return is_array($rows)
                ? array_values(array_filter(array_map(function ($r) {
                    return (string) (isset($r['name']) ? $r['name'] : '');
                }, $rows))) : [];
        } catch (Throwable $e) {
            return [];
        } catch (Exception $e) {
            return [];
        }
    }

    /** Lance backup + update:start en process DÉTACHÉ. Retour immédiat. */
    public static function start(array $params = [])
    {
        if (!self::bgExecAvailable()) {
            return ['ok' => false, 'status' => 409, 'error' => 'exec_unavailable'];
        }
        $admin = self::adminDir();
        if ($admin === '') {
            return ['ok' => false, 'status' => 409, 'error' => 'admin_dir_not_found'];
        }
        BerliozCompat::dataDir();
        // Déjà en cours ?
        if (is_file(self::LOG) && !is_file(self::DONE)) {
            return ['ok' => true, 'status' => 200, 'started' => false,
                'note' => 'une mise à jour est déjà en cours'];
        }
        $options = self::channelOptions($admin, $params);
        if (isset($options['error'])) {
            return ['ok' => false, 'status' => 409, 'error' => $options['error']];
        }
        @unlink(self::LOG);
        @unlink(self::DONE);

        $channel = $options['options'];
        // La sauvegarde n'est PLUS déléguée à autoupgrade. Sur hébergement
        // mutualisé, `backup:create` (AllBackupTasks, UN seul process)
        // sauvegarde les fichiers PUIS la base : la connexion MySQL, ouverte au
        // bootstrap, reste inactive pendant le long backup fichiers, dépasse le
        // wait_timeout de l'hébergeur et meurt (2006) avant la sauvegarde base.
        // La PLATEFORME prend donc sa propre sauvegarde (snapshot S3 code+base)
        // AVANT de lancer l'upgrade.
        // `update:start --chain`, lui, enchaîne chaque étape dans un NOUVEAU
        // process (UpdateCommand::chainCommand -> system('php … --action=NEXT')),
        // donc chaque étape a une connexion fraîche : pas d'idle -> fonctionne
        // en mutualisé.
        $start = self::console('update:start', $admin, $channel . ' --chain'
            . ' --uninstall-incompatible-modules=0'
            . ' --disable-non-native-modules=0'
            . ' --disable-all-overrides=0'
            . ' --regenerate-email-templates=0');
        // Code de sortie de l'upgrade écrit dans le marqueur.
        $script = '( ' . $start . ' ); echo $? > '
            . escapeshellarg(self::DONE);
        $launcher = 'setsid sh -c ' . escapeshellarg($script) . ' > '
            . escapeshellarg(self::LOG) . ' 2>&1 < /dev/null &';
        @exec($launcher);

        return ['ok' => true, 'status' => 200, 'started' => true,
            'admin_dir' => $admin];
    }

    public static function status()
    {
        $running = is_file(self::LOG) && !is_file(self::DONE);
        $rc = null;
        if (is_file(self::DONE)) {
            $rc = (int) trim((string) @file_get_contents(self::DONE));
        }
        $log = is_file(self::LOG)
            ? (string) @file_get_contents(self::LOG) : '';
        return [
            'ok' => true, 'status' => 200,
            'running' => $running,
            'returncode' => $rc,
            'ps_version' => _PS_VERSION_,
            'log_tail' => Tools::substr($log, -3000),
        ];
    }

    public static function rollback()
    {
        if (!self::bgExecAvailable()) {
            return ['ok' => false, 'status' => 409, 'error' => 'exec_unavailable'];
        }
        $admin = self::adminDir();
        if ($admin === '') {
            return ['ok' => false, 'status' => 409, 'error' => 'admin_dir_not_found'];
        }
        BerliozCompat::dataDir();
        $rbLog = self::STATE_DIR . '/coreupgrade_rollback.log';
        $rbDone = self::STATE_DIR . '/coreupgrade_rollback.done';
        @unlink($rbLog);
        @unlink($rbDone);
        $restore = self::console('backup:restore', $admin);
        $script = '( ' . $restore . ' ); echo $? > ' . escapeshellarg($rbDone);
        $launcher = 'setsid sh -c ' . escapeshellarg($script) . ' > '
            . escapeshellarg($rbLog) . ' 2>&1 < /dev/null &';
        @exec($launcher);

        return ['ok' => true, 'status' => 200, 'started' => true];
    }
}
