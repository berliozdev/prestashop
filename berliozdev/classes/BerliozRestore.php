<?php
/**
 * Berlioz Dev — RESTAURATION LIVE depuis un snapshot Berlioz (S3), inverse de
 * BerliozExporter. Sert de rollback pour la MAJ cœur : autoupgrade
 * backup:create est inutilisable sur mutualisé (idle -> 2006), on ne prend donc
 * pas de backup natif ; en cas d'échec d'upgrade, la plateforme rejoue NOTRE
 * snapshot (base + code) sur le site réel via ce module.
 *
 * La plateforme fournit les URLs présignées S3 des parts (base et code, dans
 * l'ordre). Le module lance un process DÉTACHÉ (worker CLI autonome), avec
 * marqueurs LOG/DONE comme core_upgrade_* : retour immédiat + polling
 * (core_restore_status). L'import base est une opération DB continue -> pas
 * d'idle. Le connecteur EXÉCUTE et remonte ; la plateforme DÉCIDE.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozRestore
{
    const STATE_DIR = _PS_ROOT_DIR_ . '/var/berliozdev';
    const LOG = self::STATE_DIR . '/corerestore.log';
    const DONE = self::STATE_DIR . '/corerestore.done';
    const WORK = self::STATE_DIR . '/restore';
    const WORKER_REL = 'modules/berliozdev/classes/berlioz_restore_worker.php';

    public static function run($op, array $params)
    {
        switch ($op) {
            case 'core_restore_start':
                return self::start($params);
            case 'core_restore_status':
                return self::status();
            default:
                return ['ok' => false, 'status' => 400,
                    'error' => 'unknown_restore_op'];
        }
    }

    /**
     * Lance la restauration détachée.
     * params : db_urls (list<string>, ordre des parts base), code_urls
     * (list<string>, ordre des parts code — optionnel), restore_code (bool,
     * défaut true).
     */
    public static function start(array $params)
    {
        if (!BerliozCoreUpgrade::bgExecAvailable()) {
            return ['ok' => false, 'status' => 409, 'error' => 'exec_unavailable'];
        }
        $php = BerliozCoreUpgrade::phpBinary();
        if ($php === '') {
            return ['ok' => false, 'status' => 409, 'error' => 'php_cli_unavailable'];
        }
        $dbUrls = array_values(isset($params['db_urls']) ? $params['db_urls'] : []);
        $restoreCode = array_key_exists('restore_code', $params)
            ? (bool) $params['restore_code'] : true;
        $codeUrls = $restoreCode ? array_values(isset($params['code_urls']) ? $params['code_urls'] : []) : [];
        if (!$dbUrls) {
            return ['ok' => false, 'status' => 400, 'error' => 'no_db_parts'];
        }
        BerliozCompat::dataDir();
        // Déjà en cours ?
        if (is_file(self::LOG) && !is_file(self::DONE)) {
            return ['ok' => true, 'status' => 200, 'started' => false,
                'note' => 'une restauration est déjà en cours'];
        }
        @unlink(self::LOG);
        @unlink(self::DONE);
        BerliozCompat::dataDir('restore');

        $spec = [
            'root' => _PS_ROOT_DIR_,
            'work' => self::WORK,
            'db' => $dbUrls,
            'code' => $codeUrls,
        ];
        $specPath = self::WORK . '/spec.json';
        if (@file_put_contents($specPath, json_encode($spec)) === false) {
            return ['ok' => false, 'status' => 500, 'error' => 'spec_write_failed'];
        }

        $worker = _PS_ROOT_DIR_ . '/' . self::WORKER_REL;
        $cmd = escapeshellarg($php) . ' ' . escapeshellarg($worker) . ' '
            . escapeshellarg($specPath);
        $script = '( ' . $cmd . ' ); echo $? > ' . escapeshellarg(self::DONE);
        $launcher = 'setsid sh -c ' . escapeshellarg($script) . ' > '
            . escapeshellarg(self::LOG) . ' 2>&1 < /dev/null &';
        @exec($launcher);

        return ['ok' => true, 'status' => 200, 'started' => true];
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
}
