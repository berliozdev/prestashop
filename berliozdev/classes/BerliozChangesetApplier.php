<?php
/**
 * Berlioz Dev — application de correctifs signés avec backup et rollback.
 *
 * Flot apply_changeset :
 *  1. validation stricte des chemins (realpath dans _PS_ROOT_DIR_, pas de
 *     traversal, fichiers sensibles interdits sauf flag explicite) ;
 *  2. vérification du sha256_before de CHAQUE fichier (drift -> refus 409),
 *     sauf action patch_block (bloc marqueurs idempotent, voir patchBlock) ;
 *  3. backup des fichiers touchés dans var/berliozdev/backups/{changeset_id}/
 *     (+ dump des tables touchées par le SQL) ;
 *  4. application atomique (écriture .tmp puis rename) ;
 *  5. SQL via Db, vidage de cache, health check de toutes les boutiques ;
 *  6. rollback automatique depuis le backup en cas d'échec.
 *
 * Conserve les 5 derniers backups.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozChangesetApplier
{
    const KEEP_BACKUPS = 5;

    /**
     * Marqueurs du bloc géré par Berlioz dans les .htaccess (action
     * patch_block) : le bloc est inséré/remplacé de façon idempotente sur le
     * fichier TEL QU'IL EST au moment de l'application — pas de contrôle
     * sha256, donc insensible aux régénérations du .htaccess par PrestaShop.
     * Doit rester identique à BERLIOZ_BLOCK_BEGIN/END (tanguy/agent.py).
     */
    const BLOCK_BEGIN = '# BEGIN Berlioz';
    const BLOCK_END = '# END Berlioz';

    /** Fichiers sensibles interdits sauf allow_parameters=true. */
    const PROTECTED_FILES = [
        'app/config/parameters.php',
        'app/config/parameters.yml',
        'config/settings.inc.php', // identifiants base PrestaShop 1.6
    ];

    /** Préfixes toujours interdits. */
    const FORBIDDEN_PREFIXES = [
        '.git',
        'var/berliozdev',
    ];

    /** @var string */
    private $rootDir;

    /** @var string */
    private $backupRoot;

    public function __construct($rootDir = null, $backupRoot = null)
    {
        $root = isset($rootDir) ? $rootDir : (defined('_PS_ROOT_DIR_') ? _PS_ROOT_DIR_ : getcwd());
        $this->rootDir = rtrim((string) $root, '/');
        $this->backupRoot = rtrim(isset($backupRoot) ? $backupRoot : $this->rootDir . '/var/berliozdev/backups', '/');
    }

    /**
     * Valide un chemin relatif fourni par la plateforme.
     * Méthode pure (testable hors PrestaShop).
     *
     * @return array{ok: bool, path: ?string, rel: ?string, error: ?string}
     */
    public static function validatePath($rootDir, $relPath, $allowParameters = false)
    {
        $fail = static function ($error) {
            return ['ok' => false, 'path' => null, 'rel' => null, 'error' => $error];
        };

        if ($relPath === '' || strlen($relPath) > 4096) {
            return $fail('empty_or_too_long');
        }
        if (strpos($relPath, "\0") !== false) {
            return $fail('null_byte');
        }
        if (strpos($relPath, '\\') !== false) {
            return $fail('backslash_forbidden');
        }
        if ($relPath[0] === '/' || preg_match('/^[A-Za-z]:/', $relPath)) {
            return $fail('absolute_path_forbidden');
        }
        if (substr($relPath, -1) === '/') {
            return $fail('trailing_slash');
        }

        // Normalisation lexicale : refus de tout segment '.' ou '..'.
        $segments = [];
        foreach (explode('/', $relPath) as $segment) {
            if ($segment === '') {
                continue;
            }
            if ($segment === '.' || $segment === '..') {
                return $fail('path_traversal');
            }
            $segments[] = $segment;
        }
        if ($segments === []) {
            return $fail('empty_path');
        }
        $normalized = implode('/', $segments);

        foreach (self::FORBIDDEN_PREFIXES as $prefix) {
            if ($normalized === $prefix || strpos($normalized, $prefix . '/') === 0) {
                return $fail('forbidden_path');
            }
        }
        // .git interdit à n'importe quelle profondeur.
        if (in_array('.git', $segments, true)) {
            return $fail('forbidden_path');
        }
        if (!$allowParameters && in_array($normalized, self::PROTECTED_FILES, true)) {
            return $fail('protected_file');
        }

        $rootReal = realpath($rootDir);
        if ($rootReal === false) {
            return $fail('root_not_found');
        }
        $rootReal = rtrim($rootReal, '/');
        $candidate = $rootReal . '/' . $normalized;

        // Garde anti-symlink : le plus profond ancêtre existant doit résoudre
        // dans la racine, et la cible elle-même ne doit pas être un lien.
        $probe = dirname($candidate);
        while (!file_exists($probe)) {
            $parent = dirname($probe);
            if ($parent === $probe) {
                break;
            }
            $probe = $parent;
        }
        $probeReal = realpath($probe);
        if ($probeReal === false) {
            return $fail('unresolvable_parent');
        }
        $probeReal = rtrim($probeReal, '/');
        if ($probeReal !== $rootReal && strpos($probeReal . '/', $rootReal . '/') !== 0) {
            return $fail('outside_root');
        }
        if (file_exists($candidate) && is_link($candidate)) {
            return $fail('symlink_target');
        }
        if (file_exists($candidate)) {
            $candidateReal = realpath($candidate);
            if ($candidateReal === false
                || ($candidateReal !== $rootReal && strpos($candidateReal . '/', $rootReal . '/') !== 0)) {
                return $fail('outside_root');
            }
        }

        return ['ok' => true, 'path' => $candidate, 'rel' => $normalized, 'error' => null];
    }

    /** Plafond de chemins par requête file_hashes. */
    const FILE_HASHES_MAX_PATHS = 100;

    /**
     * Hashes sha256 de fichiers du site (action file_hashes, lecture seule).
     * Utilisé par la plateforme AVANT de proposer un correctif au client :
     * confronter les sha256_before du changeset au site réel évite de faire
     * valider un correctif que apply_changeset refuserait en 409 (dérive).
     *
     * @param array $paths chemins relatifs à la racine PrestaShop
     * @return array réponse JSON-ready {ok, status, files: [{path, exists,
     *               sha256?} | {path, error}]}
     */
    public function fileHashes(array $paths)
    {
        if ($paths === [] || count($paths) > self::FILE_HASHES_MAX_PATHS) {
            return ['ok' => false, 'status' => 400, 'error' => 'invalid_paths'];
        }
        $files = [];
        foreach ($paths as $path) {
            $path = (string) $path;
            $validated = self::validatePath($this->rootDir, $path);
            if (!$validated['ok']) {
                $files[] = ['path' => $path, 'error' => $validated['error']];
                continue;
            }
            if (!is_file($validated['path'])) {
                $files[] = ['path' => $validated['rel'], 'exists' => false];
                continue;
            }
            $files[] = [
                'path' => $validated['rel'],
                'exists' => true,
                'sha256' => hash_file('sha256', $validated['path']),
            ];
        }

        return ['ok' => true, 'status' => 200, 'files' => $files];
    }

    /**
     * Pose le bloc Berlioz sur un contenu de fichier (action patch_block).
     * Méthode pure (testable hors PrestaShop) :
     *  - un bloc BEGIN/END existe -> remplacé sur place (première occurrence) ;
     *  - sinon -> bloc inséré en TÊTE de fichier (avant la section PrestaShop,
     *    pour que les règles de réécriture du bloc aient priorité — le
     *    régénérateur de .htaccess de PrestaShop préserve tout ce qui est
     *    hors de ses propres marqueurs ~~start~~/~~end~~).
     *
     * @param string $current contenu actuel du fichier ('' si absent)
     * @param string $blockInner contenu du bloc, SANS les lignes marqueurs
     */
    public static function patchBlock($current, $blockInner)
    {
        $blockInner = trim($blockInner, "\r\n");
        $block = self::BLOCK_BEGIN . "\n"
            . ($blockInner === '' ? '' : $blockInner . "\n")
            . self::BLOCK_END . "\n";
        $pattern = '/^[ \t]*' . preg_quote(self::BLOCK_BEGIN, '/')
            . '[ \t]*\r?$.*?^[ \t]*' . preg_quote(self::BLOCK_END, '/')
            . '[ \t]*\r?\n?/ms';
        if (preg_match($pattern, $current)) {
            return (string) preg_replace($pattern, $block, $current, 1);
        }
        if ($current === '') {
            return $block;
        }

        return $block . "\n" . $current;
    }

    /**
     * Applique un changeset.
     * {changeset_id, files: [{path, action, sha256_before, content_b64|download_url}],
     *  sql: [...], clear_cache: bool, allow_parameters: bool}
     * Action 'patch_block' : {path, action, block_b64} — pose le bloc Berlioz
     * sur le contenu actuel du fichier (pas de contrôle sha256).
     *
     * @return array réponse JSON-ready avec clé 'status' (code HTTP suggéré)
     */
    public function apply(array $changeset)
    {
        $id = self::sanitizeId((string) (isset($changeset['changeset_id']) ? $changeset['changeset_id'] : ''));
        if ($id === '') {
            return ['ok' => false, 'status' => 400, 'error' => 'invalid_changeset_id'];
        }
        $files = isset($changeset['files']) ? $changeset['files'] : [];
        $sql = isset($changeset['sql']) ? $changeset['sql'] : [];
        if (!is_array($files) || !is_array($sql) || ($files === [] && $sql === [])) {
            return ['ok' => false, 'status' => 400, 'error' => 'empty_changeset'];
        }
        $allowParameters = !empty($changeset['allow_parameters']);

        // 1. Validation des chemins et des actions.
        $ops = [];
        $errors = [];
        foreach ($files as $i => $file) {
            $path = (string) (isset($file['path']) ? $file['path'] : '');
            $action = (string) (isset($file['action']) ? $file['action'] : '');
            if (!in_array($action, ['replace', 'create', 'delete', 'patch_block'], true)) {
                $errors[] = ['path' => $path, 'error' => 'invalid_action'];
                continue;
            }
            $validated = self::validatePath($this->rootDir, $path, $allowParameters);
            if (!$validated['ok']) {
                $errors[] = ['path' => $path, 'error' => $validated['error']];
                continue;
            }
            $ops[] = [
                'rel' => $validated['rel'],
                'abs' => $validated['path'],
                'action' => $action,
                'sha256_before' => isset($file['sha256_before']) ? (string) $file['sha256_before'] : null,
                'content_b64' => isset($file['content_b64']) ? (string) $file['content_b64'] : null,
                'block_b64' => isset($file['block_b64']) ? (string) $file['block_b64'] : null,
                'download_url' => isset($file['download_url']) ? (string) $file['download_url'] : null,
                'content' => null,
            ];
        }
        if ($errors !== []) {
            return ['ok' => false, 'status' => 400, 'error' => 'invalid_files', 'files' => $errors];
        }

        // 2. Vérification de dérive (drift) sur CHAQUE fichier.
        // Exception : patch_block est idempotent par construction (le bloc
        // est posé sur le contenu ACTUEL du fichier), donc pas de contrôle
        // sha256 — c'est précisément ce qui le rend insensible aux
        // régénérations du .htaccess entre préparation et application.
        $drift = [];
        foreach ($ops as $op) {
            if ($op['action'] === 'patch_block') {
                continue;
            }
            if ($op['action'] === 'create') {
                if (file_exists($op['abs'])) {
                    $drift[] = ['path' => $op['rel'], 'error' => 'file_already_exists'];
                }
                continue;
            }
            if (!is_file($op['abs'])) {
                $drift[] = ['path' => $op['rel'], 'error' => 'file_missing'];
                continue;
            }
            $actual = hash_file('sha256', $op['abs']);
            if ($op['sha256_before'] === null || !hash_equals((string) $op['sha256_before'], (string) $actual)) {
                $drift[] = ['path' => $op['rel'], 'error' => 'hash_mismatch', 'actual_sha256' => $actual];
            }
        }
        if ($drift !== []) {
            return ['ok' => false, 'status' => 409, 'error' => 'drift_detected', 'files' => $drift];
        }

        // 3. Récupération des contenus AVANT toute modification.
        foreach ($ops as &$op) {
            if ($op['action'] === 'delete') {
                continue;
            }
            if ($op['action'] === 'patch_block') {
                if ($op['block_b64'] === null) {
                    return ['ok' => false, 'status' => 400, 'error' => 'missing_block', 'path' => $op['rel']];
                }
                $block = base64_decode($op['block_b64'], true);
                if ($block === false) {
                    return ['ok' => false, 'status' => 400, 'error' => 'invalid_base64', 'path' => $op['rel']];
                }
                // Contenu final calculé à l'écriture (étape 5), sur le
                // contenu du fichier tel qu'il sera à ce moment-là.
                $op['content'] = $block;
                continue;
            }
            if ($op['content_b64'] !== null) {
                $content = base64_decode($op['content_b64'], true);
                if ($content === false) {
                    return ['ok' => false, 'status' => 400, 'error' => 'invalid_base64', 'path' => $op['rel']];
                }
                $op['content'] = $content;
            } elseif ($op['download_url'] !== null) {
                $content = BerliozApiClient::download($op['download_url']);
                if ($content === false) {
                    return ['ok' => false, 'status' => 502, 'error' => 'download_failed', 'path' => $op['rel']];
                }
                $op['content'] = $content;
            } else {
                return ['ok' => false, 'status' => 400, 'error' => 'missing_content', 'path' => $op['rel']];
            }
        }
        unset($op);

        // 4. Backup des fichiers touchés + tables touchées par le SQL.
        $backupDir = $this->backupRoot . '/' . $id;
        if (is_dir($backupDir)) {
            self::rrmdir($backupDir); // ré-application après rollback
        }
        $manifest = ['changeset_id' => $id, 'created_at' => date('c'), 'files' => [], 'sql_tables' => []];
        try {
            @mkdir($backupDir . '/files', 0755, true);
            @mkdir($backupDir . '/db', 0755, true);
            // PrestaShop 1.6 n'a pas de var/.htaccess : backups (fichiers PHP,
            // dumps de tables) à protéger explicitement.
            BerliozCompat::protectDir($this->backupRoot);
            foreach ($ops as $op) {
                $existed = is_file($op['abs']);
                if ($existed) {
                    $dest = $backupDir . '/files/' . $op['rel'];
                    @mkdir(dirname($dest), 0755, true);
                    if (!copy($op['abs'], $dest)) {
                        throw new RuntimeException('backup copy failed: ' . $op['rel']);
                    }
                }
                $manifest['files'][] = [
                    'path' => $op['rel'],
                    'existed' => $existed,
                    'sha256' => $existed ? hash_file('sha256', $op['abs']) : null,
                    'action' => $op['action'],
                ];
            }
            $tables = self::extractTables($sql);
            foreach ($tables as $n => $table) {
                $this->dumpTableToFile($table, $backupDir . '/db/' . sprintf('%02d', $n) . '_' . $table . '.sql');
                $manifest['sql_tables'][] = $table;
            }
            file_put_contents($backupDir . '/manifest.json', json_encode($manifest, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT));
        } catch (Throwable $e) {
            self::rrmdir($backupDir);

            return ['ok' => false, 'status' => 500, 'error' => 'backup_failed', 'message' => $e->getMessage()];
        } catch (Exception $e) {
            self::rrmdir($backupDir);

            return ['ok' => false, 'status' => 500, 'error' => 'backup_failed', 'message' => $e->getMessage()];
        }

        // 5. Application atomique des fichiers.
        $filesApplied = 0;
        try {
            foreach ($ops as $op) {
                if ($op['action'] === 'delete') {
                    if (is_file($op['abs']) && !unlink($op['abs'])) {
                        throw new RuntimeException('unlink failed: ' . $op['rel']);
                    }
                } else {
                    $content = $op['content'];
                    if ($op['action'] === 'patch_block') {
                        // Bloc posé sur le contenu ACTUEL du fichier (et non
                        // celui capturé à la préparation) : idempotent.
                        $current = is_file($op['abs']) ? (string) file_get_contents($op['abs']) : '';
                        $content = self::patchBlock($current, $content);
                    }
                    $dir = dirname($op['abs']);
                    if (!is_dir($dir) && !@mkdir($dir, 0755, true)) {
                        throw new RuntimeException('mkdir failed: ' . $op['rel']);
                    }
                    $tmp = $op['abs'] . '.berlioz.tmp';
                    if (file_put_contents($tmp, $content, LOCK_EX) === false) {
                        throw new RuntimeException('write failed: ' . $op['rel']);
                    }
                    if (!rename($tmp, $op['abs'])) {
                        @unlink($tmp);
                        throw new RuntimeException('rename failed: ' . $op['rel']);
                    }
                }
                ++$filesApplied;
            }
        } catch (Throwable $e) {
            $this->restoreFiles($backupDir, $manifest);

            return [
                'ok' => false,
                'status' => 500,
                'error' => 'apply_failed',
                'message' => $e->getMessage(),
                'rolled_back' => true,
            ];
        } catch (Exception $e) {
            $this->restoreFiles($backupDir, $manifest);

            return [
                'ok' => false,
                'status' => 500,
                'error' => 'apply_failed',
                'message' => $e->getMessage(),
                'rolled_back' => true,
            ];
        }

        // 6. Instructions SQL optionnelles.
        $sqlApplied = 0;
        foreach ($sql as $statement) {
            $statement = trim((string) $statement);
            if ($statement === '') {
                continue;
            }
            try {
                if (!Db::getInstance()->execute($statement)) {
                    throw new RuntimeException('sql returned false');
                }
                ++$sqlApplied;
            } catch (Throwable $e) {
                $this->restoreFiles($backupDir, $manifest);
                $this->restoreDb($backupDir);
                self::clearCaches();

                return [
                    'ok' => false,
                    'status' => 500,
                    'error' => 'sql_failed',
                    'statement_index' => $sqlApplied,
                    'message' => $e->getMessage(),
                    'rolled_back' => true,
                ];
            } catch (Exception $e) {
                $this->restoreFiles($backupDir, $manifest);
                $this->restoreDb($backupDir);
                self::clearCaches();

                return [
                    'ok' => false,
                    'status' => 500,
                    'error' => 'sql_failed',
                    'statement_index' => $sqlApplied,
                    'message' => $e->getMessage(),
                    'rolled_back' => true,
                ];
            }
        }

        // 7. Vidage de cache.
        if (!isset($changeset['clear_cache']) || $changeset['clear_cache']) {
            self::clearCaches();
        }

        // 7bis. OVERRIDES : PrestaShop mappe les overrides dans class_index
        // (var/cache/.../class_index.php). Tools::clearAllCache() ne le
        // supprime PAS -> un override ajouté/retiré ne serait jamais pris en
        // compte. On régénère l'index si le changeset touche override/.
        if (self::touchesOverrides(array_map(function ($op) {
            return $op['rel'];
        }, $ops))) {
            $this->regenerateClassIndex();
        }

        // 8. Health check sur toutes les boutiques actives.
        $health = ['ok' => true, 'skipped' => true];
        if (class_exists('BerliozHealthCheck')) {
            $health = BerliozHealthCheck::run();
        }
        if (empty($health['ok'])) {
            $rollbackReport = $this->rollback($id);

            return [
                'ok' => false,
                'status' => 500,
                'error' => 'health_check_failed',
                'health' => $health,
                'rolled_back' => true,
                'rollback' => $rollbackReport,
            ];
        }

        // 9. Purge des vieux backups (conserve les 5 derniers).
        $this->purgeOldBackups();

        return [
            'ok' => true,
            'status' => 200,
            'changeset_id' => $id,
            'applied' => ['files' => $filesApplied, 'sql' => $sqlApplied],
            'health' => $health,
            'rolled_back' => false,
        ];
    }

    /**
     * Restaure un changeset depuis son backup.
     */
    public function rollback($changesetId)
    {
        $id = self::sanitizeId($changesetId);
        if ($id === '') {
            return ['ok' => false, 'status' => 400, 'error' => 'invalid_changeset_id'];
        }
        $backupDir = $this->backupRoot . '/' . $id;
        $manifestPath = $backupDir . '/manifest.json';
        if (!is_file($manifestPath)) {
            return ['ok' => false, 'status' => 404, 'error' => 'backup_not_found'];
        }
        $manifest = json_decode((string) file_get_contents($manifestPath), true);
        if (!is_array($manifest)) {
            return ['ok' => false, 'status' => 500, 'error' => 'corrupt_backup_manifest'];
        }

        $fileReport = $this->restoreFiles($backupDir, $manifest);
        $dbReport = $this->restoreDb($backupDir);
        self::clearCaches();

        return [
            'ok' => ($fileReport['errors'] === [] && $dbReport['errors'] === []),
            'status' => 200,
            'changeset_id' => $id,
            'files_restored' => $fileReport['restored'],
            'files_deleted' => $fileReport['deleted'],
            'db_tables_restored' => $dbReport['restored'],
            'errors' => array_merge($fileReport['errors'], $dbReport['errors']),
        ];
    }

    /* ------------------------------------------------------------------ */
    /* Internes                                                            */
    /* ------------------------------------------------------------------ */

    /**
     * @return array{restored: int, deleted: int, errors: array}
     */
    private function restoreFiles($backupDir, array $manifest)
    {
        $restored = 0;
        $deleted = 0;
        $errors = [];
        foreach ((isset($manifest['files']) ? $manifest['files'] : []) as $entry) {
            $rel = (string) (isset($entry['path']) ? $entry['path'] : '');
            $validated = self::validatePath($this->rootDir, $rel, true);
            if (!$validated['ok']) {
                $errors[] = ['path' => $rel, 'error' => 'invalid_backup_path'];
                continue;
            }
            $abs = $validated['path'];
            if (!empty($entry['existed'])) {
                $src = $backupDir . '/files/' . $validated['rel'];
                if (!is_file($src)) {
                    $errors[] = ['path' => $rel, 'error' => 'backup_copy_missing'];
                    continue;
                }
                @mkdir(dirname($abs), 0755, true);
                $tmp = $abs . '.berlioz.tmp';
                if (copy($src, $tmp) && rename($tmp, $abs)) {
                    ++$restored;
                } else {
                    @unlink($tmp);
                    $errors[] = ['path' => $rel, 'error' => 'restore_failed'];
                }
            } else {
                // Fichier créé par le changeset : on le supprime.
                if (is_file($abs)) {
                    if (@unlink($abs)) {
                        ++$deleted;
                    } else {
                        $errors[] = ['path' => $rel, 'error' => 'delete_failed'];
                    }
                }
            }
        }

        return ['restored' => $restored, 'deleted' => $deleted, 'errors' => $errors];
    }

    /**
     * Rejoue les dumps de tables du backup (une instruction par ligne).
     *
     * @return array{restored: int, errors: array}
     */
    private function restoreDb($backupDir)
    {
        $restored = 0;
        $errors = [];
        $dumps = (array) @glob($backupDir . '/db/*.sql');
        sort($dumps);
        foreach ($dumps as $dump) {
            try {
                $fh = fopen($dump, 'rb');
                if ($fh === false) {
                    throw new RuntimeException('cannot open dump');
                }
                while (($line = fgets($fh)) !== false) {
                    $statement = trim($line);
                    if ($statement === '' || strpos($statement, '--') === 0) {
                        continue;
                    }
                    $statement = rtrim($statement, ';');
                    if ($statement === '') {
                        continue;
                    }
                    Db::getInstance()->execute($statement);
                }
                fclose($fh);
                ++$restored;
            } catch (Throwable $e) {
                $errors[] = ['dump' => basename($dump), 'error' => $e->getMessage()];
            } catch (Exception $e) {
                $errors[] = ['dump' => basename($dump), 'error' => $e->getMessage()];
            }
        }

        return ['restored' => $restored, 'errors' => $errors];
    }

    /**
     * Dump complet d'une table (backup avant SQL), une instruction par ligne.
     */
    private function dumpTableToFile($table, $destination)
    {
        if (!preg_match('/^[A-Za-z0-9_]+$/', $table)) {
            throw new RuntimeException('invalid table name: ' . $table);
        }
        $db = Db::getInstance();
        $exists = $db->executeS("SHOW TABLES LIKE '" . pSQL($table) . "'");
        if (!is_array($exists) || $exists === []) {
            return; // table inexistante (ex : CREATE TABLE dans le changeset)
        }
        $fh = fopen($destination, 'wb');
        if ($fh === false) {
            throw new RuntimeException('cannot create table dump: ' . $table);
        }
        fwrite($fh, "SET FOREIGN_KEY_CHECKS=0;\n");
        fwrite($fh, 'DROP TABLE IF EXISTS `' . $table . "`;\n");
        $create = $db->executeS('SHOW CREATE TABLE `' . $table . '`');
        if (is_array($create) && isset($create[0])) {
            $stmt = isset($create[0]['Create Table']) ? $create[0]['Create Table'] : (isset($create[0]['Create View']) ? $create[0]['Create View'] : '');
            if ($stmt !== '') {
                fwrite($fh, str_replace("\n", ' ', (string) $stmt) . ";\n");
            }
        }
        $offset = 0;
        while (true) {
            $rows = $db->executeS('SELECT * FROM `' . $table . '` LIMIT ' . (int) $offset . ', ' . BerliozExporter::DB_BATCH_ROWS);
            if (!is_array($rows) || $rows === []) {
                break;
            }
            fwrite($fh, BerliozExporter::buildInsert($table, $rows));
            $offset += count($rows);
        }
        fwrite($fh, "SET FOREIGN_KEY_CHECKS=1;\n");
        fclose($fh);
    }

    /**
     * Extrait les noms de tables touchées par des instructions SQL.
     */
    public static function extractTables(array $statements)
    {
        $tables = [];
        foreach ($statements as $statement) {
            if (preg_match_all(
                '/(?:insert\s+into|replace\s+into|update|delete\s+from|truncate\s+table|truncate|alter\s+table|drop\s+table(?:\s+if\s+exists)?)\s+`?([A-Za-z0-9_]+)`?/i',
                (string) $statement,
                $matches
            )) {
                foreach ($matches[1] as $table) {
                    $tables[$table] = $table;
                }
            }
        }

        return array_values($tables);
    }

    /** Conserve les KEEP_BACKUPS derniers backups, purge le reste. */
    private function purgeOldBackups()
    {
        $dirs = [];
        foreach ((array) @glob($this->backupRoot . '/*', GLOB_ONLYDIR) as $dir) {
            $dirs[$dir] = (int) @filemtime($dir);
        }
        arsort($dirs);
        $keep = array_slice(array_keys($dirs), 0, self::KEEP_BACKUPS);
        foreach (array_keys($dirs) as $dir) {
            if (!in_array($dir, $keep, true)) {
                self::rrmdir($dir);
            }
        }
    }

    public static function sanitizeId($id)
    {
        return preg_match('/^[A-Za-z0-9_-]{1,64}$/', $id) ? $id : '';
    }

    /** Vrai si un des chemins (relatifs, normalisés) touche override/. */
    public static function touchesOverrides(array $relPaths)
    {
        foreach ($relPaths as $rel) {
            $rel = ltrim((string) $rel, '/');
            if ($rel === 'override' || strpos($rel, 'override/') === 0) {
                return true;
            }
        }
        return false;
    }

    /**
     * Régénère la carte des overrides : supprime class_index.php (PrestaShop
     * le reconstruit au prochain hit en scannant override/). Couvre les
     * emplacements PS 8 (var/cache/{prod,dev}) et legacy (cache/). Best effort.
     */
    private function regenerateClassIndex()
    {
        $root = rtrim($this->rootDir, '/');
        $candidates = [
            $root . '/var/cache/prod/class_index.php',
            $root . '/var/cache/dev/class_index.php',
            $root . '/cache/class_index.php',
        ];
        foreach ($candidates as $path) {
            if (is_file($path)) {
                @unlink($path);
            }
        }
        // PrestaShop 8 : régénération explicite si l'API est disponible.
        try {
            if (class_exists('PrestaShopAutoload')
                    && method_exists('PrestaShopAutoload', 'getInstance')) {
                $al = PrestaShopAutoload::getInstance();
                if (method_exists($al, 'generateIndex')) {
                    $al->generateIndex();
                }
            }
        } catch (Throwable $e) {
            // L'index se reconstruit au prochain hit de toute façon.
        } catch (Exception $e) {
            // L'index se reconstruit au prochain hit de toute façon.
        }
    }

    private static function clearCaches()
    {
        BerliozCompat::clearCache();
        // NOTE : on ne vide PAS le cache Symfony (Tools::clearSf2Cache) ici.
        // En PrestaShop 8, il reconstruit le conteneur EN PLEIN milieu de la
        // requête d'application, ce qui faisait planter la fin du traitement
        // (réponse HTTP 500 alors que l'application avait réussi). Le cache
        // Smarty/templates vidé ci-dessus suffit pour un correctif de code ;
        // le cache Symfony se régénère au prochain hit si nécessaire.
    }

    private static function rrmdir($dir)
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = @scandir($dir);
        if ($items === false) {
            return;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . '/' . $item;
            if (is_dir($path) && !is_link($path)) {
                self::rrmdir($path);
            } else {
                @unlink($path);
            }
        }
        @rmdir($dir);
    }
}
