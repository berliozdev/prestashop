<?php
/**
 * Berlioz Dev — export de snapshots (code + base) par étapes, résistant aux
 * timeouts des hébergements mutualisés.
 *
 * Machine à états persistée en JSON dans var/berliozdev/exports/, pilotée par
 * des appels répétés `export_step {export_kind, snapshot_id, upload_urls[]}`.
 * Chaque appel travaille dans un budget de temps borné puis répond
 * {done:false, progress, next_hint} jusqu'à {done:true, manifest}.
 *
 * - Code : parcours de _PS_ROOT_DIR_ (exclusions configurables), parts ZIP
 *   (ZipArchive, choisi pour sa fiabilité sans exec() et sa gestion des
 *   chemins longs) d'environ <= 50 Mo, uploadées en PUT présigné, sha256.
 * - Base : dump SQL pur PHP (pas de mysqldump), CREATE TABLE + INSERT par
 *   lots adaptatifs, pagination par clé primaire (keyset) quand la table a une
 *   PK entière mono-colonne (repli LIMIT offset sinon), tables volumineuses
 *   inutiles exclues par défaut. Les parts .sql.gz accumulent plusieurs
 *   tables/appels (un membre gzip déterministe par appel, membres concaténés
 *   lisibles par gunzip/zlib) jusqu'à ~50 Mo compressés avant finalisation.
 *
 * Idempotence : l'état "commité" (position dans la liste / table+curseur)
 * n'avance qu'après upload réussi d'une part ; un appel en échec peut être
 * rejoué. Pour la base, la part en cours est journalisée membre par membre
 * (position de fin + taille compressée cumulée) : un tmp disparu ou tronqué
 * est reconstruit à l'identique depuis la position commitée.
 *
 * Copie de développement (`scrub` à l'ouverture de l'export) : les données
 * personnelles sont réécrites ligne par ligne avant d'entrer dans le dump
 * (BerliozScrubber), et le manifeste le dit (`scrubbed`). Le choix est figé
 * dans l'état de l'export : un appel qui le contredit est refusé.
 *
 * Stockage du client (`storage: own` + `storage_folder` à l'ouverture) : les
 * parts partent dans son bucket, par des liens signés sur ce serveur
 * (BerliozS3) ; la plateforme ne fournit aucune URL et ne voit aucune clé.
 * Figé dans l'état lui aussi.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

require_once __DIR__ . '/BerliozScrubber.php';
require_once __DIR__ . '/BerliozS3.php';

class BerliozExporter
{
    /** Budget de travail par appel (secondes). */
    const DEFAULT_BUDGET = 18;
    const MIN_BUDGET = 5;
    const MAX_BUDGET = 25;

    /** Version du format d'état persité ; un état d'une autre version est reset. */
    const STATE_VERSION = 2;

    /** Taille source max d'une part de code (50 Mo). */
    const CODE_PART_MAX_BYTES = 52428800;

    /** Taille compressée visée d'une part DB (~50 Mo) avant finalisation. */
    const DB_PART_TARGET_COMPRESSED = 52428800;

    /** Garde-fou : SQL brut max par part (borne le coût d'une reconstruction). */
    const DB_PART_MAX_UNCOMPRESSED = 536870912;

    /** Premier lot d'une table (sert aussi à mesurer la taille moyenne de ligne). */
    const DB_BATCH_ROWS = 500;

    /** Bornes du lot adaptatif (lignes) et taille SQL visée par lot (RAM bornée). */
    const DB_BATCH_MIN = 200;
    const DB_BATCH_MAX = 5000;
    const DB_BATCH_TARGET_BYTES = 2097152;

    /**
     * Plafond DUR par instruction INSERT (octets). Une instruction ne
     * dépasse JAMAIS ce seuil, quelle que soit la taille des lignes : le
     * lot est découpé en plusieurs INSERT si nécessaire. Garde-fou contre
     * « MySQL server has gone away » / OOM à l'import (une ligne géante a
     * produit un INSERT de 291 Mo sur un catalogue réel). Largement sous le
     * max_allowed_packet des serveurs.
     */
    const DB_INSERT_MAX_BYTES = 4194304;

    /** Tranche de SQL brut par membre gzencode quand deflate_init manque (PHP 5.6). */
    const GZ_FALLBACK_CHUNK = 1048576;

    /** Fin de dump, écrite dans un dernier membre gzip à la finalisation. */
    const DB_TRAILER_SQL = "\nSET FOREIGN_KEY_CHECKS=1;\n";

    /** Exclusions de code par défaut (préfixes relatifs à la racine). */
    const DEFAULT_CODE_EXCLUDES = [
        'img',
        'download',
        'var/cache',
        'var/logs',
        'var/sessions',
        'var/berliozdev',
        // PrestaShop 1.6 : caches et journaux hors de var/.
        'cache/smarty/cache',
        'cache/smarty/compile',
        'cache/cachefs',
        'cache/purifier',
        'log',
        '.git',
        'node_modules',
    ];

    /** Répertoires ignorés quel que soit leur emplacement. */
    const EXCLUDED_DIR_NAMES = ['.git', '.svn', 'node_modules'];

    /**
     * Tables exclues par défaut du dump (nom sans préfixe) : données de
     * statistiques/sessions volumineuses et reconstructibles.
     */
    const DEFAULT_DB_EXCLUDES = [
        'connections',
        'connections_page',
        'connections_source',
        'guest',
        'statssearch',
        'pagenotfound',
        'log',
        'mail',
        'smarty_cache',
        'smarty_last_flush',
        'smarty_lazy_cache',
    ];

    /** @var string */
    private $rootDir;

    /** @var string */
    private $workDir;

    /** @var float */
    private $startedAt = 0.0;

    /** @var int */
    private $budget = self::DEFAULT_BUDGET;

    /** Curseur de consommation des upload_urls fournies en liste. */
    /** @var int */
    private $urlCursor = 0;

    /** @var BerliozS3|null stockage du client (null : parts envoyées à la plateforme) */
    private $storage = null;

    /** Seuils DB surchargeables (tests standalone uniquement). */
    /** @var int */
    public $dbPartTargetCompressed = self::DB_PART_TARGET_COMPRESSED;
    /** @var int */
    public $dbPartMaxUncompressed = self::DB_PART_MAX_UNCOMPRESSED;

    public function __construct($rootDir = null, $workDir = null)
    {
        $this->rootDir = rtrim(isset($rootDir) ? $rootDir : _PS_ROOT_DIR_, '/');
        $this->workDir = rtrim(isset($workDir) ? $workDir : $this->rootDir . '/var/berliozdev', '/');
    }

    /**
     * Une étape d'export. $client (BerliozApiClient|null) sert à récupérer la
     * configuration des exclusions au démarrage de l'export. $storage
     * (BerliozS3|null) est le bucket du client, s'il en a réglé un.
     *
     * @return array réponse JSON-ready : {done, progress, next_hint, ...} ou {done:true, manifest}
     */
    public function step(array $params, $client = null, $storage = null)
    {
        $kind = (string) (isset($params['export_kind']) ? $params['export_kind'] : '');
        if (!in_array($kind, ['code', 'db'], true)) {
            return ['done' => false, 'error' => 'invalid_export_kind', 'status' => 400];
        }
        $snapshotId = self::sanitizeId((string) (isset($params['snapshot_id']) ? $params['snapshot_id'] : ''));
        if ($snapshotId === '') {
            return ['done' => false, 'error' => 'invalid_snapshot_id', 'status' => 400];
        }
        $this->budget = max(self::MIN_BUDGET, min(self::MAX_BUDGET, (int) (isset($params['budget_seconds']) ? $params['budget_seconds'] : self::DEFAULT_BUDGET)));
        $this->startedAt = microtime(true);
        $this->urlCursor = 0;
        @set_time_limit($this->budget + 90);

        $this->ensureDirs();
        $this->purgeOldStates();

        $statePath = $this->workDir . '/exports/' . $snapshotId . '_' . $kind . '.json';
        $lock = fopen($statePath . '.lock', 'c');
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            if (is_resource($lock)) {
                fclose($lock);
            }

            return ['done' => false, 'progress' => null, 'next_hint' => 'busy_retry_later'];
        }

        try {
            $scrub = ($kind === 'db') && !empty($params['scrub']);
            $folder = null;
            if ((isset($params['storage']) ? $params['storage'] : '') === 'own') {
                $folder = (string) (isset($params['storage_folder']) ? $params['storage_folder'] : '');
                $error = self::storageFolderError($folder, $snapshotId, $kind, $scrub);
                if ($error !== '') {
                    return ['done' => false, 'error' => $error, 'status' => 400];
                }
                if (!($storage instanceof BerliozS3) || !$storage->isConfigured()) {
                    return ['done' => false, 'error' => 'storage_not_configured', 'status' => 409];
                }
                $this->storage = $storage;
            }
            $state = $this->loadState($statePath, $snapshotId, $kind, $scrub, $folder);
            if ($scrub !== !empty($state['scrub'])) {
                // Jamais un dump d'origine à la place d'un dump réécrit, ni l'inverse
                return ['done' => false, 'error' => 'scrub_mismatch', 'status' => 409];
            }
            if ($folder !== (isset($state['storage']['folder']) ? $state['storage']['folder'] : null)) {
                // Un export ne change pas de destination en cours de route
                return ['done' => false, 'error' => 'storage_mismatch', 'status' => 409];
            }
            if ($state['phase'] === 'done') {
                return ['done' => true, 'manifest' => $state['manifest']];
            }
            $result = ($kind === 'code')
                ? $this->stepCode($state, $params, $statePath, $client)
                : $this->stepDb($state, $params, $statePath, $client);
            $this->saveState($statePath, $state);

            return $result;
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    /* ------------------------------------------------------------------ */
    /* Export du code                                                      */
    /* ------------------------------------------------------------------ */

    private function stepCode(array &$state, array $params, $statePath, $client)
    {
        if ($state['phase'] === 'scan') {
            $this->scanCode($state, $client);
            $this->saveState($statePath, $state);
        }

        while ($state['phase'] === 'parts' && $this->timeLeft() > 1.0) {
            // Part en attente dont le fichier local a disparu : reconstruction
            // depuis la position commitée (mêmes index de part).
            if ($state['pending'] !== null && !is_file($state['pending']['file'])) {
                $state['pending'] = null;
            }
            if ($state['pending'] === null) {
                $built = $this->buildCodePart($state);
                $this->saveState($statePath, $state);
                if (!$built) {
                    break; // plus rien à archiver -> phase passée à done
                }
            }
            $url = $this->uploadUrl($state, $params, (int) $state['pending']['index']);
            if ($url === null) {
                return $this->pendingResponse($state, 'need_upload_urls');
            }
            $upload = BerliozApiClient::uploadFile($url, $state['pending']['file']);
            if (!$upload['ok']) {
                return $this->pendingResponse($state, 'retry_upload', 'upload failed: http ' . $upload['status'] . ' ' . $upload['error']);
            }
            $this->commitCodePart($state);
            $this->saveState($statePath, $state);
        }

        if ($state['phase'] === 'done') {
            $state['manifest'] = $this->codeManifest($state);

            return ['done' => true, 'manifest' => $state['manifest']];
        }

        return $this->pendingResponse($state, 'call_again');
    }

    /**
     * Construit la liste des fichiers (une ligne "chemin\ttaille") en excluant
     * les répertoires configurés. Parcours itératif (pas de récursion).
     */
    private function scanCode(array &$state, $client)
    {
        $excludes = $this->fetchExcludes($client, 'code_excludes', self::DEFAULT_CODE_EXCLUDES);
        // Notre répertoire de travail ne doit jamais être exporté.
        if (!in_array('var/berliozdev', $excludes, true)) {
            $excludes[] = 'var/berliozdev';
        }
        $listFile = $this->workDir . '/exports/' . $state['snapshot_id'] . '_code.list';
        $fh = fopen($listFile, 'wb');
        if ($fh === false) {
            throw new RuntimeException('Impossible de creer la liste de fichiers');
        }
        $totalFiles = 0;
        $totalBytes = 0;
        $stack = [''];
        while ($stack !== []) {
            $relDir = array_pop($stack);
            $absDir = ($relDir === '') ? $this->rootDir : $this->rootDir . '/' . $relDir;
            $items = @scandir($absDir);
            if ($items === false) {
                continue;
            }
            foreach ($items as $item) {
                if ($item === '.' || $item === '..') {
                    continue;
                }
                $rel = ($relDir === '') ? $item : $relDir . '/' . $item;
                if (self::isExcluded($rel, $item, $excludes)) {
                    continue;
                }
                $abs = $absDir . '/' . $item;
                if (is_link($abs)) {
                    continue; // évite boucles et sorties de racine
                }
                if (is_dir($abs)) {
                    $stack[] = $rel;
                } elseif (is_file($abs)) {
                    $size = @filesize($abs);
                    $size = ($size === false) ? 0 : (int) $size;
                    fwrite($fh, $rel . "\t" . $size . "\n");
                    ++$totalFiles;
                    $totalBytes += $size;
                }
            }
        }
        fclose($fh);

        $state['excludes'] = $excludes;
        $state['list_file'] = $listFile;
        $state['list_size'] = (int) filesize($listFile);
        $state['list_pos'] = 0;
        $state['total_files'] = $totalFiles;
        $state['total_bytes'] = $totalBytes;
        $state['offset'] = 0;
        $state['phase'] = ($totalFiles > 0) ? 'parts' : 'done';
    }

    /**
     * Construit la prochaine part ZIP depuis la position commitée.
     * Ne modifie PAS les positions commitées : tout va dans state.pending.
     *
     * @return bool false si plus rien à archiver (phase -> done)
     */
    private function buildCodePart(array &$state)
    {
        $fh = fopen($state['list_file'], 'rb');
        if ($fh === false) {
            throw new RuntimeException('Liste de fichiers introuvable, relancer l\'export');
        }
        fseek($fh, (int) $state['list_pos']);

        $partIndex = (int) $state['part_index'];
        $partName = $state['snapshot_id'] . '_code_part' . $partIndex . '.zip';
        $partPath = $this->workDir . '/tmp/' . $partName;
        @unlink($partPath);

        $zip = new ZipArchive();
        if ($zip->open($partPath, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
            fclose($fh);
            throw new RuntimeException('Impossible de creer l\'archive ' . $partName);
        }

        $buildDeadline = $this->startedAt + max(3.0, $this->budget * 0.6);
        $bytes = 0;
        $count = 0;
        $pos = (int) $state['list_pos'];
        $firstFile = null;
        $lastFile = null;
        while (($line = fgets($fh)) !== false) {
            $line = rtrim($line, "\n");
            if ($line === '') {
                $pos = ftell($fh);
                continue;
            }
            $tab = strrpos($line, "\t");
            $rel = ($tab !== false) ? substr($line, 0, $tab) : $line;
            $size = ($tab !== false) ? (int) substr($line, $tab + 1) : 0;
            $abs = $this->rootDir . '/' . $rel;
            if (is_file($abs)) {
                $zip->addFile($abs, $rel);
                $bytes += $size;
                ++$count;
                $firstFile = isset($firstFile) ? $firstFile : $rel;
                $lastFile = $rel;
            }
            $pos = ftell($fh);
            if ($bytes >= self::CODE_PART_MAX_BYTES || microtime(true) >= $buildDeadline) {
                break;
            }
        }
        fclose($fh);

        if ($count === 0) {
            $zip->close();
            @unlink($partPath);
            $state['phase'] = 'done';
            @unlink($state['list_file']);

            return false;
        }

        $zip->close(); // compression effective ici

        $state['pending'] = [
            'index' => $partIndex,
            'name' => $partName,
            'file' => $partPath,
            'files' => $count,
            'size' => (int) filesize($partPath),
            'sha256' => hash_file('sha256', $partPath),
            'source_bytes' => $bytes,
            'first_file' => $firstFile,
            'last_file' => $lastFile,
            'next_list_pos' => $pos,
            'next_offset' => (int) $state['offset'] + $count,
        ];

        return true;
    }

    /** Commit après upload réussi : avance les positions, enregistre la part. */
    private function commitCodePart(array &$state)
    {
        $p = $state['pending'];
        $state['parts'][] = [
            'index' => $p['index'],
            'name' => $p['name'],
            'files' => $p['files'],
            'size' => $p['size'],
            'sha256' => $p['sha256'],
            'first_file' => $p['first_file'],
            'last_file' => $p['last_file'],
        ];
        $state['list_pos'] = $p['next_list_pos'];
        $state['offset'] = $p['next_offset'];
        ++$state['part_index'];
        @unlink($p['file']);
        $state['pending'] = null;
        if ($state['offset'] >= $state['total_files'] || $state['list_pos'] >= $state['list_size']) {
            $state['phase'] = 'done';
            @unlink($state['list_file']);
        }
    }

    private function codeManifest(array $state)
    {
        return [
            'export_kind' => 'code',
            'snapshot_id' => $state['snapshot_id'],
            'format' => 'zip',
            'root' => basename($this->rootDir),
            'total_files' => (int) $state['total_files'],
            'total_source_bytes' => (int) $state['total_bytes'],
            'parts' => $state['parts'],
            'excludes' => $state['excludes'],
            // Version du CODE au moment de l'export : la plateforme apparie un
            // snapshot code et un snapshot db de MÊME version (fidélité preprod).
            'ps_version' => _PS_VERSION_,
            'generated_at' => date('c'),
        ] + $this->storageManifest($state);
    }

    /* ------------------------------------------------------------------ */
    /* Export de la base                                                   */
    /* ------------------------------------------------------------------ */

    private function stepDb(array &$state, array $params, $statePath, $client)
    {
        if ($state['phase'] === 'scan') {
            $this->scanDb($state, $client);
            $this->saveState($statePath, $state);
        }

        while ($state['phase'] === 'parts' && $this->timeLeft() > 1.0) {
            if ($state['pending'] !== null) {
                // Part finalisée en attente d'upload : si le tmp a disparu ou
                // est incohérent, il est reconstruit à l'identique (membre par
                // membre) depuis la position commitée, sur plusieurs appels si
                // le budget l'impose.
                $ready = $this->syncDbPartFile($state, $state['pending'], true);
                $this->saveState($statePath, $state);
                if (!$ready || $this->timeLeft() < 3.0) {
                    break;
                }
                $url = $this->uploadUrl($state, $params, (int) $state['pending']['index']);
                if ($url === null) {
                    return $this->pendingResponse($state, 'need_upload_urls');
                }
                $upload = BerliozApiClient::uploadFile($url, $state['pending']['file']);
                if (!$upload['ok']) {
                    return $this->pendingResponse($state, 'retry_upload', 'upload failed: http ' . $upload['status'] . ' ' . $upload['error']);
                }
                $this->commitDbPart($state);
                $this->saveState($statePath, $state);
                continue;
            }
            $this->accumulateDbPart($state);
            $this->saveState($statePath, $state);
            if ($state['pending'] === null) {
                break; // budget épuisé au milieu de la part : le tmp persiste
            }
        }

        if ($state['phase'] === 'done') {
            $state['manifest'] = $this->dbManifest($state);

            return ['done' => true, 'manifest' => $state['manifest']];
        }

        return $this->pendingResponse($state, 'call_again');
    }

    private function scanDb(array &$state, $client)
    {
        $excludes = $this->fetchExcludes($client, 'db_exclude_tables', self::DEFAULT_DB_EXCLUDES);
        $rows = Db::getInstance()->executeS('SHOW TABLES');
        $estimates = [];
        try {
            $est = Db::getInstance()->executeS(
                'SELECT TABLE_NAME AS t, TABLE_ROWS AS r FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE()'
            );
            if (is_array($est)) {
                foreach ($est as $row) {
                    $estimates[(string) $row['t']] = (int) $row['r'];
                }
            }
        } catch (Throwable $e) {
            // Estimations facultatives (progression uniquement).
        } catch (Exception $e) {
            // Estimations facultatives (progression uniquement).
        }

        // Clés primaires mono-colonnes entières ou texte (char/varchar) ->
        // pagination keyset (le LIMIT offset dégénère sur les grosses tables :
        // chaque lot relit toutes les lignes sautées, cf. cache
        // layered_filter_block à clé `hash` de plusieurs Go). Repli offset
        // pour les clés composites ou d'un autre type.
        $pks = [];
        try {
            $cols = Db::getInstance()->executeS(
                "SELECT TABLE_NAME AS t, COLUMN_NAME AS c, DATA_TYPE AS d"
                . ' FROM information_schema.COLUMNS'
                . " WHERE TABLE_SCHEMA = DATABASE() AND COLUMN_KEY = 'PRI'"
            );
            if (is_array($cols)) {
                foreach ($cols as $row) {
                    $t = (string) $row['t'];
                    if (array_key_exists($t, $pks)) {
                        $pks[$t] = false; // clé composite -> repli offset
                        continue;
                    }
                    $type = self::keysetType((string) $row['d']);
                    $pks[$t] = ($type !== null) ? ['col' => (string) $row['c'], 'type' => $type] : false;
                }
            }
        } catch (Throwable $e) {
            $pks = []; // information_schema indisponible : repli offset partout
        } catch (Exception $e) {
            $pks = []; // information_schema indisponible : repli offset partout
        }

        $prefix = _DB_PREFIX_;
        $tables = [];
        foreach ((array) $rows as $row) {
            $name = (string) reset($row);
            if ($prefix !== '' && strpos($name, $prefix) !== 0) {
                continue; // ignore les tables hors installation PrestaShop
            }
            $suffix = ($prefix !== '') ? substr($name, strlen($prefix)) : $name;
            if (in_array($suffix, $excludes, true)) {
                continue;
            }
            $pkInfo = (isset($pks[$name]) && $pks[$name] !== false) ? $pks[$name] : null;
            $tables[] = [
                'name' => $name,
                'est_rows' => isset($estimates[$name]) ? $estimates[$name] : 0,
                'rows' => null,
                'pk' => ($pkInfo !== null) ? $pkInfo['col'] : null,
                // 'int' | 'str' ; absent des états antérieurs (pk alors entière)
                'pk_type' => ($pkInfo !== null) ? $pkInfo['type'] : null,
                'batch' => null, // lot adaptatif, figé après le premier lot
            ];
        }

        $state['excluded_tables'] = $excludes;
        $state['tables'] = $tables;
        $state['table_index'] = 0;
        $state['cursor'] = null;
        $state['headers_done'] = false;
        $state['part'] = null;
        $state['phase'] = ($tables !== []) ? 'parts' : 'done';
    }

    /**
     * Poursuit l'accumulation de la part .sql.gz courante : ajoute un membre
     * gzip couvrant le travail de cet appel, depuis la position atteinte
     * (dernier membre enregistré, sinon position commitée). La part est
     * finalisée (trailer + sha256 -> state.pending) quand elle atteint
     * ~50 Mo compressés, le garde-fou de SQL brut, ou la fin des tables.
     *
     * Position = {ti: index de table, cursor: dernière PK (keyset) ou offset,
     * null = début de table, h: DROP/CREATE déjà écrits}. Chaque membre est
     * journalisé avec sa position de fin et la taille compressée cumulée, ce
     * qui rend la reconstruction déterministe (cf. syncDbPartFile).
     */
    private function accumulateDbPart(array &$state)
    {
        if ($state['part'] === null) {
            $partIndex = (int) $state['part_index'];
            $partName = $state['snapshot_id'] . '_db_part' . $partIndex . '.sql.gz';
            $partPath = $this->workDir . '/tmp/' . $partName;
            @unlink($partPath);
            $state['part'] = [
                'index' => $partIndex,
                'name' => $partName,
                'file' => $partPath,
                'file_size' => 0,     // taille compressée après le dernier membre clos
                'uncompressed' => 0,  // octets SQL écrits (tous membres confondus)
                'members' => [],      // [{end: position, size: cumul compressé, trailer}]
            ];
        }
        if (!$this->syncDbPartFile($state, $state['part'], false)) {
            return; // budget épuisé pendant une reconstruction, reprise ensuite
        }
        if ($this->timeLeft() < 2.5) {
            return;
        }

        $part = &$state['part'];
        $fh = fopen($part['file'], 'c+b');
        if ($fh === false) {
            throw new RuntimeException('Impossible d\'ouvrir la part ' . $part['name']);
        }
        fseek($fh, 0, SEEK_END);

        $members = $part['members'];
        $pos = ($members !== [])
            ? $members[count($members) - 1]['end']
            : ['ti' => (int) $state['table_index'], 'cursor' => $state['cursor'], 'h' => (bool) $state['headers_done']];
        $deadline = $this->startedAt + $this->budget - 1.5;
        $res = $this->writeDbMember($fh, $state, $pos, null, $deadline, $members === [], (int) $part['index'], (int) $part['uncompressed']);

        if ($res['written'] === 0 && !$res['complete']) {
            // Budget atteint avant la moindre ligne : on retire l'en-tête gzip
            // orphelin pour rester aligné sur les membres enregistrés.
            ftruncate($fh, (int) $part['file_size']);
            fclose($fh);

            return;
        }

        $part['members'][] = ['end' => $res['pos'], 'size' => (int) ftell($fh), 'trailer' => false];
        $part['file_size'] = (int) ftell($fh);
        $part['uncompressed'] += $res['written'];
        foreach ($res['rows'] as $ti => $n) {
            $state['tables'][$ti]['rows'] = (int) (isset($state['tables'][$ti]['rows']) ? $state['tables'][$ti]['rows'] : 0) + $n;
        }

        $full = $part['file_size'] >= $this->dbPartTargetCompressed
            || $part['uncompressed'] >= $this->dbPartMaxUncompressed;
        if ($res['complete'] || $full) {
            $this->finalizeDbPart($state, $fh, $res['pos']);
        } else {
            fclose($fh);
        }
    }

    /** Clôt la part courante : membre trailer, sha256, passage en pending. */
    private function finalizeDbPart(array &$state, $fh, array $endPos)
    {
        $part = &$state['part'];
        $this->writeDbTrailerMember($fh);
        $part['members'][] = ['end' => $endPos, 'size' => (int) ftell($fh), 'trailer' => true];
        $part['file_size'] = (int) ftell($fh);
        fclose($fh);
        unset($part);

        $p = $state['part'];
        clearstatcache(true, $p['file']);
        $state['pending'] = [
            'index' => $p['index'],
            'name' => $p['name'],
            'file' => $p['file'],
            'file_size' => $p['file_size'],
            'size' => (int) filesize($p['file']),
            'sha256' => hash_file('sha256', $p['file']),
            'uncompressed_bytes' => (int) $p['uncompressed'] + strlen(self::DB_TRAILER_SQL),
            'members' => $p['members'],
            'next' => $endPos,
        ];
        $state['part'] = null;
    }

    /**
     * (Re)met le fichier tmp d'une part DB en cohérence avec ses membres
     * journalisés : tronque un membre partiel (appel interrompu avant la
     * sauvegarde d'état), rejoue les membres manquants si le tmp a disparu.
     * Le rejeu est déterministe (mêmes positions, mêmes lots, même gzip) et
     * borné par le budget : la taille du fichier fait office de point de
     * reprise (les frontières valides sont les tailles cumulées des membres).
     *
     * @param array $part state.part ou state.pending (modifié par référence)
     * @param bool $isPending recalcule size/sha256 après reconstruction
     *
     * @return bool false si le budget est épuisé avant la fin (rappeler)
     */
    private function syncDbPartFile(array &$state, array &$part, $isPending)
    {
        $file = (string) $part['file'];
        clearstatcache(true, $file);
        $fs = is_file($file) ? (int) filesize($file) : 0;
        if ($fs === (int) $part['file_size']) {
            return true;
        }

        $members = &$part['members'];
        $boundaries = [0];
        foreach ($members as $m) {
            $boundaries[] = (int) $m['size'];
        }
        $done = 0; // nb de membres intacts (plus grande frontière <= taille réelle)
        foreach ($boundaries as $i => $b) {
            if ($b <= $fs) {
                $done = $i;
            }
        }

        $fh = fopen($file, 'c+b');
        if ($fh === false) {
            throw new RuntimeException('Impossible de reconstruire la part ' . $part['name']);
        }
        ftruncate($fh, $boundaries[$done]);
        fseek($fh, 0, SEEK_END);

        $deadline = $this->startedAt + $this->budget - 1.5;
        $count = count($members);
        for ($i = $done; $i < $count; ++$i) {
            if ($i > $done && microtime(true) >= $deadline) {
                fclose($fh);

                return false; // au moins un membre rejoué par appel, reprise ensuite
            }
            if (!empty($members[$i]['trailer'])) {
                $this->writeDbTrailerMember($fh);
            } else {
                $start = ($i === 0)
                    ? ['ti' => (int) $state['table_index'], 'cursor' => $state['cursor'], 'h' => (bool) $state['headers_done']]
                    : $members[$i - 1]['end'];
                // Rejeu jusqu'à la position de fin exacte, sans limite de temps
                // intra-membre (garantit la progression même à petit budget).
                $this->writeDbMember($fh, $state, $start, $members[$i]['end'], INF, $i === 0, (int) $part['index'], 0);
            }
            if ((int) ftell($fh) !== (int) $members[$i]['size']) {
                // Données modifiées entre-temps : on réaligne la frontière.
                $members[$i]['size'] = (int) ftell($fh);
            }
        }
        $part['file_size'] = ($members !== []) ? (int) $members[$count - 1]['size'] : 0;
        fclose($fh);
        unset($members);

        if ($isPending) {
            clearstatcache(true, $file);
            $part['size'] = (int) filesize($file);
            $part['sha256'] = hash_file('sha256', $file);
        }

        return true;
    }

    /**
     * Écrit UN membre gzip de dump : depuis $start jusqu'à $until (rejeu
     * exact) ou jusqu'au budget/seuils ($until = null, accumulation).
     * Déterministe : requêtes ordonnées (keyset) ou offset croissant, premier
     * lot de chaque table = DB_BATCH_ROWS puis lot adaptatif figé, membre
     * gzip produit par deflate (sortie indépendante du découpage des écritures)
     * ou, en PHP 5.6, par tranches gzencode de taille fixe (cf. gzWrite).
     *
     * @param resource $fh fichier positionné en fin
     * @param array|null $until position de fin exacte (mode rejeu)
     *
     * @return array{pos: array, written: int, rows: array<int,int>, complete: bool}
     */
    private function writeDbMember($fh, array &$state, array $start, $until, $deadline, $withHeader, $partIndex, $partUncompressed)
    {
        $gz = self::gzOpen();
        $written = 0;
        $write = static function ($sql) use ($fh, &$gz, &$written) {
            self::gzWrite($fh, $gz, $sql, false);
            $written += strlen($sql);
        };

        $ti = (int) $start['ti'];
        $cursor = isset($start['cursor']) ? $start['cursor'] : null; // int|null (null = début de table)
        $h = (bool) $start['h'];

        if ($withHeader) {
            $write('-- Berlioz Dev snapshot ' . $state['snapshot_id'] . ' part ' . $partIndex . "\n"
                . "SET NAMES utf8mb4;\nSET FOREIGN_KEY_CHECKS=0;\nSET SQL_MODE='NO_AUTO_VALUE_ON_ZERO';\n\n");
        }

        $db = Db::getInstance();
        $n = count($state['tables']);
        $rows = [];
        $atUntil = static function () use (&$ti, &$cursor, &$h, $until) {
            return $until !== null
                && $ti === (int) $until['ti']
                && $cursor === (isset($until['cursor']) ? $until['cursor'] : null)
                && $h === (bool) $until['h'];
        };

        while ($ti < $n && !$atUntil()) {
            $table = (string) $state['tables'][$ti]['name'];
            $pk = isset($state['tables'][$ti]['pk']) ? $state['tables'][$ti]['pk'] : null;
            $pkType = isset($state['tables'][$ti]['pk_type']) ? $state['tables'][$ti]['pk_type'] : 'int';
            if (!$h) {
                $write('DROP TABLE IF EXISTS `' . $table . "`;\n");
                $create = $db->executeS('SHOW CREATE TABLE `' . $table . '`');
                if (is_array($create) && isset($create[0])) {
                    $row = $create[0];
                    $stmt = isset($row['Create Table']) ? $row['Create Table'] : (isset($row['Create View']) ? $row['Create View'] : null);
                    if ($stmt !== null) {
                        // Une seule ligne par instruction (restauration par split "\n").
                        $write(str_replace("\n", ' ', (string) $stmt) . ";\n");
                    }
                }
                $h = true;
                continue; // un membre peut se terminer juste après les entêtes
            }

            $first = ($cursor === null);
            $limit = $first ? self::DB_BATCH_ROWS : (int) (isset($state['tables'][$ti]['batch']) ? $state['tables'][$ti]['batch'] : self::DB_BATCH_ROWS);
            $batch = $db->executeS(self::batchQuery($table, $pk, $pkType, $cursor, $limit));
            if (!is_array($batch) || $batch === []) {
                ++$ti;
                $cursor = null;
                $h = false;
                continue;
            }

            // La pagination se fait sur les lignes d'origine ; seules les
            // lignes réécrites entrent dans le dump
            $out = $batch;
            if (!empty($state['scrub'])) {
                $suffix = (_DB_PREFIX_ !== '' && strpos($table, _DB_PREFIX_) === 0) ? substr($table, strlen(_DB_PREFIX_)) : $table;
                // Table d'un module tiers qui porte des adresses e-mail hors
                // des colonnes reconnues : décidé sur son premier lot et figé
                // dans l'état (déterministe en cas de reconstruction), elle
                // part vide.
                if ($first && !isset($state['tables'][$ti]['scrub_empty'])) {
                    $state['tables'][$ti]['scrub_empty'] = BerliozScrubber::shouldEmpty($suffix, $batch);
                }
                $out = !empty($state['tables'][$ti]['scrub_empty'])
                    ? []
                    : BerliozScrubber::rows($suffix, $batch, (string) $state['scrub']['salt']);
            }
            $insert = ($out === []) ? '' : self::buildInsert($table, $out);
            $write($insert);
            $batchCount = count($batch);
            $rows[$ti] = (isset($rows[$ti]) ? $rows[$ti] : 0) + $batchCount;
            if ($pk === null) {
                $cursor = (int) (isset($cursor) ? $cursor : 0) + $batchCount;
            } elseif ($pkType === 'str') {
                $cursor = (string) $batch[$batchCount - 1][$pk];
            } else {
                $cursor = (int) $batch[$batchCount - 1][$pk];
            }
            if ($first && (isset($state['tables'][$ti]['batch']) ? $state['tables'][$ti]['batch'] : null) === null) {
                // Lot adaptatif figé d'après la taille moyenne du premier lot
                // (déterministe : le premier lot l'est aussi).
                $avg = max(1, (int) floor(strlen($insert) / $batchCount));
                $state['tables'][$ti]['batch'] = max(self::DB_BATCH_MIN, min(self::DB_BATCH_MAX, (int) floor(self::DB_BATCH_TARGET_BYTES / $avg)));
            }
            if ($batchCount < $limit) {
                ++$ti; // dernier lot de la table, inutile de requêter le lot vide
                $cursor = null;
                $h = false;
            }

            if ($until === null
                && ($partUncompressed + $written >= $this->dbPartMaxUncompressed
                    || (int) ftell($fh) >= $this->dbPartTargetCompressed
                    || microtime(true) >= $deadline)) {
                break;
            }
        }

        self::gzWrite($fh, $gz, '', true);

        return [
            'pos' => ['ti' => $ti, 'cursor' => $cursor, 'h' => $h],
            'written' => $written,
            'rows' => $rows,
            'complete' => $ti >= $n,
        ];
    }

    /**
     * Type de pagination keyset d'une clé primaire mono-colonne selon son
     * DATA_TYPE : 'int', 'str' (char/varchar, comparaison selon la collation
     * de la colonne, cohérente avec ORDER BY) ou null (repli offset).
     */
    public static function keysetType($dataType)
    {
        $d = strtolower((string) $dataType);
        if (in_array($d, ['tinyint', 'smallint', 'mediumint', 'int', 'bigint'], true)) {
            return 'int';
        }
        if (in_array($d, ['char', 'varchar'], true)) {
            return 'str';
        }

        return null;
    }

    /**
     * Requête d'un lot de lignes : keyset (WHERE pk > curseur ORDER BY pk)
     * si la table a une clé exploitable, sinon LIMIT offset.
     *
     * @param string|null $pk colonne de clé primaire, null = repli offset
     * @param string $pkType 'int' | 'str'
     * @param int|string|null $cursor dernière clé lue / offset, null = début
     */
    public static function batchQuery($table, $pk, $pkType, $cursor, $limit)
    {
        $limit = (int) $limit;
        if ($pk === null) {
            return 'SELECT * FROM `' . $table . '` LIMIT ' . (int) (isset($cursor) ? $cursor : 0) . ', ' . $limit;
        }
        $where = '';
        if ($cursor !== null) {
            $bound = ($pkType === 'str') ? self::sqlValue((string) $cursor) : (string) (int) $cursor;
            $where = ' WHERE `' . $pk . '` > ' . $bound;
        }

        return 'SELECT * FROM `' . $table . '`' . $where . ' ORDER BY `' . $pk . '` ASC LIMIT ' . $limit;
    }

    /** Membre gzip final ne contenant que la fin de dump. */
    private function writeDbTrailerMember($fh)
    {
        $gz = self::gzOpen();
        self::gzWrite($fh, $gz, self::DB_TRAILER_SQL, true);
    }

    /** Compresseur gzip incrémental d'un membre (deflate_init si PHP >= 7). */
    private static function gzOpen()
    {
        if (!function_exists('deflate_init')) {
            return ['ctx' => null, 'buf' => ''];
        }
        $ctx = deflate_init(ZLIB_ENCODING_GZIP, ['level' => 6]);
        if ($ctx === false) {
            throw new RuntimeException('deflate_init indisponible');
        }

        return ['ctx' => $ctx, 'buf' => ''];
    }

    /**
     * Écrit $data dans le membre courant ($finish clôt le membre). Sans
     * deflate_init (PHP 5.6), le SQL est tamponné et écrit en membres gzencode
     * successifs de GZ_FALLBACK_CHUNK octets : découpage fixe, donc sortie
     * déterministe pour le rejeu, et lisible par gunzip/zlib (membres
     * concaténés, comme les parts).
     */
    private static function gzWrite($fh, array &$gz, $data, $finish)
    {
        if ($gz['ctx'] !== null) {
            fwrite($fh, (string) deflate_add($gz['ctx'], $data, $finish ? ZLIB_FINISH : ZLIB_NO_FLUSH));

            return;
        }
        $gz['buf'] .= $data;
        while (strlen($gz['buf']) >= self::GZ_FALLBACK_CHUNK) {
            fwrite($fh, gzencode(substr($gz['buf'], 0, self::GZ_FALLBACK_CHUNK), 6));
            $gz['buf'] = (string) substr($gz['buf'], self::GZ_FALLBACK_CHUNK);
        }
        if ($finish && $gz['buf'] !== '') {
            fwrite($fh, gzencode($gz['buf'], 6));
            $gz['buf'] = '';
        }
    }

    /** Commit après upload réussi : avance la position, enregistre la part. */
    private function commitDbPart(array &$state)
    {
        $p = $state['pending'];
        $state['parts'][] = [
            'index' => $p['index'],
            'name' => $p['name'],
            'size' => $p['size'],
            'sha256' => $p['sha256'],
            'uncompressed_bytes' => $p['uncompressed_bytes'],
        ];
        $state['table_index'] = (int) $p['next']['ti'];
        $state['cursor'] = isset($p['next']['cursor']) ? $p['next']['cursor'] : null;
        $state['headers_done'] = (bool) $p['next']['h'];
        ++$state['part_index'];
        @unlink($p['file']);
        $state['pending'] = null;
        if ($state['table_index'] >= count($state['tables'])) {
            $state['phase'] = 'done';
        }
    }

    private function dbManifest(array $state)
    {
        $tables = [];
        $emptied = [];
        foreach ($state['tables'] as $t) {
            $tables[] = ['name' => $t['name'], 'rows' => (int) (isset($t['rows']) ? $t['rows'] : 0)];
            if (!empty($t['scrub_empty'])) {
                $emptied[] = $t['name'];
            }
        }
        $shops = [];
        try {
            $shops = BerliozInventory::shops();
        } catch (Throwable $e) {
            $shops = [];
        } catch (Exception $e) {
            $shops = [];
        }

        return [
            'export_kind' => 'db',
            'snapshot_id' => $state['snapshot_id'],
            'format' => 'sql.gz',
            'db_prefix' => _DB_PREFIX_,
            'tables' => $tables,
            'excluded_tables' => $state['excluded_tables'],
            'parts' => $state['parts'],
            // Données personnelles réécrites sur ce serveur avant l'envoi
            'scrubbed' => !empty($state['scrub']),
            'scrub_version' => !empty($state['scrub']) ? (int) $state['scrub']['version'] : null,
            // Tables de modules tiers parties vides : elles portaient des
            // adresses e-mail hors des colonnes reconnues
            'scrub_emptied_tables' => $emptied,
            'storage' => $this->storageManifest($state)['storage'],
            'shops' => $shops,
            // Version STRUCTURELLE de la base (PS_VERSION_DB) : c'est elle qui
            // doit correspondre à la version du code du snapshot apparié —
            // sinon preprod incohérente (cas vu : code 8.2.0 / base 8.1.7).
            'db_version' => (string) Configuration::get('PS_VERSION_DB'),
            'ps_version' => _PS_VERSION_,
            'generated_at' => date('c'),
        ];
    }

    /**
     * Construit un INSERT multi-lignes correctement échappé.
     * Toutes les valeurs non NULL sont quotées (valide y compris pour les
     * numériques) ; échappement de type mysqldump.
     */
    public static function buildInsert($table, array $rows)
    {
        $columns = array_keys($rows[0]);
        $cols = '`' . implode('`, `', $columns) . '`';
        $prefix = 'INSERT INTO `' . $table . '` (' . $cols . ') VALUES ';
        $prefixLen = strlen($prefix);

        $out = '';
        $tuples = [];
        $curLen = 0; // longueur SQL courante de l'instruction en construction
        foreach ($rows as $row) {
            $vals = [];
            foreach ($columns as $col) {
                $vals[] = self::sqlValue($row[$col]);
            }
            $tuple = '(' . implode(',', $vals) . ')';
            $addLen = strlen($tuple) + ($tuples === [] ? 0 : 1); // +1 = virgule

            // Flush avant dépassement du plafond dur (jamais sur un tuple seul :
            // une ligne géante isolée forme sa propre instruction).
            if ($tuples !== []
                    && $prefixLen + $curLen + $addLen + 2 > self::DB_INSERT_MAX_BYTES) {
                $out .= $prefix . implode(',', $tuples) . ";\n";
                $tuples = [];
                $curLen = 0;
                $addLen = strlen($tuple);
            }
            $tuples[] = $tuple;
            $curLen += $addLen;
        }
        if ($tuples !== []) {
            $out .= $prefix . implode(',', $tuples) . ";\n";
        }

        return $out;
    }

    /**
     * Échappe une valeur pour un littéral SQL MySQL.
     *
     * @param mixed $value
     */
    public static function sqlValue($value)
    {
        if ($value === null) {
            return 'NULL';
        }
        $search = ['\\', "\0", "\n", "\r", "'", '"', "\x1a"];
        $replace = ['\\\\', '\\0', '\\n', '\\r', "\\'", '\\"', '\\Z'];

        return "'" . str_replace($search, $replace, (string) $value) . "'";
    }

    /* ------------------------------------------------------------------ */
    /* Utilitaires communs                                                 */
    /* ------------------------------------------------------------------ */

    /** Identifiants sûrs pour noms de fichiers. */
    public static function sanitizeId($id)
    {
        return preg_match('/^[A-Za-z0-9_-]{1,64}$/', $id) ? $id : '';
    }

    public static function isExcluded($rel, $basename, array $excludes)
    {
        if (in_array($basename, self::EXCLUDED_DIR_NAMES, true)) {
            return true;
        }
        foreach ($excludes as $exclude) {
            $exclude = trim((string) $exclude, '/');
            if ($exclude === '') {
                continue;
            }
            if ($rel === $exclude || strpos($rel, $exclude . '/') === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Dossier de destination dans le bucket du client : '' s'il est cohérent
     * avec l'export, sinon le code d'erreur. Le type du dossier engage : une
     * copie de développement de la base (téléchargeable) est forcément
     * réécrite, une sauvegarde ne l'est jamais.
     */
    public static function storageFolderError($folder, $snapshotId, $kind, $scrub)
    {
        if (!BerliozS3::validFolder($folder) || strpos($folder, $snapshotId . '-') !== 0) {
            return 'invalid_storage_folder';
        }
        $type = BerliozS3::folderType($folder);
        if (substr($type, strrpos($type, '_') + 1) !== $kind) {
            return 'invalid_storage_folder';
        }
        if (($type === 'dev_db') !== (bool) $scrub) {
            return 'storage_scrub_mismatch';
        }

        return '';
    }

    /** Destination portée par le manifeste : aucune clé, le bucket seulement. */
    private function storageManifest(array $state)
    {
        if (empty($state['storage'])) {
            return ['storage' => null];
        }

        return ['storage' => ['kind' => 'own', 'folder' => $state['storage']['folder']]
            + ($this->storage !== null ? $this->storage->info() : [])];
    }

    /** URL d'envoi d'une part : signée ici (bucket du client) ou fournie par la plateforme. */
    private function uploadUrl(array $state, array $params, $partIndex)
    {
        if (!empty($state['storage'])) {
            return $this->storage->uploadUrl($state['storage']['folder'], $partIndex + 1);
        }

        return $this->pickUrl($params, $partIndex);
    }

    /**
     * Choix de l'URL présignée pour une part :
     * - upload_urls objet/assoc : clé = index de part ;
     * - upload_urls liste : consommée séquentiellement dans l'appel courant.
     */
    private function pickUrl(array $params, $partIndex)
    {
        $urls = isset($params['upload_urls']) ? $params['upload_urls'] : [];
        if (!is_array($urls) || $urls === []) {
            return null;
        }
        if (array_keys($urls) === range(0, count($urls) - 1)) {
            $url = isset($urls[$this->urlCursor]) ? $urls[$this->urlCursor] : null;
            if ($url !== null) {
                ++$this->urlCursor;
            }

            return is_string($url) ? $url : null;
        }

        $url = isset($urls[$partIndex]) ? $urls[$partIndex] : (isset($urls[(string) $partIndex]) ? $urls[(string) $partIndex] : null);

        return is_string($url) ? $url : null;
    }

    private function pendingResponse(array $state, $hint, $error = '')
    {
        $resp = [
            'done' => false,
            'progress' => $this->progress($state),
            'next_hint' => $hint,
            'part_index' => (int) $state['part_index'],
        ];
        if ($error !== '') {
            $resp['error'] = $error;
        }

        return $resp;
    }

    private function progress(array $state)
    {
        $pct = 0.0;
        if ($state['kind'] === 'code' && (int) $state['total_files'] > 0) {
            $pct = 100.0 * (int) $state['offset'] / (int) $state['total_files'];
        } elseif ($state['kind'] === 'db' && count($state['tables']) > 0) {
            // Position effective : dernier membre écrit de la part en cours si
            // elle existe (la position commitée n'avance qu'à l'upload).
            $ti = (int) $state['table_index'];
            $members = isset($state['part']['members']) ? $state['part']['members'] : [];
            if ($members !== []) {
                $ti = (int) $members[count($members) - 1]['end']['ti'];
            } elseif (isset($state['pending']['next']['ti'])) {
                $ti = (int) $state['pending']['next']['ti'];
            }
            $pct = 100.0 * $ti / count($state['tables']);
        }

        return [
            'percent' => round(min(99.9, $pct), 1),
            'phase' => (string) $state['phase'],
            'parts_uploaded' => count($state['parts']),
        ];
    }

    private function fetchExcludes($client, $key, array $defaults)
    {
        if ($client instanceof BerliozApiClient) {
            try {
                $config = $client->getConnectorConfig();
                if ($config['ok'] && is_array($config['body']) && isset($config['body'][$key]) && is_array($config['body'][$key])) {
                    return array_values(array_map('strval', $config['body'][$key]));
                }
            } catch (Throwable $e) {
                // Défauts en cas d'indisponibilité de la plateforme.
            } catch (Exception $e) {
                // Défauts en cas d'indisponibilité de la plateforme.
            }
        }

        return $defaults;
    }

    private function loadState($statePath, $snapshotId, $kind, $scrub = false, $folder = null)
    {
        if (is_file($statePath)) {
            $decoded = json_decode((string) file_get_contents($statePath), true);
            if (is_array($decoded)
                && (isset($decoded['snapshot_id']) ? $decoded['snapshot_id'] : '') === $snapshotId
                && (int) (isset($decoded['state_version']) ? $decoded['state_version'] : 1) === self::STATE_VERSION) {
                return $decoded;
            }
            // État d'une version antérieure du module : reset propre, l'export
            // reprend de zéro pour ce snapshot.
        }

        return [
            'state_version' => self::STATE_VERSION,
            'snapshot_id' => $snapshotId,
            'kind' => $kind,
            'phase' => 'scan',
            'created_at' => date('c'),
            'part_index' => 0,
            'parts' => [],
            'pending' => null,
            'manifest' => null,
            // code
            'list_file' => null,
            'list_size' => 0,
            'list_pos' => 0,
            'total_files' => 0,
            'total_bytes' => 0,
            'offset' => 0,
            'excludes' => [],
            // db
            'tables' => [],
            'table_index' => 0,
            'cursor' => null,        // dernière PK (keyset) ou offset ; null = début de table
            'headers_done' => false, // DROP/CREATE de la table courante déjà écrits
            'part' => null,          // part .sql.gz en cours d'accumulation
            'excluded_tables' => [],
            // Copie de développement : sel de la réécriture (ne quitte pas le serveur)
            'scrub' => $scrub ? ['version' => BerliozScrubber::VERSION, 'salt' => BerliozScrubber::newSalt()] : null,
            // Bucket du client : dossier de destination (null : parts envoyées à la plateforme)
            'storage' => ($folder !== null) ? ['folder' => $folder] : null,
        ];
    }

    private function saveState($statePath, array $state)
    {
        file_put_contents($statePath, json_encode($state, JSON_UNESCAPED_SLASHES), LOCK_EX);
    }

    private function timeLeft()
    {
        return $this->budget - (microtime(true) - $this->startedAt);
    }

    private function ensureDirs()
    {
        foreach ([$this->workDir, $this->workDir . '/exports', $this->workDir . '/tmp'] as $dir) {
            if (!is_dir($dir)) {
                @mkdir($dir, 0755, true);
            }
        }
        $htaccess = $this->workDir . '/.htaccess';
        if (!is_file($htaccess)) {
            @file_put_contents($htaccess, "Require all denied\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
        }
        $index = $this->workDir . '/index.php';
        if (!is_file($index)) {
            @file_put_contents($index, "<?php\nheader('HTTP/1.1 404 Not Found');\nexit;\n");
        }
    }

    /** Supprime les états et fichiers temporaires de plus de 7 jours. */
    private function purgeOldStates()
    {
        $limit = time() - 7 * 86400;
        foreach ((array) @glob($this->workDir . '/exports/*') as $file) {
            if (is_file($file) && (int) @filemtime($file) < $limit) {
                @unlink($file);
            }
        }
        foreach ((array) @glob($this->workDir . '/tmp/*') as $file) {
            if (is_file($file) && (int) @filemtime($file) < $limit) {
                @unlink($file);
            }
        }
    }
}
