<?php
/**
 * Berlioz Dev — worker CLI de RESTAURATION depuis un snapshot Berlioz.
 *
 * Lancé en process DÉTACHÉ par BerliozRestore::start() :
 *     php classes/berlioz_restore_worker.php <spec.json>
 *
 * Il est autonome (aucun bootstrap PrestaShop) : il lit les identifiants DB
 * dans app/config/parameters.php (config/settings.inc.php en PrestaShop 1.6)
 * et les URLs présignées S3 des parts dans le fichier spec. Il :
 *   1. télécharge et concatène les parts BASE (.sql.gz, membres gzip
 *      concaténés), les décompresse en flux et rejoue le SQL via mysqli
 *      (le dump contient DROP TABLE IF EXISTS + CREATE + INSERT +
 *      FOREIGN_KEY_CHECKS : restaurable par-dessus la base existante) ;
 *   2. si demandé, télécharge les parts CODE (.zip) et les ré-extrait sur la
 *      racine (restauration des fichiers cœur).
 *
 * L'import base est une opération DB CONTINUE (pas de longue inactivité de la
 * connexion), donc pas de « MySQL server has gone away » comme le backup
 * autoupgrade sur mutualisé. Progression et code de sortie écrits par
 * l'appelant via redirection ; ce worker journalise sur stdout/stderr.
 */
if (PHP_SAPI !== 'cli') {
    exit(2);
}

// PHP >= 8.1 met mysqli en mode EXCEPTION par défaut : on repasse en mode
// « retour de valeur » (on gère les erreurs via ->error et des codes de sortie
// explicites, cf. bz_fail).
if (function_exists('mysqli_report')) {
    mysqli_report(MYSQLI_REPORT_OFF);
}

function bz_log($msg)
{
    fwrite(STDOUT, '[restore] ' . $msg . "\n");
}

function bz_fail($msg)
{
    fwrite(STDERR, '[restore] ERREUR: ' . $msg . "\n");
    exit(1);
}

$specPath = isset($argv[1]) ? $argv[1] : '';
if ($specPath === '' || !is_file($specPath)) {
    bz_fail('spec introuvable');
}
$spec = json_decode((string) file_get_contents($specPath), true);
if (!is_array($spec)) {
    bz_fail('spec illisible');
}

$root = rtrim((string) (isset($spec['root']) ? $spec['root'] : ''), '/');
$dbUrls = array_values(isset($spec['db']) ? $spec['db'] : []);
$codeUrls = array_values(isset($spec['code']) ? $spec['code'] : []);
$workDir = (string) (isset($spec['work']) ? $spec['work'] : (sys_get_temp_dir() . '/bz_restore'));
@mkdir($workDir, 0755, true);

if ($root === '' || !is_dir($root)) {
    bz_fail('racine invalide');
}
if (!$dbUrls) {
    bz_fail('aucune part base');
}

/* --------------------------- Téléchargement ---------------------------- */

function bz_download($url, $dest)
{
    $fh = @fopen($dest, 'wb');
    if ($fh === false) {
        return 'ouverture destination impossible';
    }
    $curl = curl_init($url);
    curl_setopt_array($curl, [
        CURLOPT_FILE => $fh,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS => 5,
        CURLOPT_CONNECTTIMEOUT => 30,
        CURLOPT_TIMEOUT => 900,
        CURLOPT_FAILONERROR => true,
    ]);
    $ok = curl_exec($curl);
    $err = $ok ? null : (curl_error($curl) ?: 'échec téléchargement');
    curl_close($curl);
    @fclose($fh);
    return $err;
}

/* ------------------------ Identifiants base ---------------------------- */

// PrestaShop >= 1.7 : app/config/parameters.php ; 1.6 : config/settings.inc.php
// (constantes _DB_*_).
$paramsFile = $root . '/app/config/parameters.php';
$legacyFile = $root . '/config/settings.inc.php';
if (is_file($paramsFile)) {
    $conf = include $paramsFile;
    $d = isset($conf['parameters']) ? $conf['parameters'] : [];
} elseif (is_file($legacyFile)) {
    include $legacyFile;
    $d = [
        'database_host' => defined('_DB_SERVER_') ? _DB_SERVER_ : 'localhost',
        'database_user' => defined('_DB_USER_') ? _DB_USER_ : '',
        'database_password' => defined('_DB_PASSWD_') ? _DB_PASSWD_ : '',
        'database_name' => defined('_DB_NAME_') ? _DB_NAME_ : '',
    ];
} else {
    bz_fail('parameters.php / settings.inc.php introuvable');
}
$dbHost = (string) (isset($d['database_host']) ? $d['database_host'] : 'localhost');
$dbPort = (int) (isset($d['database_port']) ? $d['database_port'] : 0);
$dbUser = (string) (isset($d['database_user']) ? $d['database_user'] : '');
$dbPass = (string) (isset($d['database_password']) ? $d['database_password'] : '');
$dbName = (string) (isset($d['database_name']) ? $d['database_name'] : '');
if ($dbName === '' || $dbUser === '') {
    bz_fail('identifiants base incomplets');
}
// database_host peut inclure ":port" ou un socket.
$socket = null;
if (strpos($dbHost, ':') !== false) {
    list($h, $p) = explode(':', $dbHost, 2);
    $dbHost = $h;
    if (is_numeric($p)) {
        $dbPort = (int) $p;
    } else {
        $socket = $p; // socket unix
    }
}

/* ---------------------- Restauration de la BASE ------------------------ */

bz_log('téléchargement de ' . count($dbUrls) . ' part(s) base…');
$gzPath = $workDir . '/dump.sql.gz';
@unlink($gzPath);
$out = @fopen($gzPath, 'wb');
if ($out === false) {
    bz_fail('création dump.sql.gz impossible');
}
foreach ($dbUrls as $i => $url) {
    $partPath = $workDir . '/db_part_' . $i . '.gz';
    $err = bz_download($url, $partPath);
    if ($err !== null) {
        bz_fail('part base ' . $i . ' : ' . $err);
    }
    $in = @fopen($partPath, 'rb');
    if ($in === false) {
        bz_fail('lecture part base ' . $i);
    }
    stream_copy_to_stream($in, $out);
    @fclose($in);
    @unlink($partPath);
}
@fclose($out);
bz_log('parts base concaténées (' . @filesize($gzPath) . ' octets compressés)');

$mysqli = @mysqli_init();
if (!$mysqli) {
    bz_fail('mysqli_init');
}
$connected = @$mysqli->real_connect(
    $dbHost, $dbUser, $dbPass, $dbName,
    $dbPort ?: 0, $socket ?: null
);
if (!$connected) {
    bz_fail('connexion base : ' . mysqli_connect_error());
}
@$mysqli->set_charset('utf8mb4');

// Décompression en flux (gzopen gère les membres gzip concaténés) + rejeu
// instruction par instruction (une instruction se termine par une ligne finie
// par « ; », format garanti par BerliozExporter).
$gz = @gzopen($gzPath, 'rb');
if (!$gz) {
    bz_fail('ouverture dump gzip impossible');
}
// IMPORTANT : BerliozExporter écrit UNE instruction complète par LIGNE
// PHYSIQUE (les retours-ligne DANS les valeurs sont échappés). On découpe donc
// STRICTEMENT sur le vrai octet de fin de ligne, jamais sur « ; » (qui peut
// apparaître dans une valeur : CSS/HTML des descriptions). gzgets peut tronquer
// à sa taille max : on ré-assemble jusqu'au vrai "\n".
$line = '';
$count = 0;
while (!gzeof($gz)) {
    $chunk = gzgets($gz, 1048576);
    if ($chunk === false) {
        break;
    }
    $line .= $chunk;
    // Ligne physique incomplète (troncature gzgets sans "\n") -> continuer.
    if (substr($chunk, -1) !== "\n" && !gzeof($gz)) {
        continue;
    }
    $stmt = trim($line);
    $line = '';
    if ($stmt === '' || substr($stmt, 0, 2) === '--') {
        continue; // vide / commentaire
    }
    if (substr($stmt, -1) === ';') {
        $stmt = substr($stmt, 0, -1);
    }
    if ($stmt === '') {
        continue;
    }
    if (@$mysqli->query($stmt) === false) {
        gzclose($gz);
        bz_fail('SQL: ' . $mysqli->error . ' — sur: ' . substr($stmt, 0, 120));
    }
    $count++;
}
gzclose($gz);
@$mysqli->query('SET FOREIGN_KEY_CHECKS=1');
@$mysqli->close();
@unlink($gzPath);
bz_log('base restaurée (' . $count . ' instructions rejouées)');

/* --------------------- Restauration des FICHIERS ----------------------- */

if ($codeUrls) {
    bz_log('téléchargement de ' . count($codeUrls) . ' part(s) code…');
    foreach ($codeUrls as $i => $url) {
        $zipPath = $workDir . '/code_part_' . $i . '.zip';
        $err = bz_download($url, $zipPath);
        if ($err !== null) {
            bz_fail('part code ' . $i . ' : ' . $err);
        }
        $zip = new ZipArchive();
        if ($zip->open($zipPath) !== true) {
            bz_fail('ouverture zip code ' . $i);
        }
        if (!$zip->extractTo($root)) {
            $zip->close();
            bz_fail('extraction zip code ' . $i);
        }
        $zip->close();
        @unlink($zipPath);
    }
    bz_log('fichiers restaurés');
} else {
    bz_log('restauration fichiers non demandée');
}

bz_log('restauration terminée avec succès');
exit(0);
