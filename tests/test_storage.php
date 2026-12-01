<?php
/**
 * Stockage du client : liens signés sur le serveur du site, clés jamais
 * transmises. Exécution : php tests/test_storage.php
 */
define('_PS_VERSION_', '8.2.8');
define('_DB_PREFIX_', 'ps_');
$root = sys_get_temp_dir() . '/berlioz_storage_' . bin2hex(random_bytes(4));
mkdir($root . '/var/berliozdev/exports', 0755, true);
define('_PS_ROOT_DIR_', $root);

require __DIR__ . '/../berliozdev/classes/BerliozExporter.php';

$failures = 0;
function check($name, $ok, $detail = '')
{
    global $failures;
    if ($ok) {
        echo "ok: {$name}\n";
    } else {
        ++$failures;
        echo "ÉCHEC: {$name}" . ($detail !== '' ? " — {$detail}" : '') . "\n";
    }
}

/* --- Signature : exemple publié par AWS (Signature Version 4, lien signé) -- */
$aws = new BerliozS3([
    'endpoint' => 'https://s3.amazonaws.com', 'region' => 'us-east-1', 'bucket' => 'examplebucket',
    'access_key' => 'AKIAIOSFODNN7EXAMPLE', 'secret_key' => 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
]);
$url = $aws->presign('GET', 'test.txt', 86400, gmmktime(0, 0, 0, 5, 24, 2013));
check('signature conforme à l\'exemple AWS',
    $url === 'https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256'
    . '&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request'
    . '&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host'
    . '&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404', $url);
check('la clé secrète n\'apparaît dans aucun lien', strpos($url, 'wJalrXUtnFEMI') === false);

/* --- Services compatibles : bucket dans le chemin -------------------------- */
$conf = ['endpoint' => 'https://s3.gra.io.cloud.ovh.net/', 'region' => 'gra', 'bucket' => 'agence-copies',
    'prefix' => '/boutique/', 'access_key' => 'AK', 'secret_key' => 'SK'];
$ovh = new BerliozS3($conf);
$put = $ovh->uploadUrl('412-dev_db', 3);
check('OVH : bucket dans le chemin, rangement sous le dossier choisi',
    strpos($put, 'https://s3.gra.io.cloud.ovh.net/agence-copies/boutique/berlioz/412-dev_db/part-0003?') === 0, $put);
check('région par défaut : adresse AWS déduite',
    strpos((new BerliozS3(['region' => 'eu-west-3', 'bucket' => 'mon-bucket', 'access_key' => 'a', 'secret_key' => 'b']))
        ->presign('GET', 'x', 60), 'https://mon-bucket.s3.eu-west-3.amazonaws.com/x?') === 0);
check('une méthode différente donne une autre signature',
    substr($ovh->presign('GET', 'k', 60, 1000), -64) !== substr($ovh->presign('PUT', 'k', 60, 1000), -64));

/* --- Saisie ---------------------------------------------------------------- */
check('configuration vide : valide, pas de stockage', (new BerliozS3([]))->validationError() === '' && !(new BerliozS3([]))->isConfigured());
check('configuration complète reconnue', $ovh->isConfigured());
check('clé secrète manquante refusée', (new BerliozS3(['bucket' => 'b-b', 'region' => 'gra', 'access_key' => 'a']))->validationError() !== '');
check('adresse en http refusée', (new BerliozS3(['endpoint' => 'http://s3.exemple.fr'] + $conf))->validationError() !== '');
check('adresse avec chemin refusée', (new BerliozS3(['endpoint' => 'https://s3.exemple.fr/x'] + $conf))->validationError() !== '');
$info = $ovh->info();
check('la plateforme ne reçoit que le nom du stockage', $info === ['configured' => true, 'host' => 's3.gra.io.cloud.ovh.net',
    'region' => 'gra', 'bucket' => 'agence-copies', 'prefix' => 'boutique'], json_encode($info));
check('aucune clé dans ce qui remonte', strpos(json_encode($info), 'AK') === false && strpos(json_encode($info), 'SK') === false);

/* --- Dossiers --------------------------------------------------------------- */
check('dossiers reconnus', BerliozS3::validFolder('12-dev_code') && BerliozS3::validFolder('12-own_db'));
check('dossiers refusés', !BerliozS3::validFolder('12-db') && !BerliozS3::validFolder('../12-dev_db')
    && !BerliozS3::validFolder('12-dev_db/..') && !BerliozS3::validFolder(12));
check('seules les copies de développement se téléchargent',
    BerliozS3::downloadable('12-dev_db') && BerliozS3::downloadable('12-dev_code')
    && !BerliozS3::downloadable('12-own_db') && !BerliozS3::downloadable('12-own_code'));

/* --- Action de la plateforme ------------------------------------------------ */
$calls = [];
$http = function ($method, $url, $body) use (&$calls) {
    $calls[] = [$method, $url, $body];
    static $stored = null;
    if ($method === 'PUT') {
        $stored = $body;
    }

    return ['ok' => true, 'status' => 200, 'body' => ($method === 'GET') ? (string) $stored : '', 'error' => ''];
};
$s3 = new BerliozS3($conf, $http);
check('essai : écriture, lecture, suppression', $s3->test() === ['ok' => true, 'message' => 'ok']
    && array_column($calls, 0) === ['PUT', 'GET', 'DELETE']);
$denied = new BerliozS3($conf, function () {
    return ['ok' => false, 'status' => 403, 'body' => '<Error><Code>AccessDenied</Code></Error>', 'error' => ''];
});
$t = $denied->test();
check('essai refusé : message lisible', !$t['ok'] && strpos($t['message'], 'AccessDenied') !== false, $t['message']);

$st = $s3->run(['op' => 'status']);
check('état', $st['ok'] && $st['storage']['bucket'] === 'agence-copies');
$none = (new BerliozS3([]))->run(['op' => 'urls', 'folder' => '1-dev_db', 'parts' => [1]]);
check('sans stockage : refus net', $none['error'] === 'storage_not_configured' && $none['status'] === 409);
$urls = $s3->run(['op' => 'urls', 'folder' => '412-dev_db', 'parts' => [2, 1, 2], 'ttl' => 99999]);
check('liens de téléchargement d\'une copie de développement', $urls['ok'] && count($urls['urls']) === 2
    && $urls['urls'][0]['number'] === 1 && strpos($urls['urls'][1]['url'], '/berlioz/412-dev_db/part-0002?') !== false
    && $urls['expires_in'] === BerliozS3::DOWNLOAD_TTL_MAX);
$backup = $s3->run(['op' => 'urls', 'folder' => '413-own_db', 'parts' => [1]]);
check('une sauvegarde (base d\'origine) ne se télécharge pas par la plateforme',
    !$backup['ok'] && $backup['error'] === 'not_downloadable' && $backup['status'] === 403);
check('parts invalides refusées', $s3->run(['op' => 'urls', 'folder' => '412-dev_db', 'parts' => ['1']])['error'] === 'invalid_parts'
    && $s3->run(['op' => 'urls', 'folder' => '412-dev_db', 'parts' => []])['error'] === 'invalid_parts'
    && $s3->run(['op' => 'delete', 'folder' => 'x', 'parts' => [1]])['error'] === 'invalid_folder');
$calls = [];
$del = $s3->run(['op' => 'delete', 'folder' => '413-own_db', 'parts' => [1, 2]]);
check('suppression des parts d\'un export', $del === ['ok' => true, 'deleted' => 2, 'failed' => []]
    && array_column($calls, 0) === ['DELETE', 'DELETE'] && strpos($calls[1][1], '/413-own_db/part-0002?') !== false);

/* --- Export : destination figée et cohérente -------------------------------- */
check('dossier d\'un autre export refusé', BerliozExporter::storageFolderError('13-dev_db', '12', 'db', true) === 'invalid_storage_folder');
check('dossier d\'un autre type refusé', BerliozExporter::storageFolderError('12-dev_code', '12', 'db', true) === 'invalid_storage_folder');
check('base téléchargeable sans réécriture : refusée',
    BerliozExporter::storageFolderError('12-dev_db', '12', 'db', false) === 'storage_scrub_mismatch');
check('sauvegarde réécrite : refusée', BerliozExporter::storageFolderError('12-own_db', '12', 'db', true) === 'storage_scrub_mismatch');
check('destinations cohérentes acceptées', BerliozExporter::storageFolderError('12-dev_db', '12', 'db', true) === ''
    && BerliozExporter::storageFolderError('12-own_db', '12', 'db', false) === ''
    && BerliozExporter::storageFolderError('12-own_code', '12', 'code', false) === '');

$exp = new BerliozExporter($root, $root . '/var/berliozdev');
$r = $exp->step(['export_kind' => 'db', 'snapshot_id' => '20', 'scrub' => true, 'storage' => 'own', 'storage_folder' => '20-dev_db'], null, new BerliozS3([]));
check('bucket demandé mais non réglé : l\'export ne part pas', $r['error'] === 'storage_not_configured' && $r['status'] === 409);
$r = $exp->step(['export_kind' => 'db', 'snapshot_id' => '20', 'storage' => 'own', 'storage_folder' => '20-dev_db'], null, $s3);
check('copie de la base vers le bucket sans réécriture : refusée', $r['error'] === 'storage_scrub_mismatch');

$load = new ReflectionMethod('BerliozExporter', 'loadState');
$load->setAccessible(true);
$own = $load->invoke($exp, $root . '/absent.json', '21', 'code', false, '21-own_code');
check('état neuf : dossier de destination figé', $own['storage'] === ['folder' => '21-own_code']);
file_put_contents($root . '/var/berliozdev/exports/21_code.json', json_encode($own));
$r = $exp->step(['export_kind' => 'code', 'snapshot_id' => '21']);
check('un export vers le bucket ne repart pas vers la plateforme', $r['error'] === 'storage_mismatch' && $r['status'] === 409);
$platform = $load->invoke($exp, $root . '/absent.json', '22', 'code', false);
file_put_contents($root . '/var/berliozdev/exports/22_code.json', json_encode($platform));
$r = $exp->step(['export_kind' => 'code', 'snapshot_id' => '22', 'storage' => 'own', 'storage_folder' => '22-own_code'], null, $s3);
check('un export vers la plateforme ne repart pas vers le bucket', $r['error'] === 'storage_mismatch');

$pick = new ReflectionMethod('BerliozExporter', 'uploadUrl');
$pick->setAccessible(true);
$prop = new ReflectionProperty('BerliozExporter', 'storage');
$prop->setAccessible(true);
$prop->setValue($exp, $s3);
$signed = $pick->invoke($exp, $own, ['upload_urls' => ['https://plateforme/part']], 4);
check('part envoyée par un lien signé ici, pas par celui de la plateforme',
    strpos($signed, 'https://s3.gra.io.cloud.ovh.net/agence-copies/boutique/berlioz/21-own_code/part-0005?') === 0, $signed);
check('sans bucket : lien de la plateforme', $pick->invoke($exp, $platform, ['upload_urls' => ['0' => 'https://plateforme/part']], 0) === 'https://plateforme/part');
$manifest = new ReflectionMethod('BerliozExporter', 'storageManifest');
$manifest->setAccessible(true);
$m = $manifest->invoke($exp, $own);
check('manifeste : destination sans clé', $m['storage']['kind'] === 'own' && $m['storage']['folder'] === '21-own_code'
    && $m['storage']['bucket'] === 'agence-copies' && strpos(json_encode($m), 'SK') === false);
check('manifeste d\'un export vers la plateforme : pas de destination', $manifest->invoke($exp, $platform) === ['storage' => null]);

echo $failures === 0 ? "\nTOUT EST OK\n" : "\n{$failures} ÉCHEC(S)\n";
exit($failures === 0 ? 0 : 1);
