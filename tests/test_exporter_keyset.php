<?php
/**
 * Pagination du dump de base : keyset sur clé entière ET texte (char/varchar),
 * repli offset pour les clés composites. Exécution : php tests/test_exporter_keyset.php
 */
define('_PS_VERSION_', '8.2.8');
define('_DB_PREFIX_', 'ps_');
$root = sys_get_temp_dir() . '/berlioz_keyset_' . bin2hex(random_bytes(4));
mkdir($root . '/var/berliozdev/tmp', 0755, true);
define('_PS_ROOT_DIR_', $root);

/** Base factice : tables en mémoire, interprète les requêtes de l'exporteur. */
class Db
{
    public static $tables = [];
    public static $queries = [];
    private static $instance;

    public static function getInstance()
    {
        return self::$instance ?: (self::$instance = new self());
    }

    public function executeS($sql)
    {
        self::$queries[] = $sql;
        if (preg_match('/^SHOW CREATE TABLE `([^`]+)`/', $sql, $m)) {
            return [['Table' => $m[1], 'Create Table' => 'CREATE TABLE `' . $m[1] . '` (x int)']];
        }
        if (!preg_match('/^SELECT \* FROM `([^`]+)`(.*)$/', $sql, $m)) {
            throw new RuntimeException('requête inattendue : ' . $sql);
        }
        $t = self::$tables[$m[1]];
        $rows = $t['rows'];
        $rest = $m[2];
        if (preg_match("/^ WHERE `([^`]+)` > (?:'((?:[^'\\\\]|\\\\.)*)'|(-?\\d+)) ORDER BY `[^`]+` ASC LIMIT (\\d+)$/", $rest, $k)) {
            $col = $k[1];
            $bound = ($k[2] !== '') ? stripslashes($k[2]) : (int) $k[3];
            $rows = array_values(array_filter($rows, function ($r) use ($col, $bound) {
                return is_int($bound) ? $r[$col] > $bound : strcmp((string) $r[$col], $bound) > 0;
            }));
            return array_slice(self::sorted($rows, $col), 0, (int) $k[4]);
        }
        if (preg_match('/^ ORDER BY `([^`]+)` ASC LIMIT (\d+)$/', $rest, $k)) {
            return array_slice(self::sorted($rows, $k[1]), 0, (int) $k[2]);
        }
        if (preg_match('/^ LIMIT (\d+), (\d+)$/', $rest, $k)) {
            return array_slice($rows, (int) $k[1], (int) $k[2]);
        }
        throw new RuntimeException('requête inattendue : ' . $sql);
    }

    private static function sorted(array $rows, $col)
    {
        usort($rows, function ($a, $b) use ($col) {
            return is_int($a[$col]) ? $a[$col] - $b[$col] : strcmp((string) $a[$col], (string) $b[$col]);
        });

        return $rows;
    }
}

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

/* Jeu de données : cache à clé texte (dont '' et des apostrophes), table à
 * clé entière, table à clé composite. */
$cache = [];
for ($i = 0; $i < 6000; ++$i) {
    $cache[] = ['hash' => md5('k' . $i), 'data' => str_repeat('x', 2000)];
}
$cache[] = ['hash' => '', 'data' => 'vide'];
$cache[] = ['hash' => "o'brien\\z", 'data' => 'échappement'];
shuffle($cache);
$ints = [];
for ($i = 1; $i <= 700; ++$i) {
    $ints[] = ['id' => $i * 3, 'v' => 'r' . $i];
}
$comp = [];
for ($i = 0; $i < 450; ++$i) {
    $comp[] = ['a' => intdiv($i, 10), 'b' => $i % 10];
}
Db::$tables = [
    'ps_layered_filter_block' => ['rows' => $cache],
    'ps_orders' => ['rows' => $ints],
    'ps_product_tag' => ['rows' => $comp],
];

check('keysetType int', BerliozExporter::keysetType('BIGINT') === 'int');
check('keysetType char/varchar', BerliozExporter::keysetType('char') === 'str' && BerliozExporter::keysetType('varchar') === 'str');
check('keysetType autre -> offset', BerliozExporter::keysetType('blob') === null && BerliozExporter::keysetType('datetime') === null);
check('batchQuery échappe le curseur texte',
    BerliozExporter::batchQuery('t', 'hash', 'str', "a'b", 10) === "SELECT * FROM `t` WHERE `hash` > 'a\\'b' ORDER BY `hash` ASC LIMIT 10");

$state = [
    'snapshot_id' => '99',
    'tables' => [
        ['name' => 'ps_layered_filter_block', 'pk' => 'hash', 'pk_type' => 'str', 'batch' => null, 'rows' => null],
        // État antérieur à la clé texte : pas de pk_type (= entière)
        ['name' => 'ps_orders', 'pk' => 'id', 'batch' => null, 'rows' => null],
        ['name' => 'ps_product_tag', 'pk' => null, 'pk_type' => null, 'batch' => null, 'rows' => null],
    ],
];

$exp = new BerliozExporter($root, $root . '/var/berliozdev');
$exp->dbPartMaxUncompressed = 60000; // force de nombreux membres (reprises)
$write = new ReflectionMethod('BerliozExporter', 'writeDbMember');
$write->setAccessible(true);

// Accumulation par membres successifs, en journalisant les positions
$fileA = $root . '/a.gz';
$fh = fopen($fileA, 'c+b');
$pos = ['ti' => 0, 'cursor' => null, 'h' => false];
$ends = [];
$rowsByTable = [];
$guard = 0;
do {
    $res = $write->invokeArgs($exp, [$fh, &$state, $pos, null, INF, $ends === [], 0, 0]);
    foreach ($res['rows'] as $ti => $n) {
        $rowsByTable[$ti] = (isset($rowsByTable[$ti]) ? $rowsByTable[$ti] : 0) + $n;
    }
    $ends[] = ['start' => $pos, 'end' => $res['pos']];
    $pos = $res['pos'];
} while (!$res['complete'] && ++$guard < 1000);
fclose($fh);

check('export terminé', $res['complete']);
$cacheResumes = array_filter($ends, function ($m) { return (int) $m['start']['ti'] === 0 && is_string($m['start']['cursor']); });
check('reprises au milieu du cache sur curseur texte', count($cacheResumes) >= 3, count($cacheResumes) . ' reprises');
check('cache texte : toutes les lignes une seule fois', $rowsByTable[0] === count($cache), $rowsByTable[0] . ' / ' . count($cache));
check('clé entière : toutes les lignes', $rowsByTable[1] === count($ints));
check('clé composite : toutes les lignes', $rowsByTable[2] === count($comp));

$cacheQueries = array_filter(Db::$queries, function ($q) { return strpos($q, 'FROM `ps_layered_filter_block`') !== false; });
$offsetOnCache = array_filter($cacheQueries, function ($q) { return preg_match('/LIMIT \d+, \d+$/', $q); });
check('cache texte paginé en keyset (aucun offset)', $offsetOnCache === [], count($offsetOnCache) . ' requêtes offset');
$compOffset = array_filter(Db::$queries, function ($q) { return strpos($q, 'FROM `ps_product_tag` LIMIT') !== false; });
check('clé composite : repli offset conservé', count($compOffset) > 0);

$sql = implode('', gzfile($fileA)); // fichier multi-membres gzip
check('dump contient les clés spéciales', strpos($sql, "'o\\'brien\\\\z'") !== false && strpos($sql, "('','vide')") !== false);

// Rejeu exact membre par membre (reconstruction d'un tmp perdu) : même octets
$fileB = $root . '/b.gz';
$fh = fopen($fileB, 'c+b');
foreach ($ends as $i => $m) {
    $write->invokeArgs($exp, [$fh, &$state, $m['start'], $m['end'], INF, $i === 0, 0, 0]);
}
fclose($fh);
check('rejeu déterministe (curseur texte)', hash_file('sha256', $fileA) === hash_file('sha256', $fileB));

// L'état sérialisé conserve le type du curseur (texte) pour le rejeu
$json = json_decode(json_encode($ends), true);
$strCursor = null;
foreach ($json as $m) {
    if ((int) $m['end']['ti'] === 0 && $m['end']['cursor'] !== null) {
        $strCursor = $m['end']['cursor'];
        break;
    }
}
check('curseur texte préservé par l\'état JSON', is_string($strCursor));

/* ------------------------------------------------------------------ */

exec('rm -rf ' . escapeshellarg($root));
echo $failures === 0 ? "\nTous les tests passent.\n" : "\n{$failures} échec(s).\n";
exit($failures === 0 ? 0 : 1);
