<?php
/**
 * Copie de développement : données personnelles réécrites sur le serveur
 * avant d'entrer dans le dump. Exécution : php tests/test_scrubber.php
 */
define('_PS_VERSION_', '8.2.8');
define('_DB_PREFIX_', 'ps_');
$root = sys_get_temp_dir() . '/berlioz_scrub_' . bin2hex(random_bytes(4));
mkdir($root . '/var/berliozdev/tmp', 0755, true);
define('_PS_ROOT_DIR_', $root);

/** Base factice : tables en mémoire, lues par lots comme le fait l'exporteur. */
class Db
{
    public static $tables = [];
    private static $instance;

    public static function getInstance()
    {
        return self::$instance ?: (self::$instance = new self());
    }

    public function executeS($sql)
    {
        if (preg_match('/^SHOW CREATE TABLE `([^`]+)`/', $sql, $m)) {
            return [['Table' => $m[1], 'Create Table' => 'CREATE TABLE `' . $m[1] . '` (x int)']];
        }
        if (preg_match('/^SELECT \* FROM `([^`]+)` WHERE `([^`]+)` > (-?\d+) ORDER BY `[^`]+` ASC LIMIT (\d+)$/', $sql, $m)) {
            $rows = array_values(array_filter(self::$tables[$m[1]], function ($r) use ($m) {
                return $r[$m[2]] > (int) $m[3];
            }));

            return array_slice($rows, 0, (int) $m[4]);
        }
        if (preg_match('/^SELECT \* FROM `([^`]+)` ORDER BY `[^`]+` ASC LIMIT (\d+)$/', $sql, $m)) {
            return array_slice(self::$tables[$m[1]], 0, (int) $m[2]);
        }
        throw new RuntimeException('requête inattendue : ' . $sql);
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

$salt = 'sel-de-test';

/* --- Règles ------------------------------------------------------------- */
$customer = [
    'id_customer' => 12, 'email' => 'Marie.Durand@gmail.com', 'passwd' => '$2y$10$abcdefghijklmnopqrstuv',
    'lastname' => 'Durand', 'firstname' => 'Marie', 'birthday' => '1984-03-12', 'company' => 'Durand SARL',
    'siret' => '12345678900011', 'secure_key' => 'a1b2c3', 'newsletter' => 1, 'id_lang' => 1,
    'ip_registration_newsletter' => '82.64.1.2', 'note' => null, 'website' => 'https://durand.fr',
];
$out = BerliozScrubber::rows('customer', [$customer], $salt)[0];
check('e-mail réécrit vers un domaine réservé',
    preg_match('/^u[0-9a-f]{12}@exemple\.invalid$/', $out['email']) === 1, $out['email']);
check('mot de passe inutilisable', $out['passwd'] === BerliozScrubber::PASSWORD);
check('nom et prénom en lettres seulement (Validate::isName)',
    preg_match('/^Client[a-p]{6}$/', $out['lastname']) === 1 && preg_match('/^Client[a-p]{6}$/', $out['firstname']) === 1,
    $out['lastname'] . ' / ' . $out['firstname']);
check('date de naissance, société, SIRET, IP, site', $out['birthday'] === '1970-01-01'
    && strpos($out['company'], 'Societe ') === 0 && $out['siret'] === ''
    && $out['ip_registration_newsletter'] === '' && $out['website'] === '');
check('identifiants et réglages intacts', $out['id_customer'] === 12 && $out['newsletter'] === 1 && $out['id_lang'] === 1);
check('NULL reste NULL', $out['note'] === null);
$dump = json_encode($out);
check('aucune valeur d\'origine ne subsiste', strpos($dump, 'Durand') === false && strpos($dump, 'gmail') === false
    && strpos($dump, '1984') === false && strpos($dump, '82.64') === false && strpos($dump, 'abcdefgh') === false);

$address = ['id_address' => 3, 'id_customer' => 12, 'lastname' => 'Durand', 'firstname' => 'Marie',
    'address1' => '12 rue des Lilas', 'address2' => 'Bât. B', 'postcode' => '69003', 'city' => 'Lyon',
    'phone' => '04 78 00 00 00', 'phone_mobile' => '', 'other' => 'Code 1234', 'dni' => 'X123', 'vat_number' => 'FR12'];
$a = BerliozScrubber::rows('address', [$address], $salt)[0];
check('adresse réécrite, code postal et ville gardés', strpos($a['address1'], '1 rue ') === 0 && $a['address2'] === ''
    && $a['other'] === '' && $a['postcode'] === '69003' && $a['city'] === 'Lyon');
check('téléphone réécrit, téléphone vide laissé vide', $a['phone'] === '0600000000' && $a['phone_mobile'] === '');
check('même nom, même nom factice dans toutes les tables', $a['lastname'] === $out['lastname']);

$sub = BerliozScrubber::rows('emailsubscription', [['id' => 1, 'email' => 'marie.durand@GMAIL.com ']], $salt)[0];
check('même adresse (casse et espaces près), même adresse factice', $sub['email'] === $out['email']);
check('un autre sel donne une autre adresse', BerliozScrubber::email('marie.durand@gmail.com', 'autre') !== $out['email']);

$order = BerliozScrubber::rows('orders', [['id_order' => 5, 'secure_key' => 'a1b2c3', 'reference' => 'ABCDEF', 'total_paid' => '42.00']], $salt)[0];
check('clé de sécurité réécrite de la même façon côté client et commande',
    $order['secure_key'] === $out['secure_key'] && $order['secure_key'] !== 'a1b2c3' && strlen($order['secure_key']) === 32);
check('commande intacte par ailleurs', $order['reference'] === 'ABCDEF' && $order['total_paid'] === '42.00');

$pay = BerliozScrubber::rows('order_payment', [['id_order_payment' => 1, 'card_number' => '4970********1234', 'card_holder' => 'M DURAND', 'amount' => '42.00']], $salt)[0];
check('carte effacée, montant gardé', $pay['card_number'] === '' && $pay['card_holder'] === '' && $pay['amount'] === '42.00');

/* Colonnes au nom approchant (modules tiers) : la forme de la valeur décide */
$third = BerliozScrubber::rows('monmodule_contact', [[
    'id' => 1, 'customer_email' => 'paul@exemple.fr', 'send_email' => '1', 'email_template' => 'order_conf',
    'telephone' => '+33 6 12 34 56 78', 'show_phone' => '0', 'user_password' => 'secret', 'company' => 'ACME']], $salt)[0];
check('module tiers : adresse et téléphone reconnus à leur forme',
    substr($third['customer_email'], -16) === '@exemple.invalid' && $third['telephone'] === '0600000000');
check('module tiers : drapeaux et gabarits intacts',
    $third['send_email'] === '1' && $third['email_template'] === 'order_conf' && $third['show_phone'] === '0');
check('module tiers : mot de passe réécrit, raison sociale hors client intacte',
    $third['user_password'] === BerliozScrubber::PASSWORD && $third['company'] === 'ACME');

check('tables vidées', BerliozScrubber::rows('customer_thread', [['id' => 1, 'email' => 'a@b.fr']], $salt) === []
    && BerliozScrubber::rows('employee_session', [['id' => 1, 'token' => 'x']], $salt) === []);
$product = [['id_product' => 1, 'reference' => 'REF', 'price' => '9.90']];
check('table sans donnée personnelle rendue telle quelle', BerliozScrubber::rows('product', $product, $salt) === $product);

/* --- Adresses hors des colonnes reconnues (boutique réelle, 2026-12-01) --- */
$stray = BerliozScrubber::rows('address', [['id_address' => 9, 'alias' => 'paul.martin@orange.fr', 'city' => 'Lyon',
    'address1' => '3 rue X', 'lastname' => 'Martin']], $salt)[0];
check('adresse e-mail saisie dans un champ inattendu : réécrite',
    preg_match('/^u[0-9a-f]{12}@exemple\.invalid$/', $stray['alias']) === 1 && $stray['city'] === 'Lyon', $stray['alias']);
$note = BerliozScrubber::rows('orders', [['id_order' => 1, 'note' => 'Rappeler jean@free.fr ou JEAN@free.fr avant jeudi.']], $salt)[0];
check('adresse au milieu d\'un texte : réécrite, le texte reste',
    strpos($note['note'], 'free.fr') === false && strpos($note['note'], 'Rappeler u') === 0
    && substr($note['note'], -13) === ' avant jeudi.' && substr_count($note['note'], '@exemple.invalid') === 2, $note['note']);
check('la même adresse donne la même adresse factice, où qu\'elle soit',
    strpos($note['note'], BerliozScrubber::email('jean@free.fr', $salt)) !== false);
$content = [['id_cms' => 1, 'content' => 'Écrivez-nous : contact@ma-boutique.fr']];
check('contenu et réglages de la boutique : ses adresses publiques restent',
    BerliozScrubber::rows('cms_lang', $content, $salt) === $content
    && BerliozScrubber::rows('configuration', [['name' => 'PS_SHOP_EMAIL', 'value' => 'contact@ma-boutique.fr']], $salt)[0]['value'] === 'contact@ma-boutique.fr');

$erp = [['id' => 1, 'code' => 'C001', 'raison' => 'Durand SARL', 'contact' => 'marie@durand.fr', 'tel_fixe' => '0478000000']];
check('table d\'un module tiers avec des adresses hors colonnes reconnues : à vider',
    BerliozScrubber::shouldEmpty('mod_erp_client', $erp) === true);
check('table tierce dont l\'adresse est dans une colonne reconnue : gardée, réécrite',
    BerliozScrubber::shouldEmpty('monmodule_contact', [['id' => 1, 'customer_email' => 'paul@exemple.fr', 'label' => 'x']]) === false);
check('table tierce sans adresse : gardée', BerliozScrubber::shouldEmpty('mod_stock', [['id' => 1, 'ref' => 'A@1', 'qty' => '3']]) === false);
check('tables du cœur traitées par colonne et tables de contenu : jamais vidées d\'office',
    BerliozScrubber::shouldEmpty('address', [['alias' => 'a@b.fr']]) === false
    && BerliozScrubber::shouldEmpty('cms_lang', $content) === false
    && BerliozScrubber::shouldEmpty('configuration', [['value' => 'a@b.fr']]) === false);

/* --- Dans le dump -------------------------------------------------------- */
$customers = [];
for ($i = 1; $i <= 1300; ++$i) {
    $customers[] = ['id_customer' => $i, 'email' => "client{$i}@boutique-reelle.fr", 'lastname' => 'Nom' . $i, 'passwd' => 'hash' . $i];
}
Db::$tables = [
    'ps_customer' => $customers,
    'ps_customer_thread' => [['id_customer_thread' => 1, 'email' => 'plainte@boutique-reelle.fr', 'token' => 't']],
    'ps_product' => [['id_product' => 1, 'reference' => 'REF-REELLE']],
    'ps_mod_erp_client' => [
        ['id' => 1, 'raison' => 'Durand SARL', 'contact' => 'marie@durand-reel.fr', 'tel_fixe' => '0478000000'],
        ['id' => 2, 'raison' => 'Martin SA', 'contact' => 'paul@martin-reel.fr', 'tel_fixe' => '0472000000'],
    ],
];
function dump_tables($exp, $root, $name, $scrub)
{
    $state = [
        'snapshot_id' => '77',
        'scrub' => $scrub,
        'tables' => [
            ['name' => 'ps_customer', 'pk' => 'id_customer', 'pk_type' => 'int', 'batch' => null, 'rows' => null],
            ['name' => 'ps_customer_thread', 'pk' => 'id_customer_thread', 'pk_type' => 'int', 'batch' => null, 'rows' => null],
            ['name' => 'ps_product', 'pk' => 'id_product', 'pk_type' => 'int', 'batch' => null, 'rows' => null],
            ['name' => 'ps_mod_erp_client', 'pk' => 'id', 'pk_type' => 'int', 'batch' => null, 'rows' => null],
        ],
    ];
    $write = new ReflectionMethod('BerliozExporter', 'writeDbMember');
    $write->setAccessible(true);
    $file = $root . '/' . $name;
    $fh = fopen($file, 'c+b');
    $pos = ['ti' => 0, 'cursor' => null, 'h' => false];
    $rows = [];
    $guard = 0;
    do {
        $res = $write->invokeArgs($exp, [$fh, &$state, $pos, null, INF, $guard === 0, 0, 0]);
        foreach ($res['rows'] as $ti => $n) {
            $rows[$ti] = (isset($rows[$ti]) ? $rows[$ti] : 0) + $n;
        }
        $pos = $res['pos'];
    } while (!$res['complete'] && ++$guard < 1000);
    fclose($fh);

    // Fichier multi-membres gzip
    return [implode('', gzfile($file)), $rows, hash_file('sha256', $file)];
}
$exp = new BerliozExporter($root, $root . '/var/berliozdev');
$exp->dbPartMaxUncompressed = 20000; // plusieurs membres : reprises au milieu de la table
$scrub = ['version' => BerliozScrubber::VERSION, 'salt' => $salt];
list($sql, $rows, $shaA) = dump_tables($exp, $root, 'a.gz', $scrub);
check('dump réécrit : aucune adresse ni nom d\'origine',
    strpos($sql, 'boutique-reelle.fr') === false && strpos($sql, "'Nom1'") === false && strpos($sql, 'hash1') === false);
check('dump réécrit : toutes les lignes clients y sont', substr_count($sql, '@exemple.invalid') === 1300, substr_count($sql, '@exemple.invalid') . ' adresses');
check('pagination sur les lignes d\'origine : 1300 clients lus', $rows[0] === 1300);
check('table vidée : structure présente, aucune ligne',
    strpos($sql, 'CREATE TABLE `ps_customer_thread`') !== false && strpos($sql, 'INSERT INTO `ps_customer_thread`') === false);
check('table sans donnée personnelle : intacte', strpos($sql, 'REF-REELLE') !== false);
check('table d\'un module tiers : partie vide, ni adresse, ni raison sociale, ni téléphone',
    strpos($sql, 'CREATE TABLE `ps_mod_erp_client`') !== false && strpos($sql, 'INSERT INTO `ps_mod_erp_client`') === false
    && strpos($sql, 'durand-reel') === false && strpos($sql, 'Durand SARL') === false && strpos($sql, '0478000000') === false);
list(, , $shaB) = dump_tables($exp, $root, 'b.gz', $scrub);
check('reconstruction identique à l\'octet près (même sel)', $shaA === $shaB);
list($plain) = dump_tables($exp, $root, 'c.gz', null);
check('sans réécriture : la table du module tiers part entière', strpos($plain, 'marie@durand-reel.fr') !== false);
check('sans réécriture : dump d\'origine inchangé', strpos($plain, 'client1@boutique-reelle.fr') !== false
    && strpos($plain, 'INSERT INTO `ps_customer_thread`') !== false);

/* --- Choix figé dans l'état de l'export ----------------------------------- */
$load = new ReflectionMethod('BerliozExporter', 'loadState');
$load->setAccessible(true);
$fresh = $load->invoke($exp, $root . '/absent.json', '88', 'db', true);
check('état neuf d\'une copie de développement : sel tiré',
    is_array($fresh['scrub']) && strlen($fresh['scrub']['salt']) === 40 && $fresh['scrub']['version'] === BerliozScrubber::VERSION);
$ordinary = $load->invoke($exp, $root . '/absent.json', '88', 'db', false);
check('état neuf d\'une sauvegarde : pas de réécriture', $ordinary['scrub'] === null);

mkdir($root . '/var/berliozdev/exports', 0755, true);
file_put_contents($root . '/var/berliozdev/exports/91_db.json', json_encode(array_merge($ordinary, ['snapshot_id' => '91'])));
$refused = $exp->step(['export_kind' => 'db', 'snapshot_id' => '91', 'scrub' => true]);
check('une sauvegarde commencée ne devient pas une copie réécrite (et inversement)',
    isset($refused['error']) && $refused['error'] === 'scrub_mismatch' && $refused['status'] === 409);
file_put_contents($root . '/var/berliozdev/exports/92_db.json', json_encode(array_merge($fresh, ['snapshot_id' => '92'])));
$refused = $exp->step(['export_kind' => 'db', 'snapshot_id' => '92']);
check('une copie réécrite ne repart pas sans réécriture', isset($refused['error']) && $refused['error'] === 'scrub_mismatch');

echo $failures === 0 ? "\nTOUT EST OK\n" : "\n{$failures} ÉCHEC(S)\n";
exit($failures === 0 ? 0 : 1);
