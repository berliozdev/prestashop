<?php
/**
 * Berlioz Dev — réécriture des données personnelles d'un dump de base.
 *
 * Une copie de développement part sur le poste d'un développeur : les
 * données des clients de la boutique sont réécrites ICI, sur le serveur du
 * site, ligne par ligne, avant que le dump soit écrit. La base d'origine ne
 * quitte jamais le serveur.
 *
 * Quatre mécanismes :
 * - des tables vidées (structure seule) : messages, sessions, journaux ;
 * - des colonnes réécrites, reconnues par leur NOM dans toutes les tables
 *   (celles des modules tiers comprises) et, pour les noms approchants, par
 *   la FORME de la valeur (un « send_email » à 1 n'est pas une adresse) ;
 * - toute adresse e-mail réécrite où qu'elle soit, dans n'importe quelle
 *   colonne, seule ou au milieu d'un texte — sauf dans les tables de
 *   contenu et de réglages de la boutique (ses propres adresses publiques) ;
 * - une table de module tiers qui porte des adresses e-mail dans une
 *   colonne non reconnue est un fichier de clients que nous ne savons pas
 *   lire : elle part VIDE (structure seule), noms et téléphones compris.
 *   Constaté sur une vraie boutique le 2026-12-01 : 70 000 adresses dans la
 *   table d'un connecteur d'ERP, 3 600 dans celle d'un module de paiement.
 *
 * Ce qui n'est pas couvert : un nom ou un téléphone, sans adresse e-mail à
 * côté, qu'un module tiers range dans une colonne au nom sans rapport.
 *
 * La réécriture est déterministe pour un sel donné : la même adresse donne
 * la même adresse factice dans toutes les tables (les jointures tiennent),
 * et une part de dump reconstruite est identique à l'octet près.
 */

if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozScrubber
{
    /** Version des règles, portée par le manifeste du dump. */
    const VERSION = 2;

    /** Adresse e-mail, où qu'elle soit dans une valeur. */
    const EMAIL_PATTERN = '/[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*\\.[A-Za-z]{2,}/';

    /**
     * Tables (sans préfixe) du cœur dont les données personnelles sont
     * traitées colonne par colonne : jamais vidées d'office.
     */
    const KEPT_TABLES = [
        'customer', 'address', 'employee', 'orders', 'order_payment', 'order_invoice',
        'emailsubscription', 'supplier', 'manufacturer', 'store', 'contact', 'cart',
        'customer_group', 'order_detail', 'order_carrier', 'order_history',
    ];

    /** Domaine réservé (RFC 2606) : aucun e-mail ne peut y arriver. */
    const EMAIL_DOMAIN = 'exemple.invalid';

    /** Mot de passe inutilisable : aucun hachage ne lui correspond. */
    const PASSWORD = '!reecrit';

    /** Tables (sans préfixe) dont aucune ligne ne part. */
    const EMPTIED_TABLES = [
        'customer_message',
        'customer_thread',
        'message',
        'mail',
        'log',
        'customer_session',
        'employee_session',
        'connections',
        'connections_page',
        'connections_source',
        'guest',
        'pagenotfound',
        'statssearch',
    ];

    /** Colonnes réécrites quel que soit leur contenu (nom exact) : règle. */
    const EXACT_COLUMNS = [
        'email' => 'email',
        'passwd' => 'password',
        'password' => 'password',
        'lastname' => 'name',
        'firstname' => 'name',
        'address1' => 'address',
        'address2' => 'blank',
        'other' => 'blank',
        'phone' => 'phone',
        'phone_mobile' => 'phone',
        'birthday' => 'date',
        'dni' => 'blank',
        'vat_number' => 'blank',
        'siret' => 'blank',
        'ape' => 'blank',
        'website' => 'blank',
        'ip_address' => 'blank',
        'ip_registration_newsletter' => 'blank',
        'http_referer' => 'blank',
        'card_number' => 'blank',
        'card_holder' => 'blank',
        'card_expiration' => 'blank',
        'reset_password_token' => 'blank',
        'secure_key' => 'key',
        'iban' => 'blank',
        'bic' => 'blank',
    ];

    /** Raison sociale : réécrite seulement là où elle désigne un client. */
    const COMPANY_TABLES = ['customer', 'address'];

    /**
     * Sel d'un export : tiré une fois, gardé dans l'état de l'export, jamais
     * envoyé. Sans lui, une adresse factice ne dit rien de l'adresse réelle.
     */
    public static function newSalt()
    {
        return sha1(uniqid((string) mt_rand(), true) . microtime(true) . (defined('_COOKIE_KEY_') ? _COOKIE_KEY_ : ''));
    }

    /**
     * Lignes d'un lot, réécrites. Tableau vide pour une table vidée.
     *
     * @param string $table nom de la table SANS préfixe
     * @param array  $rows  lignes telles que lues en base (colonne => valeur)
     * @param string $salt  sel de l'export
     *
     * @return array
     */
    public static function rows($table, array $rows, $salt)
    {
        if (in_array($table, self::EMPTIED_TABLES, true)) {
            return [];
        }
        if ($rows === []) {
            return $rows;
        }
        $rules = self::rulesFor($table, array_keys($rows[0]));
        $everywhere = !self::isContentTable($table);
        if ($rules === [] && !$everywhere) {
            return $rows;
        }
        foreach ($rows as $i => $row) {
            foreach ($row as $column => $value) {
                if (isset($rules[$column])) {
                    $rows[$i][$column] = self::apply($rules[$column], $value, $salt);
                } elseif ($everywhere && is_string($value) && strpos($value, '@') !== false) {
                    $rows[$i][$column] = self::emailsIn($value, $salt);
                }
            }
        }

        return $rows;
    }

    /**
     * Tables de contenu et de réglages de la boutique : leurs adresses sont
     * celles de la boutique elle-même (contact, mentions légales), publiques.
     */
    public static function isContentTable($table)
    {
        return substr($table, -5) === '_lang'
            || strpos($table, 'configuration') === 0
            || strpos($table, 'cms') === 0
            || strpos($table, 'meta') === 0
            || $table === 'translation';
    }

    /**
     * Faut-il vider cette table d'office ? Oui si ce n'est ni une table
     * traitée colonne par colonne, ni une table de contenu, et que ses
     * premières lignes portent une adresse e-mail dans une colonne que les
     * règles ne reconnaissent pas : un module tiers y range des clients.
     *
     * @param string $table nom SANS préfixe
     * @param array  $rows  premier lot de la table (lignes d'origine)
     */
    public static function shouldEmpty($table, array $rows)
    {
        if ($rows === [] || in_array($table, self::EMPTIED_TABLES, true)
            || in_array($table, self::KEPT_TABLES, true) || self::isContentTable($table)) {
            return false;
        }
        $rules = self::rulesFor($table, array_keys($rows[0]));
        foreach ($rows as $row) {
            foreach ($row as $column => $value) {
                if (!isset($rules[$column]) && is_string($value) && strpos($value, '@') !== false
                    && preg_match(self::EMAIL_PATTERN, $value) === 1) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Réécrit chaque adresse e-mail d'un texte, le reste intact. */
    public static function emailsIn($value, $salt)
    {
        return preg_replace_callback(self::EMAIL_PATTERN, function ($m) use ($salt) {
            return BerliozScrubber::email($m[0], $salt);
        }, $value);
    }

    /**
     * Règle de chaque colonne à réécrire : {colonne: règle}.
     * Les règles préfixées « si_ » ne s'appliquent qu'aux valeurs qui ont la
     * forme attendue (nom de colonne seulement approchant).
     */
    public static function rulesFor($table, array $columns)
    {
        $rules = [];
        // Variable locale : isset() sur une constante de classe est refusé en PHP 5.6
        $exact = self::EXACT_COLUMNS;
        foreach ($columns as $column) {
            $name = strtolower((string) $column);
            if (isset($exact[$name])) {
                $rules[$column] = $exact[$name];
            } elseif ($name === 'company' && in_array($table, self::COMPANY_TABLES, true)) {
                $rules[$column] = 'company';
            } elseif (strpos($name, 'email') !== false || strpos($name, 'e_mail') !== false
                || $name === 'mail' || substr($name, -5) === '_mail') {
                $rules[$column] = 'si_email';
            } elseif (strpos($name, 'phone') !== false || strpos($name, 'mobile') !== false
                || $name === 'tel' || substr($name, -4) === '_tel') {
                $rules[$column] = 'si_phone';
            } elseif (strpos($name, 'passw') !== false) {
                $rules[$column] = 'password';
            }
        }

        return $rules;
    }

    /** Applique une règle à une valeur. NULL et chaîne vide restent tels quels. */
    public static function apply($rule, $value, $salt)
    {
        if ($value === null || $value === '') {
            return $value;
        }
        $value = (string) $value;
        switch ($rule) {
            case 'email':
                return self::email($value, $salt);
            case 'si_email':
                return (strpos($value, '@') !== false) ? self::email($value, $salt) : $value;
            case 'password':
                return self::PASSWORD;
            case 'name':
                return 'Client' . self::letters($value, $salt, 6);
            case 'company':
                return 'Societe ' . self::letters($value, $salt, 6);
            case 'address':
                return '1 rue ' . self::letters($value, $salt, 8);
            case 'phone':
                return '0600000000';
            case 'si_phone':
                return (preg_match_all('/\d/', $value) >= 6 && preg_match('/^[\d\s.()+\/-]+$/', $value))
                    ? '0600000000' : $value;
            case 'date':
                return (strpos($value, '0000') === 0) ? $value : '1970-01-01';
            case 'key':
                return md5($salt . '|' . $value);
            case 'blank':
            default:
                return '';
        }
    }

    /** Adresse factice stable : la même adresse réelle donne la même. */
    public static function email($value, $salt)
    {
        return 'u' . substr(sha1($salt . '|' . strtolower(trim($value))), 0, 12) . '@' . self::EMAIL_DOMAIN;
    }

    /**
     * Suite de lettres dérivée de la valeur. Des lettres seulement :
     * PrestaShop refuse les chiffres dans un nom (Validate::isName), et un
     * client réécrit doit rester modifiable dans le back-office.
     */
    public static function letters($value, $salt, $length)
    {
        $hex = sha1($salt . '|' . $value);
        $out = '';
        for ($i = 0; $i < $length; ++$i) {
            $out .= chr(97 + hexdec($hex[$i]));
        }

        return $out;
    }
}
