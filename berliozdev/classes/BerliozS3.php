<?php
/**
 * Berlioz Dev — stockage du client : son propre bucket S3 (AWS, OVH,
 * Scaleway, MinIO...) pour les copies de développement et les sauvegardes.
 *
 * Les clés du bucket sont saisies dans la configuration du module et ne
 * quittent jamais ce serveur : la plateforme ne les reçoit pas. Tout ce qui
 * touche au bucket est signé ICI (AWS Signature Version 4, en paramètres
 * d'URL) :
 * - les envois des parts d'un export (BerliozExporter) ;
 * - des liens de téléchargement à durée courte, pour les seules copies de
 *   développement (la base y est réécrite) — jamais pour une sauvegarde,
 *   qui contient la base d'origine ;
 * - la suppression des parts d'un export périmé.
 *
 * Rangement : {préfixe}/berlioz/{dossier}/part-0001, part-0002...
 * Le dossier est « {id}-{type} » (ex. 412-dev_db), fourni par la plateforme
 * et contrôlé ici.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozS3
{
    const CONF_ENDPOINT = 'BERLIOZDEV_S3_ENDPOINT';
    const CONF_REGION = 'BERLIOZDEV_S3_REGION';
    const CONF_BUCKET = 'BERLIOZDEV_S3_BUCKET';
    const CONF_PREFIX = 'BERLIOZDEV_S3_PREFIX';
    const CONF_ACCESS_KEY = 'BERLIOZDEV_S3_ACCESS_KEY';
    const CONF_SECRET_KEY = 'BERLIOZDEV_S3_SECRET_KEY';

    /** Durée d'un lien d'envoi (une part se pousse en un appel). */
    const UPLOAD_TTL = 3600;
    /** Durée d'un lien de téléchargement remis à la plateforme. */
    const DOWNLOAD_TTL = 3600;
    const DOWNLOAD_TTL_MAX = 7200;
    /** Parts par appel (liens ou suppressions). */
    const MAX_PARTS = 2000;

    /** Types de dossier : copies de développement, sauvegardes. */
    const FOLDER_PATTERN = '/^[0-9]{1,12}-(dev_code|dev_db|own_code|own_db)$/';

    /** @var array{endpoint:string,region:string,bucket:string,prefix:string,access_key:string,secret_key:string} */
    private $config;

    /** @var callable|null requête HTTP remplaçable (tests) */
    private $http;

    public function __construct(array $config, $http = null)
    {
        $this->config = [
            'endpoint' => rtrim(trim((string) (isset($config['endpoint']) ? $config['endpoint'] : '')), '/'),
            'region' => trim((string) (isset($config['region']) ? $config['region'] : '')),
            'bucket' => trim((string) (isset($config['bucket']) ? $config['bucket'] : '')),
            'prefix' => trim(trim((string) (isset($config['prefix']) ? $config['prefix'] : '')), '/'),
            'access_key' => trim((string) (isset($config['access_key']) ? $config['access_key'] : '')),
            'secret_key' => trim((string) (isset($config['secret_key']) ? $config['secret_key'] : '')),
        ];
        if ($this->config['endpoint'] === '' && $this->config['region'] !== '') {
            $this->config['endpoint'] = 'https://s3.' . $this->config['region'] . '.amazonaws.com';
        }
        $this->http = $http;
    }

    /**
     * Erreur de saisie, '' si la configuration est utilisable.
     * Une configuration entièrement vide est valide : pas de stockage propre.
     */
    public function validationError()
    {
        $c = $this->config;
        if ($c['bucket'] === '' && $c['access_key'] === '' && $c['secret_key'] === '') {
            return '';
        }
        if ($c['bucket'] === '' || $c['access_key'] === '' || $c['secret_key'] === '') {
            return 'le bucket, la clé d\'accès et la clé secrète sont tous les trois nécessaires.';
        }
        if ($c['region'] === '' || !preg_match('/^[a-z0-9-]{1,40}$/', $c['region'])) {
            return 'région attendue (ex. eu-west-3, gra).';
        }
        if (!preg_match('/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/', $c['bucket'])) {
            return 'nom de bucket invalide.';
        }
        // HTTPS seulement : les liens signés valent autorisation
        if (!preg_match('#^https://[A-Za-z0-9.-]+(:[0-9]{2,5})?$#', $c['endpoint'])) {
            return 'adresse du service attendue en https, sans chemin (ex. https://s3.gra.io.cloud.ovh.net).';
        }
        if ($c['prefix'] !== '' && !preg_match('#^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$#', $c['prefix'])) {
            return 'dossier invalide (lettres, chiffres, tirets, points, séparés par /).';
        }

        return '';
    }

    public function isConfigured()
    {
        return $this->config['bucket'] !== '' && $this->config['access_key'] !== ''
            && $this->config['secret_key'] !== '' && $this->validationError() === '';
    }

    /** Ce que la plateforme a le droit de savoir du stockage : aucune clé. */
    public function info()
    {
        if (!$this->isConfigured()) {
            return ['configured' => false];
        }

        return [
            'configured' => true,
            'host' => (string) parse_url($this->config['endpoint'], PHP_URL_HOST),
            'region' => $this->config['region'],
            'bucket' => $this->config['bucket'],
            'prefix' => $this->config['prefix'],
        ];
    }

    public static function validFolder($folder)
    {
        return is_string($folder) && preg_match(self::FOLDER_PATTERN, $folder) === 1;
    }

    /** Type porté par un dossier (dev_code, dev_db, own_code, own_db). */
    public static function folderType($folder)
    {
        return self::validFolder($folder) ? substr($folder, strpos($folder, '-') + 1) : '';
    }

    /** Seules les copies de développement se téléchargent par la plateforme. */
    public static function downloadable($folder)
    {
        return in_array(self::folderType($folder), ['dev_code', 'dev_db'], true);
    }

    /** Clé d'une part (numéro à partir de 1), comme sur la plateforme. */
    public function partKey($folder, $number)
    {
        $base = ($this->config['prefix'] !== '' ? $this->config['prefix'] . '/' : '') . 'berlioz/';

        return $base . $folder . '/part-' . sprintf('%04d', (int) $number);
    }

    /**
     * Lien signé (SigV4 en paramètres d'URL) pour une clé du bucket.
     *
     * @param string   $method GET, PUT ou DELETE
     * @param int      $ttl    durée de validité en secondes
     * @param int|null $now    horodatage (tests)
     */
    public function presign($method, $key, $ttl, $now = null)
    {
        $c = $this->config;
        $now = ($now === null) ? time() : (int) $now;
        $amzDate = gmdate('Ymd\THis\Z', $now);
        $day = gmdate('Ymd', $now);
        $scope = $day . '/' . $c['region'] . '/s3/aws4_request';

        $host = (string) parse_url($c['endpoint'], PHP_URL_HOST);
        $port = parse_url($c['endpoint'], PHP_URL_PORT);
        $path = '/' . implode('/', array_map('rawurlencode', explode('/', $key)));
        if (substr($host, -14) === '.amazonaws.com') {
            // AWS : le bucket dans le nom d'hôte
            $host = $c['bucket'] . '.' . $host;
        } else {
            // Services compatibles (OVH, Scaleway, MinIO...) : le bucket dans le chemin
            $path = '/' . rawurlencode($c['bucket']) . $path;
        }
        if ($port) {
            $host .= ':' . (int) $port;
        }

        $query = [
            'X-Amz-Algorithm' => 'AWS4-HMAC-SHA256',
            'X-Amz-Credential' => $c['access_key'] . '/' . $scope,
            'X-Amz-Date' => $amzDate,
            'X-Amz-Expires' => (string) max(1, (int) $ttl),
            'X-Amz-SignedHeaders' => 'host',
        ];
        ksort($query);
        $pairs = [];
        foreach ($query as $name => $value) {
            $pairs[] = rawurlencode($name) . '=' . rawurlencode($value);
        }
        $canonicalQuery = implode('&', $pairs);

        $canonicalRequest = strtoupper($method) . "\n" . $path . "\n" . $canonicalQuery . "\n"
            . 'host:' . $host . "\n\n" . "host\n" . 'UNSIGNED-PAYLOAD';
        $toSign = "AWS4-HMAC-SHA256\n" . $amzDate . "\n" . $scope . "\n" . hash('sha256', $canonicalRequest);

        $kDate = hash_hmac('sha256', $day, 'AWS4' . $c['secret_key'], true);
        $kRegion = hash_hmac('sha256', $c['region'], $kDate, true);
        $kService = hash_hmac('sha256', 's3', $kRegion, true);
        $kSigning = hash_hmac('sha256', 'aws4_request', $kService, true);
        $signature = hash_hmac('sha256', $toSign, $kSigning);

        return 'https://' . $host . $path . '?' . $canonicalQuery . '&X-Amz-Signature=' . $signature;
    }

    /** Lien d'envoi d'une part (numéro à partir de 1). */
    public function uploadUrl($folder, $number)
    {
        return $this->presign('PUT', $this->partKey($folder, $number), self::UPLOAD_TTL);
    }

    /**
     * Essai réel : écrire, relire puis supprimer un petit objet.
     *
     * @return array{ok: bool, message: string}
     */
    public function test()
    {
        $error = $this->validationError();
        if ($error !== '') {
            return ['ok' => false, 'message' => $error];
        }
        if (!$this->isConfigured()) {
            return ['ok' => false, 'message' => 'aucun bucket configuré.'];
        }
        $key = ($this->config['prefix'] !== '' ? $this->config['prefix'] . '/' : '')
            . 'berlioz/essai-' . substr(sha1(uniqid('', true)), 0, 12) . '.txt';
        $body = 'berlioz ' . gmdate('c');
        foreach ([['PUT', 'écriture', $body], ['GET', 'lecture', null], ['DELETE', 'suppression', null]] as $step) {
            $res = $this->request($step[0], $this->presign($step[0], $key, 300), $step[2]);
            if (!$res['ok']) {
                return ['ok' => false, 'message' => $step[1] . ' refusée (HTTP ' . $res['status']
                    . ($res['error'] !== '' ? ', ' . $res['error'] : '') . self::s3Code($res['body']) . ').'];
            }
            if ($step[0] === 'GET' && $res['body'] !== $body) {
                return ['ok' => false, 'message' => 'le contenu relu ne correspond pas à celui écrit.'];
            }
        }

        return ['ok' => true, 'message' => 'ok'];
    }

    /**
     * Point d'entrée de la plateforme (action `storage`).
     * - op=status : état du stockage, sans clé (test=true : essai réel) ;
     * - op=urls   : liens de téléchargement des parts d'une copie de
     *               développement ;
     * - op=delete : suppression des parts d'un export.
     */
    public function run(array $payload)
    {
        $op = (string) (isset($payload['op']) ? $payload['op'] : 'status');
        if ($op === 'status') {
            $out = ['ok' => true, 'storage' => $this->info()];
            if (!empty($payload['test']) && $this->isConfigured()) {
                $out['test'] = $this->test();
            }

            return $out;
        }
        if (!$this->isConfigured()) {
            return ['ok' => false, 'error' => 'storage_not_configured', 'status' => 409];
        }
        $folder = isset($payload['folder']) ? $payload['folder'] : '';
        if (!self::validFolder($folder)) {
            return ['ok' => false, 'error' => 'invalid_folder', 'status' => 400];
        }
        $parts = self::partNumbers(isset($payload['parts']) ? $payload['parts'] : null);
        if ($parts === null) {
            return ['ok' => false, 'error' => 'invalid_parts', 'status' => 400];
        }

        if ($op === 'urls') {
            if (!self::downloadable($folder)) {
                // Une sauvegarde contient la base d'origine : elle ne sort
                // du bucket que par son propriétaire
                return ['ok' => false, 'error' => 'not_downloadable', 'status' => 403];
            }
            $ttl = max(60, min(self::DOWNLOAD_TTL_MAX, (int) (isset($payload['ttl']) ? $payload['ttl'] : self::DOWNLOAD_TTL)));
            $urls = [];
            foreach ($parts as $number) {
                $urls[] = ['number' => $number, 'url' => $this->presign('GET', $this->partKey($folder, $number), $ttl)];
            }

            return ['ok' => true, 'urls' => $urls, 'expires_in' => $ttl];
        }

        if ($op === 'delete') {
            $deleted = 0;
            $failed = [];
            foreach ($parts as $number) {
                $res = $this->request('DELETE', $this->presign('DELETE', $this->partKey($folder, $number), 300), null);
                // 404 : déjà supprimée
                if ($res['ok'] || $res['status'] === 404) {
                    ++$deleted;
                } else {
                    $failed[] = $number;
                }
            }

            return ['ok' => $failed === [], 'deleted' => $deleted, 'failed' => $failed];
        }

        return ['ok' => false, 'error' => 'unknown_op', 'status' => 400];
    }

    /** Numéros de parts valides (1..9999, sans doublon), null sinon. */
    private static function partNumbers($parts)
    {
        if (!is_array($parts) || $parts === [] || count($parts) > self::MAX_PARTS) {
            return null;
        }
        $numbers = [];
        foreach ($parts as $part) {
            if (!is_int($part) || $part < 1 || $part > 9999) {
                return null;
            }
            $numbers[$part] = $part;
        }
        ksort($numbers);

        return array_values($numbers);
    }

    /** Code d'erreur S3 lisible dans une réponse XML (« , AccessDenied »). */
    private static function s3Code($body)
    {
        if (is_string($body) && preg_match('#<Code>([A-Za-z0-9]{1,60})</Code>#', $body, $m)) {
            return ', ' . $m[1];
        }

        return '';
    }

    /** @return array{ok: bool, status: int, body: string, error: string} */
    private function request($method, $url, $body)
    {
        if ($this->http !== null) {
            return call_user_func($this->http, $method, $url, $body);
        }
        $ch = curl_init($url);
        $options = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 10,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HTTPHEADER => ['Expect:'],
        ];
        if ($body !== null) {
            $options[CURLOPT_POSTFIELDS] = $body;
            // Pas de type imposé : la signature ne couvre que l'hôte
            $options[CURLOPT_HTTPHEADER][] = 'Content-Type:';
        }
        curl_setopt_array($ch, $options);
        $raw = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $error = (string) curl_error($ch);
        curl_close($ch);

        return [
            'ok' => ($raw !== false && $status >= 200 && $status < 300),
            'status' => $status,
            'body' => is_string($raw) ? substr($raw, 0, 4000) : '',
            'error' => $error,
        ];
    }
}
