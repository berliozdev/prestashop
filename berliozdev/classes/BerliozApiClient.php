<?php
/**
 * Berlioz Dev — client HTTP sortant vers la plateforme (api.berlioz.dev).
 *
 * Tous les appels sortants portent le header X-Api-Key.
 * Fournit aussi l'upload PUT vers des URLs S3 présignées et le téléchargement
 * de contenus de correctifs.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozApiClient
{
    const CONNECT_TIMEOUT = 5;
    const DEFAULT_TIMEOUT = 15;
    const UPLOAD_TIMEOUT = 60;
    const MAX_DOWNLOAD_BYTES = 52428800; // 50 Mo

    /** @var string */
    private $baseUrl;

    /** @var string */
    private $apiKey;

    /** @var int */
    private $timeout;

    public function __construct($baseUrl, $apiKey, $timeout = self::DEFAULT_TIMEOUT)
    {
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->apiKey = $apiKey;
        $this->timeout = $timeout;
    }

    /**
     * POST JSON vers la plateforme.
     *
     * @return array{ok: bool, status: int, body: mixed, error: string}
     */
    public function post($path, array $payload)
    {
        return $this->request('POST', $path, $payload);
    }

    /**
     * GET JSON depuis la plateforme.
     *
     * @return array{ok: bool, status: int, body: mixed, error: string}
     */
    public function get($path)
    {
        return $this->request('GET', $path, null);
    }

    /**
     * Heartbeat / inventaire.
     *
     * @param array{url: string, secret: string} $callback point d'entrée de la
     *        boutique + secret de rappel (transport HTTPS) avec lesquels la
     *        plateforme signera ses appels entrants
     */
    public function heartbeat(array $inventory, array $callback)
    {
        // Contrat plateforme : {connector_version, inventory, callback: {url, secret}}
        $connectorVersion = isset($inventory['connector']['version'])
            ? (string) $inventory['connector']['version']
            : '0.0.0';

        return $this->post('/api/v1/connector/heartbeat', array(
            'connector_version' => $connectorVersion,
            'inventory' => $inventory,
            'callback' => $callback,
        ));
    }

    /** Remontée d'une erreur (une entrée de log formatée). */
    public function ingest(array $event)
    {
        return $this->post('/api/v1/ingest', $event);
    }

    /** Configuration connecteur (exclusions d'export, etc.). */
    public function getConnectorConfig()
    {
        return $this->get('/api/v1/connector/config');
    }

    /**
     * @param mixed $payload
     */
    private function request($method, $path, $payload)
    {
        $ch = curl_init($this->baseUrl . $path);
        if ($ch === false) {
            return ['ok' => false, 'status' => 0, 'body' => null, 'error' => 'curl_init failed'];
        }
        $headers = [
            'X-Api-Key: ' . $this->apiKey,
            'Accept: application/json',
            'User-Agent: ' . self::userAgent(),
        ];
        $opts = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_TIMEOUT,
            CURLOPT_TIMEOUT => $this->timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => false,
        ];
        if ($method === 'POST') {
            $opts[CURLOPT_POST] = true;
            $opts[CURLOPT_POSTFIELDS] = json_encode($payload, JSON_UNESCAPED_UNICODE);
            $headers[] = 'Content-Type: application/json';
        }
        $opts[CURLOPT_HTTPHEADER] = $headers;
        curl_setopt_array($ch, $opts);

        $raw = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $error = (string) curl_error($ch);
        curl_close($ch);

        $body = null;
        if (is_string($raw) && $raw !== '') {
            $decoded = json_decode($raw, true);
            $body = ($decoded !== null) ? $decoded : $raw;
        }

        return [
            'ok' => ($raw !== false && $status >= 200 && $status < 300),
            'status' => $status,
            'body' => $body,
            'error' => $error,
        ];
    }

    /**
     * Upload d'un fichier local vers une URL présignée S3 (HTTP PUT).
     * Aucun Content-Type envoyé : la présignature S3 ne doit pas en imposer.
     *
     * @return array{ok: bool, status: int, error: string}
     */
    public static function uploadFile($presignedUrl, $filePath, $timeout = self::UPLOAD_TIMEOUT)
    {
        $size = @filesize($filePath);
        $fh = @fopen($filePath, 'rb');
        if ($fh === false || $size === false) {
            return ['ok' => false, 'status' => 0, 'error' => 'cannot open local file'];
        }
        $ch = curl_init($presignedUrl);
        curl_setopt_array($ch, [
            CURLOPT_UPLOAD => true,
            CURLOPT_INFILE => $fh,
            CURLOPT_INFILESIZE => $size,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_TIMEOUT,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            // Évite l'attente "Expect: 100-continue" sur certains proxys.
            CURLOPT_HTTPHEADER => ['Expect:'],
        ]);
        $raw = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $error = (string) curl_error($ch);
        curl_close($ch);
        fclose($fh);

        return [
            'ok' => ($raw !== false && $status >= 200 && $status < 300),
            'status' => $status,
            'error' => $error,
        ];
    }

    /**
     * Télécharge un contenu (correctif) depuis une URL, borné en taille.
     *
     * @return string|false le contenu, ou false en cas d'échec
     */
    public static function download($url, $maxBytes = self::MAX_DOWNLOAD_BYTES, $timeout = self::UPLOAD_TIMEOUT)
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_TIMEOUT,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 3,
            CURLOPT_MAXFILESIZE => $maxBytes,
            CURLOPT_USERAGENT => self::userAgent(),
        ]);
        $raw = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($raw === false || $status < 200 || $status >= 300 || strlen($raw) > $maxBytes) {
            return false;
        }

        return $raw;
    }

    private static function userAgent()
    {
        $ps = defined('_PS_VERSION_') ? _PS_VERSION_ : 'unknown';
        $version = class_exists('Berliozdev') ? Berliozdev::MODULE_VERSION : 'unknown';

        return 'berliozdev/' . $version . ' PrestaShop/' . $ps . ' PHP/' . PHP_VERSION;
    }
}
