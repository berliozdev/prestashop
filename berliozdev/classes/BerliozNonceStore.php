<?php
/**
 * Berlioz Dev — nonces déjà vus des requêtes signées de la plateforme.
 *
 * Un fichier vide par nonce dans un dossier protégé (var/berliozdev/nonces).
 * La création en mode 'x' est atomique : deux requêtes portant le même nonce
 * ne peuvent pas passer toutes les deux. Les fichiers plus vieux que la
 * fenêtre de signature (±300 s, donc 600 s) sont purgés au passage : au-delà,
 * le timestamp suffit à refuser la requête.
 *
 * Classe sans dépendance PrestaShop, testable seule.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozNonceStore
{
    const LIFETIME = 600;

    private $dir;

    public function __construct($dir)
    {
        $this->dir = rtrim($dir, '/');
    }

    /**
     * Enregistre le nonce. Retourne false s'il a déjà été vu, ou si le
     * dossier n'est pas inscriptible (sans trace, on ne peut pas garantir
     * l'usage unique : la requête est refusée).
     */
    public function claim($nonce, $now = null)
    {
        if (!preg_match('/^[0-9a-f]{32}$/', $nonce) || !is_dir($this->dir) || !is_writable($this->dir)) {
            return false;
        }
        $now = isset($now) ? $now : time();
        $this->purge($now);
        $handle = @fopen($this->dir . '/' . $nonce, 'x');
        if ($handle === false) {
            return false;
        }
        fclose($handle);
        @touch($this->dir . '/' . $nonce, $now);

        return true;
    }

    private function purge($now)
    {
        $files = glob($this->dir . '/*');
        if (!is_array($files)) {
            return;
        }
        foreach ($files as $file) {
            if (preg_match('/\/[0-9a-f]{32}$/', $file) && @filemtime($file) < $now - self::LIFETIME) {
                @unlink($file);
            }
        }
    }
}
