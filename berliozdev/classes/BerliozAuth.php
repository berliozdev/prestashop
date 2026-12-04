<?php
/**
 * Berlioz Dev — vérification HMAC des requêtes entrantes de la plateforme.
 *
 * Schéma (1.4.0) : X-Berlioz-Signature-V2 = HMAC-SHA256(timestamp . "." .
 * nonce . "." . corpsBrut, secret de rappel), avec X-Berlioz-Timestamp en
 * secondes Unix, toléré à ±300 s, et X-Berlioz-Nonce (32 hex) à usage unique :
 * BerliozNonceStore refuse un nonce déjà vu, une requête interceptée ne peut
 * donc pas être rejouée. L'ancienne signature sans nonce (X-Berlioz-Signature)
 * n'est plus acceptée.
 * Le secret de rappel est généré par le module et transmis à la plateforme
 * lors du heartbeat (la plateforme ne stocke qu'un hash de la clé API et ne
 * peut donc pas signer avec).
 *
 * Classe volontairement pure (aucune dépendance PrestaShop) pour être testable seule.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozAuth
{
    /** Tolérance d'horloge par défaut, en secondes. */
    const TOLERANCE = 300;

    /**
     * Calcule la signature attendue pour un couple timestamp / corps.
     */
    public static function computeSignature($timestamp, $rawBody, $secret)
    {
        return hash_hmac('sha256', $timestamp . '.' . $rawBody, $secret);
    }

    /**
     * Signature avec nonce : HMAC-SHA256(timestamp . "." . nonce . "." . corps).
     */
    public static function computeSignatureV2($timestamp, $nonce, $rawBody, $secret)
    {
        return hash_hmac('sha256', $timestamp . '.' . $nonce . '.' . $rawBody, $secret);
    }

    /**
     * Vérifie une requête signée avec nonce. Le nonce doit faire 32 caractères
     * hexadécimaux ; son unicité est vérifiée à part (BerliozNonceStore), une
     * fois la signature reconnue.
     */
    public static function verifyV2(
        $timestamp,
        $nonce,
        $signature,
        $rawBody,
        $secret,
        $now = null,
        $tolerance = self::TOLERANCE
    ) {
        if ($nonce === null || !preg_match('/^[0-9a-f]{32}$/', $nonce)) {
            return false;
        }
        if (!self::checkTimestamp($timestamp, $now, $tolerance) || $signature === null || $secret === '') {
            return false;
        }
        $expected = self::computeSignatureV2($timestamp, $nonce, $rawBody, $secret);

        return hash_equals($expected, strtolower(trim($signature)));
    }

    private static function checkTimestamp($timestamp, $now, $tolerance)
    {
        if ($timestamp === null || !preg_match('/^\d{1,20}$/', $timestamp)) {
            return false;
        }
        $now = isset($now) ? $now : time();

        return abs($now - (int) $timestamp) <= $tolerance;
    }

    /**
     * Vérifie une requête entrante. Retourne true uniquement si :
     * - le timestamp est numérique et dans la fenêtre ±$tolerance,
     * - la signature correspond (comparaison à temps constant).
     *
     * @param string|null $timestamp valeur du header X-Berlioz-Timestamp
     * @param string|null $signature valeur du header X-Berlioz-Signature (hex minuscule)
     * @param string      $rawBody   corps brut de la requête
     * @param string      $secret    secret de rappel échangé au heartbeat (64 hex)
     * @param int|null    $now       horloge injectable pour les tests
     */
    public static function verify(
        $timestamp,
        $signature,
        $rawBody,
        $secret,
        $now = null,
        $tolerance = self::TOLERANCE
    ) {
        if ($timestamp === null || $signature === null || $secret === '') {
            return false;
        }
        if (!preg_match('/^\d{1,20}$/', $timestamp)) {
            return false;
        }
        $now = isset($now) ? $now : time();
        if (abs($now - (int) $timestamp) > $tolerance) {
            return false;
        }
        $expected = self::computeSignature($timestamp, $rawBody, $secret);

        return hash_equals($expected, strtolower(trim($signature)));
    }
}
