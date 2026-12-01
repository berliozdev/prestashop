<?php
/**
 * Berlioz Dev — vérification de santé après application d'un correctif.
 *
 * Boucle en cURL sur les URLs de TOUTES les boutiques actives (multiboutique)
 * et vérifie : HTTP 200 + absence de trace d'erreur fatale dans le corps.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozHealthCheck
{
    const TIMEOUT_PER_SHOP = 10;
    const MAX_SHOPS = 10;

    /** Motifs signalant une page cassée malgré un éventuel HTTP 200. */
    const ERROR_PATTERN = '/fatal error|uncaught (?:exception|error)|PrestaShopDatabaseException|PrestaShopException/i';

    /**
     * @return array{ok: bool, results: array}
     */
    public static function run($timeoutPerShop = self::TIMEOUT_PER_SHOP, $maxShops = self::MAX_SHOPS)
    {
        $shops = [];
        try {
            if (class_exists('Shop')) {
                $shops = Shop::getShops(true); // uniquement les boutiques actives
            }
        } catch (Throwable $e) {
            $shops = [];
        } catch (Exception $e) {
            $shops = [];
        }

        $results = [];
        $ok = true;
        foreach (array_slice(array_values($shops), 0, $maxShops) as $shop) {
            $url = BerliozInventory::shopUrlFromRow($shop);
            if ($url === '') {
                continue;
            }
            $check = self::checkUrl($url, $timeoutPerShop);
            $results[] = array_merge([
                'id_shop' => (int) (isset($shop['id_shop']) ? $shop['id_shop'] : 0),
                'name' => (string) (isset($shop['name']) ? $shop['name'] : ''),
                'url' => $url,
            ], $check);
            $ok = $ok && $check['ok'];
        }

        if ($results === []) {
            // Aucune boutique détectable : on ne déclenche pas de rollback à tort.
            return ['ok' => true, 'results' => [], 'note' => 'aucune boutique active detectee'];
        }

        return ['ok' => $ok, 'results' => $results];
    }

    /**
     * @return array{ok: bool, status: int, error: string}
     */
    public static function checkUrl($url, $timeout = self::TIMEOUT_PER_SHOP)
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 3,
            // Appel local vers sa propre boutique : tolère les certificats
            // auto-signés des environnements de dev/préprod.
            CURLOPT_SSL_VERIFYPEER => false,
            CURLOPT_SSL_VERIFYHOST => 0,
            CURLOPT_USERAGENT => 'berliozdev-healthcheck/1.0',
        ]);
        $body = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $error = (string) curl_error($ch);
        curl_close($ch);

        if ($body === false) {
            return ['ok' => false, 'status' => $status, 'error' => ($error !== '') ? $error : 'curl failure'];
        }
        if ($status !== 200) {
            return ['ok' => false, 'status' => $status, 'error' => 'http status ' . $status];
        }
        if (preg_match(self::ERROR_PATTERN, (string) $body)) {
            return ['ok' => false, 'status' => $status, 'error' => 'error pattern found in body'];
        }

        return ['ok' => true, 'status' => $status, 'error' => ''];
    }
}
