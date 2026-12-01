<?php
/**
 * Berlioz Dev — pilotage du sitemap XML via le module officiel gsitemap.
 *
 * Actions (appelées par la plateforme, canal HMAC) :
 *  - sitemap_setup : installe/active gsitemap (déjà présent dans la
 *    distribution PrestaShop — on n'installe RIEN depuis l'extérieur),
 *    applique la configuration demandée, et renvoie l'URL de cron TOKENISÉE
 *    du module. Le token (Tools::hash ou Tools::encrypt selon la version,
 *    salé par _COOKIE_KEY_) n'est calculable que côté site : c'est pour
 *    cela que la plateforme le demande ici puis JOUE LE RÔLE DU CRON
 *    (génération initiale à l'application du correctif, rafraîchissement
 *    hebdomadaire ensuite). La génération elle-même n'est PAS faite ici :
 *    le cron gsitemap s'auto-continue par redirections HTTP et terminerait
 *    par exit() en plein milieu de notre réponse API.
 *  - sitemap_status : état courant (installé/actif/fichier présent/dernier
 *    export) — utilisé par le cron hebdomadaire de la plateforme pour savoir
 *    quels sites rafraîchir, et pour vérifier après génération.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozSitemap
{
    const MODULE = 'gsitemap';

    /** Fréquences acceptées par gsitemap (balise changefreq). */
    const FREQUENCIES = ['always', 'hourly', 'daily', 'weekly',
        'monthly', 'yearly', 'never'];

    /**
     * Installe/active gsitemap et applique la configuration.
     *
     * @param array $payload {frequency?: string, id_shop?: int}
     */
    public static function setup(array $payload)
    {
        if (!is_dir(_PS_MODULE_DIR_ . self::MODULE)) {
            // On n'installe jamais de code depuis l'extérieur (chaîne
            // d'approvisionnement fermée) : gsitemap est distribué avec
            // PrestaShop ; son absence relève d'une action manuelle.
            return ['ok' => false, 'status' => 409, 'error' => 'gsitemap_not_present'];
        }

        $module = Module::getInstanceByName(self::MODULE);
        if (!$module) {
            return ['ok' => false, 'status' => 500, 'error' => 'gsitemap_load_failed'];
        }
        if (!Module::isInstalled(self::MODULE)) {
            if (!$module->install()) {
                return ['ok' => false, 'status' => 500, 'error' => 'gsitemap_install_failed'];
            }
        }
        if (!Module::isEnabled(self::MODULE) && !$module->enable()) {
            return ['ok' => false, 'status' => 500, 'error' => 'gsitemap_enable_failed'];
        }

        $frequency = isset($payload['frequency']) ? (string) $payload['frequency'] : '';
        if ($frequency !== '' && in_array($frequency, self::FREQUENCIES, true)) {
            Configuration::updateValue('GSITEMAP_FREQUENCY', $frequency);
        }

        return self::status($payload);
    }

    /**
     * État du sitemap + URL de cron tokenisée (si le module est actif).
     *
     * @param array $payload {id_shop?: int}
     */
    public static function status(array $payload = [])
    {
        $idShop = isset($payload['id_shop']) && (int) $payload['id_shop'] > 0
            ? (int) $payload['id_shop']
            : (int) Configuration::get('PS_SHOP_DEFAULT');
        $installed = Module::isInstalled(self::MODULE);
        $enabled = $installed && Module::isEnabled(self::MODULE);

        $cronUrl = $enabled ? self::cronUrl($idShop) : null;

        $indexFile = $idShop . '_index_sitemap.xml';
        $base = Tools::getShopDomainSsl(true) . __PS_BASE_URI__;

        return [
            'ok' => true,
            'status' => 200,
            'installed' => $installed,
            'enabled' => $enabled,
            'id_shop' => $idShop,
            'cron_url' => $cronUrl,
            'sitemap_url' => $base . $indexFile,
            'sitemap_file_exists' => is_file(_PS_ROOT_DIR_ . '/' . $indexFile),
            'last_export' => Configuration::get('GSITEMAP_LAST_EXPORT') ?: null,
        ];
    }

    /**
     * URL de cron tokenisée, calculée comme le fait la version INSTALLÉE de
     * gsitemap : contrôleur front « cron » (versions récentes) ou script
     * gsitemap-cron.php (versions livrées avec PrestaShop 1.6) ; jeton
     * Tools::hash (PS 8) ou Tools::encrypt (PS 1.6/1.7) selon son code.
     */
    private static function cronUrl($idShop)
    {
        $moduleDir = _PS_MODULE_DIR_ . self::MODULE;
        $source = (string) @file_get_contents($moduleDir . '/' . self::MODULE . '.php');
        $useHash = method_exists('Tools', 'hash')
            && (strpos($source, 'Tools::hash(') !== false || !method_exists('Tools', 'encrypt'));
        $token = Tools::substr(
            $useHash ? Tools::hash(self::MODULE . '/cron') : Tools::encrypt(self::MODULE . '/cron'),
            0,
            10
        );

        if (!is_file($moduleDir . '/controllers/front/cron.php')
                && is_file($moduleDir . '/gsitemap-cron.php')) {
            return Tools::getShopDomainSsl(true) . __PS_BASE_URI__
                . 'modules/' . self::MODULE . '/gsitemap-cron.php?token=' . $token
                . '&id_shop=' . (int) $idShop;
        }

        return Context::getContext()->link->getModuleLink(
            self::MODULE,
            'cron',
            ['token' => $token, 'id_shop' => $idShop]
        );
    }
}
