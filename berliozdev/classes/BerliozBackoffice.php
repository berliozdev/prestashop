<?php
/**
 * Berlioz Dev — opérations back-office rejouées sur le site réel.
 *
 * Rail générique du changeset (volet `backoffice`) : Tanguy PRÉPARE et VÉRIFIE
 * l'opération sur la préproduction, puis la plateforme la REJOUE ici sur le
 * site réel, après l'application des fichiers/réglages. Contrairement au
 * sitemap (piloté via ses propres actions `sitemap_*` à cause de la
 * génération auto-continuée), les opérations administratives déterministes
 * passent toutes par l'action unique `backoffice_op` -> BerliozBackoffice::run.
 *
 * Chaque opération renvoie, quand c'est pertinent, un descripteur `undo`
 * (op + params inverses) pour permettre à la plateforme d'annuler les
 * opérations déjà appliquées si une suivante échoue (atomicité du volet).
 *
 * Périmètre : JAMAIS les modules de paiement, JAMAIS le connecteur lui-même.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozBackoffice
{
    /** Modules jamais manipulables (paiement) + le connecteur lui-même. */
    const BLOCKED_MODULE_FRAGMENTS = [
        'payment', 'paypal', 'stripe', 'axepta', 'payplug', 'adyen',
        'monetico', 'systempay', 'payzen', 'hipay', 'alma', 'ps_checkout',
        'mollie', 'klarna',
    ];
    const BLOCKED_MODULE_EXACT = ['berliozdev'];

    /** Nom de module PrestaShop valide (répertoire technique). */
    const MODULE_NAME_RE = '/^[a-zA-Z0-9_]+$/';

    /**
     * Dispatch d'une opération back-office.
     *
     * @param array $payload {op: string, params: array}
     * @return array réponse JSON-ready avec 'status' (code HTTP suggéré)
     */
    public static function run(array $payload)
    {
        $op = (string) (isset($payload['op']) ? $payload['op'] : '');
        $params = isset($payload['params']) && is_array($payload['params'])
            ? $payload['params'] : [];

        switch ($op) {
            case 'toggle_module':
                return self::toggleModule($params);
            case 'clear_cache':
                return self::clearCache();
            case 'install_module':
                return BerliozInstaller::install($params);
            case 'uninstall_module':
                return BerliozInstaller::uninstall($params);
            case 'reinstall_module':
                return BerliozInstaller::reinstall($params);
            case 'optimize_images':
                return self::optimizeImages($params);
            case 'core_upgrade_probe':
            case 'core_upgrade_precheck':
            case 'core_upgrade_start':
            case 'core_upgrade_status':
            case 'core_upgrade_rollback':
                return BerliozCoreUpgrade::run($op, $params);
            case 'core_restore_start':
            case 'core_restore_status':
                return BerliozRestore::run($op, $params);
            default:
                return ['ok' => false, 'status' => 400,
                    'error' => 'unknown_backoffice_op', 'op' => $op];
        }
    }

    /** Vrai si le module ne doit jamais être manipulé par Tanguy. */
    public static function isBlockedModule($name)
    {
        $lower = Tools::strtolower($name);
        if (in_array($lower, self::BLOCKED_MODULE_EXACT, true)) {
            return true;
        }
        foreach (self::BLOCKED_MODULE_FRAGMENTS as $fragment) {
            if (strpos($lower, $fragment) !== false) {
                return true;
            }
        }

        return false;
    }

    /**
     * Active ou désactive un module existant.
     *
     * @param array $params {module: string, enable: bool}
     */
    private static function toggleModule(array $params)
    {
        $name = (string) (isset($params['module']) ? $params['module'] : '');
        $enable = !empty($params['enable']);

        if (!preg_match(self::MODULE_NAME_RE, $name)) {
            return ['ok' => false, 'status' => 400, 'error' => 'invalid_module_name'];
        }
        if (self::isBlockedModule($name)) {
            return ['ok' => false, 'status' => 403, 'error' => 'blocked_module'];
        }
        if (!Module::isInstalled($name)) {
            return ['ok' => false, 'status' => 404, 'error' => 'module_not_installed'];
        }
        $module = Module::getInstanceByName($name);
        if (!$module) {
            return ['ok' => false, 'status' => 500, 'error' => 'module_load_failed'];
        }

        $wasActive = (bool) Module::isEnabled($name);
        if ($wasActive === $enable) {
            // Déjà dans l'état voulu : no-op idempotent, pas d'undo.
            return ['ok' => true, 'status' => 200, 'module' => $name,
                'was_active' => $wasActive, 'now_active' => $wasActive,
                'noop' => true];
        }

        $done = $enable ? $module->enable() : $module->disable();
        if (!$done) {
            return ['ok' => false, 'status' => 500,
                'error' => $enable ? 'enable_failed' : 'disable_failed'];
        }
        self::safeClearCache();

        return [
            'ok' => true, 'status' => 200, 'module' => $name,
            'was_active' => $wasActive, 'now_active' => $enable,
            // Annulation = remettre l'état précédent.
            'undo' => ['op' => 'toggle_module',
                'params' => ['module' => $name, 'enable' => $wasActive]],
        ];
    }

    /**
     * Lance un lot d'optimisation d'images via le module bibliothèque
     * berlioz_imageopt (délégation). Retourne `more` pour que la plateforme
     * relance jusqu'à épuisement.
     *
     * @param array $params {limit?: int}
     */
    private static function optimizeImages(array $params)
    {
        if (!Module::isInstalled('berlioz_imageopt')
                || !Module::isEnabled('berlioz_imageopt')) {
            return ['ok' => false, 'status' => 409,
                'error' => 'imageopt_not_installed'];
        }
        $module = Module::getInstanceByName('berlioz_imageopt');
        if (!$module || !method_exists($module, 'optimizeBatch')) {
            return ['ok' => false, 'status' => 500,
                'error' => 'imageopt_load_failed'];
        }
        $limit = (int) (isset($params['limit']) ? $params['limit'] : 200);
        $res = $module->optimizeBatch($limit);
        $res['status'] = !empty($res['ok']) ? 200 : 500;

        return $res;
    }

    /** Vide les caches applicatifs (Smarty/templates + class_index). */
    private static function clearCache()
    {
        self::safeClearCache();

        return ['ok' => true, 'status' => 200, 'cleared' => true];
    }

    private static function safeClearCache()
    {
        BerliozCompat::clearCache();
    }
}
