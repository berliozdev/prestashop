<?php
/**
 * Berlioz ImageOpt — module de la bibliothèque Berlioz.
 *
 * Génère des versions WebP des images du catalogue (additif, non destructif)
 * pour accélérer le site. Déployé et opéré par Tanguy via le connecteur
 * berliozdev (op back-office optimize_images) : le client n'installe ni ne
 * configure rien. Deux voies :
 *  - BATCH : optimizeBatch() traite le stock d'images existant (piloté par la
 *    plateforme, par lots) ;
 *  - CONTINU : hook actionWatermark -> les nouvelles images produit reçoivent
 *    leur .webp automatiquement.
 *
 * Non destructif : on n'écrit que des .webp à côté des originaux ; désinstaller
 * le module ou supprimer les .webp rétablit l'état initial.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

require_once __DIR__ . '/classes/BerliozWebp.php';

class Berlioz_imageopt extends Module
{
    public const MODULE_VERSION = '1.0.0';

    public function __construct()
    {
        $this->name = 'berlioz_imageopt';
        $this->tab = 'administration';
        $this->version = self::MODULE_VERSION;
        $this->author = 'Berlioz';
        $this->need_instance = 0;
        $this->bootstrap = true;
        $this->ps_versions_compliancy = ['min' => '8.0.0', 'max' => '8.99.99'];

        parent::__construct();

        $this->displayName = $this->l('Berlioz ImageOpt');
        $this->description = $this->l('Optimisation des images (WebP) par '
            . 'l\'agent Berlioz : accélère le site sans toucher aux originaux.');
    }

    public function install()
    {
        if (Shop::isFeatureActive()) {
            Shop::setContext(Shop::CONTEXT_ALL);
        }

        // actionWatermark : déclenché après (re)génération des vignettes
        // produit -> bon point pour produire les .webp des nouvelles images.
        return parent::install()
            && $this->registerHook('actionWatermark');
    }

    /**
     * Traite un lot d'images du catalogue sans .webp à jour.
     *
     * @param int $limit conversions max par appel (borne de temps)
     * @return array{ok:bool, processed:int, scanned:int, more:bool,
     *               supported:bool}
     */
    public function optimizeBatch(int $limit = 200): array
    {
        if (!BerliozWebp::supported()) {
            return ['ok' => false, 'processed' => 0, 'scanned' => 0,
                'more' => false, 'supported' => false,
                'error' => 'webp_encoder_unavailable'];
        }
        $roots = [rtrim(_PS_IMG_DIR_, '/') . '/p'];  // images produit
        $res = BerliozWebp::scanAndConvert($roots, max(1, min(1000, $limit)));

        return array_merge(['ok' => true, 'supported' => true], $res);
    }

    /** Nouvelle image produit : génère son .webp (best effort). */
    public function hookActionWatermark($params)
    {
        try {
            if (!BerliozWebp::supported()) {
                return;
            }
            $id = (int) ($params['id_image'] ?? 0);
            if ($id <= 0) {
                return;
            }
            $dir = rtrim(_PS_IMG_DIR_, '/') . '/p/' . implode('/', str_split((string) $id));
            if (is_dir($dir)) {
                BerliozWebp::scanAndConvert([$dir], 50, 200);
            }
        } catch (Throwable $e) {
            // Ne jamais casser l'upload d'image.
        }
    }
}
