<?php
/**
 * Berlioz Dev — connecteur de maintenance par agent IA (Tanguy).
 *
 * Authentifie le site auprès de la plateforme Berlioz (clé API), remonte
 * l'inventaire et les erreurs, exporte des snapshots (code + base) vers S3
 * et applique des correctifs signés avec backup/rollback.
 *
 * Compatible PrestaShop 1.6.1 à 9.x, PHP 5.6 à 8.5, multiboutique (configuration
 * globale). Les écarts entre versions sont isolés dans BerliozCompat.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

require_once __DIR__ . '/classes/BerliozCompat.php';
require_once __DIR__ . '/classes/BerliozAuth.php';
require_once __DIR__ . '/classes/BerliozNonceStore.php';
require_once __DIR__ . '/classes/BerliozApiClient.php';
require_once __DIR__ . '/classes/BerliozInventory.php';
require_once __DIR__ . '/classes/BerliozSecurity.php';
require_once __DIR__ . '/classes/BerliozScrubber.php';
require_once __DIR__ . '/classes/BerliozS3.php';
require_once __DIR__ . '/classes/BerliozExporter.php';
require_once __DIR__ . '/classes/BerliozChangesetApplier.php';
require_once __DIR__ . '/classes/BerliozHealthCheck.php';
require_once __DIR__ . '/classes/BerliozIntegrity.php';
require_once __DIR__ . '/classes/BerliozIpBlock.php';
require_once __DIR__ . '/classes/BerliozModuleUpgrader.php';
require_once __DIR__ . '/classes/BerliozSitemap.php';
require_once __DIR__ . '/classes/BerliozErrorCapture.php';
require_once __DIR__ . '/classes/BerliozBrowserBeacon.php';
require_once __DIR__ . '/classes/BerliozBackoffice.php';
require_once __DIR__ . '/classes/BerliozInstaller.php';
require_once __DIR__ . '/classes/BerliozCoreUpgrade.php';
require_once __DIR__ . '/classes/BerliozRestore.php';

class Berliozdev extends Module
{
    const MODULE_VERSION = '1.4.1';

    const CONF_API_KEY = 'BERLIOZDEV_API_KEY';
    const CONF_CALLBACK_SECRET = 'BERLIOZDEV_CALLBACK_SECRET';
    const CONF_PLATFORM_URL = 'BERLIOZDEV_PLATFORM_URL';
    const CONF_LAST_HEARTBEAT = 'BERLIOZDEV_LAST_HEARTBEAT';
    const CONF_LAST_HB_STATUS = 'BERLIOZDEV_LAST_HB_STATUS';
    const CONF_LAST_LOG_ID = 'BERLIOZDEV_LAST_LOG_ID';
    const CONF_LAST_ERRORSCAN = 'BERLIOZDEV_LAST_ERRORSCAN';
    const CONF_BROWSER_TOKEN = 'BERLIOZDEV_BROWSER_TOKEN';

    /** Remontée d'erreurs : throttle court, découplé du heartbeat horaire. */
    const ERRORSCAN_INTERVAL = 300;

    const DEFAULT_PLATFORM_URL = 'https://api.berlioz.dev';

    /** Intervalle minimal entre deux heartbeats (secondes). */
    const HEARTBEAT_INTERVAL = 3600;

    /** Nombre max d'erreurs remontées par heartbeat. */
    const LOGS_PER_HEARTBEAT = 20;

    /** Préfixe marquant une clé API chiffrée en base (PhpEncryption, PS >= 1.7). */
    const ENC_PREFIX = 'encv1:';

    /** Préfixe du chiffrement de repli (BerliozCompat : OpenSSL, PS 1.6). */
    const ENC_PREFIX_V2 = 'encv2:';

    public function __construct()
    {
        $this->name = 'berliozdev';
        $this->tab = 'administration';
        $this->version = self::MODULE_VERSION;
        $this->author = 'Berlioz';
        $this->need_instance = 0;
        $this->bootstrap = true;
        $this->ps_versions_compliancy = ['min' => '1.6.1.0', 'max' => '9.99.99'];

        parent::__construct();

        $this->displayName = $this->l('Berlioz Dev');
        $this->description = $this->l('Maintenance de votre boutique par l\'agent IA Tanguy : inventaire, remontée d\'erreurs, snapshots et correctifs avec sauvegarde automatique.');
        $this->confirmUninstall = $this->l('Supprimer la configuration Berlioz Dev ?');

        // Capture des fatals/exceptions dès maintenant : le constructeur
        // s'exécute sur les requêtes front ET back-office, donc les handlers
        // couvrent les 500 partout (best effort, jamais bloquant). Pas en CLI
        // (les tâches d'export/upgrade ont leur propre gestion).
        if (PHP_SAPI !== 'cli') {
            try {
                BerliozErrorCapture::install($this);
            } catch (Throwable $e) {
                // Le connecteur ne doit jamais impacter la boutique.
            } catch (Exception $e) {
                // Le connecteur ne doit jamais impacter la boutique.
            }
        }
    }

    public function install()
    {
        // Multiboutique : installation dans le contexte "toutes les boutiques"
        // (la configuration est de toute façon stockée en global).
        if (Shop::isFeatureActive()) {
            Shop::setContext(Shop::CONTEXT_ALL);
        }

        $ok = parent::install()
            && $this->registerHook('actionDispatcher')
            && $this->registerHook(BerliozCompat::footerHook())
            && $this->registerHook('displayBackOfficeHeader')
            && Configuration::updateGlobalValue(self::CONF_PLATFORM_URL, self::DEFAULT_PLATFORM_URL)
            && Configuration::updateGlobalValue(self::CONF_LAST_HEARTBEAT, '0')
            && Configuration::updateGlobalValue(self::CONF_LAST_LOG_ID, '0')
            && Configuration::updateGlobalValue(self::CONF_LAST_ERRORSCAN, '0');

        if ($ok) {
            try {
                $this->ensureCallbackSecret();
            } catch (Throwable $e) {
                // Non bloquant : le secret sera généré au premier heartbeat.
            } catch (Exception $e) {
                // Non bloquant : le secret sera généré au premier heartbeat.
            }
        }

        return $ok;
    }

    public function uninstall()
    {
        foreach ([
            self::CONF_API_KEY,
            self::CONF_CALLBACK_SECRET,
            self::CONF_PLATFORM_URL,
            self::CONF_LAST_HEARTBEAT,
            self::CONF_LAST_HB_STATUS,
            self::CONF_LAST_LOG_ID,
            self::CONF_LAST_ERRORSCAN,
            self::CONF_BROWSER_TOKEN,
            BerliozS3::CONF_ENDPOINT,
            BerliozS3::CONF_REGION,
            BerliozS3::CONF_BUCKET,
            BerliozS3::CONF_PREFIX,
            BerliozS3::CONF_ACCESS_KEY,
            BerliozS3::CONF_SECRET_KEY,
        ] as $key) {
            Configuration::deleteByName($key);
        }

        return parent::uninstall();
    }

    /* ------------------------------------------------------------------ */
    /* Configuration (back-office)                                         */
    /* ------------------------------------------------------------------ */

    public function getContent()
    {
        $output = '';

        if (Tools::isSubmit('submitBerliozdevConfig') || Tools::isSubmit('submitBerliozdevTest')) {
            $apiKey = trim((string) Tools::getValue('BERLIOZDEV_API_KEY_INPUT'));
            $platformUrl = trim((string) Tools::getValue(self::CONF_PLATFORM_URL));
            if ($platformUrl === '') {
                $platformUrl = self::DEFAULT_PLATFORM_URL;
            }
            if (!Validate::isAbsoluteUrl($platformUrl)) {
                $output .= $this->displayError($this->l('URL de plateforme invalide.'));
            } else {
                Configuration::updateGlobalValue(self::CONF_PLATFORM_URL, rtrim($platformUrl, '/'));
                if ($apiKey !== '' && !$this->storeApiKey($apiKey)) {
                    $output .= $this->displayError($this->l(
                        'Clé API non enregistrée : ni PhpEncryption ni OpenSSL ne sont disponibles pour la chiffrer.'
                    ));
                } else {
                    $output .= $this->displayConfirmation($this->l('Configuration enregistrée.'));
                }
            }

            if (Tools::isSubmit('submitBerliozdevTest')) {
                $test = $this->testConnection();
                if ($test['ok']) {
                    $output .= $this->displayConfirmation(
                        $this->l('Connexion à la plateforme réussie (heartbeat accepté).')
                    );
                } else {
                    $output .= $this->displayError(
                        $this->l('Échec de connexion : ') . $test['message']
                    );
                }
            }
        }

        if (Tools::isSubmit('submitBerliozdevStorage') || Tools::isSubmit('submitBerliozdevStorageTest')) {
            $output .= $this->saveStorage(Tools::isSubmit('submitBerliozdevStorageTest'));
        }

        return $output . $this->renderInfoPanel() . $this->renderForm();
    }

    /**
     * Enregistre le bucket du client (formulaire « Votre stockage »). Tout
     * vider (bucket et clé d'accès) retire le stockage, clé secrète comprise.
     */
    private function saveStorage($test)
    {
        $values = [];
        foreach ([BerliozS3::CONF_ENDPOINT, BerliozS3::CONF_REGION, BerliozS3::CONF_BUCKET,
            BerliozS3::CONF_PREFIX, BerliozS3::CONF_ACCESS_KEY] as $key) {
            $values[$key] = trim((string) Tools::getValue($key));
        }
        $secret = trim((string) Tools::getValue('BERLIOZDEV_S3_SECRET_KEY_INPUT'));
        if ($values[BerliozS3::CONF_BUCKET] === '' && $values[BerliozS3::CONF_ACCESS_KEY] === '') {
            foreach (array_keys($values) as $key) {
                Configuration::deleteByName($key);
            }
            Configuration::deleteByName(BerliozS3::CONF_SECRET_KEY);

            return $this->displayConfirmation($this->l('Stockage retiré : les copies repassent par la plateforme.'));
        }
        if ($secret === '') {
            // Champ laissé vide : la clé déjà enregistrée est conservée
            $secret = $this->readEncryptedConfig(BerliozS3::CONF_SECRET_KEY);
        }
        $candidate = new BerliozS3([
            'endpoint' => $values[BerliozS3::CONF_ENDPOINT],
            'region' => $values[BerliozS3::CONF_REGION],
            'bucket' => $values[BerliozS3::CONF_BUCKET],
            'prefix' => $values[BerliozS3::CONF_PREFIX],
            'access_key' => $values[BerliozS3::CONF_ACCESS_KEY],
            'secret_key' => $secret,
        ]);
        $error = $candidate->validationError();
        if ($error !== '') {
            return $this->displayError($this->l('Stockage non enregistré : ') . $error);
        }
        foreach ($values as $key => $value) {
            Configuration::updateGlobalValue($key, $value);
        }
        $this->storeEncryptedConfig(BerliozS3::CONF_SECRET_KEY, $secret);
        $output = $this->displayConfirmation($this->l('Stockage enregistré.'));
        if ($test) {
            $result = $candidate->test();
            $output .= $result['ok']
                ? $this->displayConfirmation($this->l('Bucket joignable : écriture, lecture et suppression réussies.'))
                : $this->displayError($this->l('Essai du bucket en échec : ') . $result['message']);
        }

        return $output;
    }

    /** Bucket du client tel que configuré (non configuré : isConfigured() faux). */
    public function buildStorage()
    {
        return new BerliozS3([
            'endpoint' => (string) Configuration::getGlobalValue(BerliozS3::CONF_ENDPOINT),
            'region' => (string) Configuration::getGlobalValue(BerliozS3::CONF_REGION),
            'bucket' => (string) Configuration::getGlobalValue(BerliozS3::CONF_BUCKET),
            'prefix' => (string) Configuration::getGlobalValue(BerliozS3::CONF_PREFIX),
            'access_key' => (string) Configuration::getGlobalValue(BerliozS3::CONF_ACCESS_KEY),
            'secret_key' => $this->readEncryptedConfig(BerliozS3::CONF_SECRET_KEY),
        ]);
    }

    private function renderForm()
    {
        $helper = new HelperForm();
        $helper->module = $this;
        $helper->name_controller = $this->name;
        $helper->token = Tools::getAdminTokenLite('AdminModules');
        // Chemin absolu : sous PrestaShop 9, la page de configuration est une
        // route Symfony (/admin-xxx/improve/modules/manage/action/configure/…),
        // et l'index relatif « index.php?controller=AdminModules » se
        // résolvait sous ce chemin (404 à l'enregistrement).
        $helper->currentIndex = self::adminBasePath() . 'index.php?controller=AdminModules&configure=' . $this->name;
        $helper->default_form_language = (int) Configuration::get('PS_LANG_DEFAULT');
        $helper->submit_action = 'submitBerliozdevConfig';
        $helper->fields_value = [
            'BERLIOZDEV_API_KEY_INPUT' => '',
            self::CONF_PLATFORM_URL => $this->getPlatformUrl(),
            'BERLIOZDEV_S3_SECRET_KEY_INPUT' => '',
        ];
        foreach ([BerliozS3::CONF_ENDPOINT, BerliozS3::CONF_REGION, BerliozS3::CONF_BUCKET,
            BerliozS3::CONF_PREFIX, BerliozS3::CONF_ACCESS_KEY] as $key) {
            $helper->fields_value[$key] = (string) Configuration::getGlobalValue($key);
        }
        $secretConfigured = ($this->readEncryptedConfig(BerliozS3::CONF_SECRET_KEY) !== '');

        $keyConfigured = ($this->getApiKey() !== '');

        $form = [
            'form' => [
                'legend' => [
                    'title' => $this->l('Connexion à la plateforme Berlioz'),
                    'icon' => 'icon-cogs',
                ],
                'input' => [
                    [
                        'type' => 'text',
                        'label' => $this->l('Clé API'),
                        'name' => 'BERLIOZDEV_API_KEY_INPUT',
                        'desc' => $keyConfigured
                            ? $this->l('Une clé est déjà enregistrée (chiffrée). Laissez vide pour la conserver, ou saisissez une nouvelle clé bw_... pour la remplacer.')
                            : $this->l('Clé fournie par Berlioz (format bw_...).'),
                        'placeholder' => $keyConfigured ? '••••••••••••' : 'bw_...',
                        'required' => !$keyConfigured,
                    ],
                    [
                        'type' => 'text',
                        'label' => $this->l('URL de la plateforme'),
                        'name' => self::CONF_PLATFORM_URL,
                        'desc' => $this->l('Ne modifier que sur instruction de Berlioz.'),
                    ],
                ],
                'submit' => [
                    'title' => $this->l('Enregistrer'),
                    'name' => 'submitBerliozdevConfig',
                ],
                'buttons' => [
                    [
                        'type' => 'submit',
                        'title' => $this->l('Enregistrer et tester la connexion'),
                        'name' => 'submitBerliozdevTest',
                        'icon' => 'process-icon-refresh',
                        'class' => 'btn btn-default pull-right',
                    ],
                ],
            ],
        ];

        $storageForm = [
            'form' => [
                'legend' => [
                    'title' => $this->l('Votre stockage (facultatif)'),
                    'icon' => 'icon-cloud-upload',
                ],
                'description' => $this->l('Un bucket S3 à vous (AWS, OVH, Scaleway...) pour les copies de développement et les sauvegardes. Ses clés restent sur ce serveur : la plateforme Berlioz ne les reçoit jamais. Donnez-lui une clé limitée à ce bucket (lecture, écriture, suppression).'),
                'input' => [
                    [
                        'type' => 'text',
                        'label' => $this->l('Bucket'),
                        'name' => BerliozS3::CONF_BUCKET,
                    ],
                    [
                        'type' => 'text',
                        'label' => $this->l('Région'),
                        'name' => BerliozS3::CONF_REGION,
                        'desc' => $this->l('Exemples : eu-west-3 (AWS Paris), gra (OVH), fr-par (Scaleway).'),
                    ],
                    [
                        'type' => 'text',
                        'label' => $this->l('Adresse du service'),
                        'name' => BerliozS3::CONF_ENDPOINT,
                        'desc' => $this->l('Vide pour AWS. Sinon l\'adresse S3 de l\'hébergeur, en https (ex. https://s3.gra.io.cloud.ovh.net).'),
                    ],
                    [
                        'type' => 'text',
                        'label' => $this->l('Dossier'),
                        'name' => BerliozS3::CONF_PREFIX,
                        'desc' => $this->l('Facultatif : dossier du bucket où ranger les copies (ex. boutique).'),
                    ],
                    [
                        'type' => 'text',
                        'label' => $this->l('Clé d\'accès'),
                        'name' => BerliozS3::CONF_ACCESS_KEY,
                    ],
                    [
                        'type' => 'password',
                        'label' => $this->l('Clé secrète'),
                        'name' => 'BERLIOZDEV_S3_SECRET_KEY_INPUT',
                        'desc' => $secretConfigured
                            ? $this->l('Une clé secrète est déjà enregistrée (chiffrée). Laissez vide pour la conserver.')
                            : $this->l('Enregistrée chiffrée, jamais réaffichée.'),
                    ],
                ],
                'submit' => [
                    'title' => $this->l('Enregistrer le stockage'),
                    'name' => 'submitBerliozdevStorage',
                ],
                'buttons' => [
                    [
                        'type' => 'submit',
                        'title' => $this->l('Enregistrer et essayer le bucket'),
                        'name' => 'submitBerliozdevStorageTest',
                        'icon' => 'process-icon-refresh',
                        'class' => 'btn btn-default pull-right',
                    ],
                ],
            ],
        ];

        return $helper->generateForm([$form, $storageForm]);
    }

    /**
     * Chemin absolu du dossier d'administration (« /admin-xxx/ »), ou '' hors
     * back-office (l'index reste alors relatif, comme avant).
     */
    private static function adminBasePath()
    {
        if (!defined('_PS_ADMIN_DIR_')) {
            return '';
        }
        $base = defined('__PS_BASE_URI__') ? (string) __PS_BASE_URI__ : '/';

        return rtrim($base, '/') . '/' . basename(_PS_ADMIN_DIR_) . '/';
    }

    private function renderInfoPanel()
    {
        $lastHeartbeat = (int) Configuration::getGlobalValue(self::CONF_LAST_HEARTBEAT);
        $lastStatus = (string) Configuration::getGlobalValue(self::CONF_LAST_HB_STATUS);
        $endpoint = $this->getCallbackUrl();

        $rows = [
            [$this->l('Version du module'), self::MODULE_VERSION],
            [$this->l('Clé API'), $this->getApiKey() !== '' ? $this->l('configurée') : $this->l('non configurée')],
            [$this->l('Secret de rappel'), $this->getCallbackSecret() !== '' ? $this->l('configuré') : $this->l('non configuré')],
            [
                $this->l('Dernier heartbeat'),
                $lastHeartbeat > 0
                    ? date('Y-m-d H:i:s', $lastHeartbeat) . ($lastStatus !== '' ? ' (' . $lastStatus . ')' : '')
                    : $this->l('jamais'),
            ],
            [$this->l('Point d\'entrée plateforme'), $endpoint],
            [$this->l('Stockage'), $this->buildStorage()->isConfigured()
                ? $this->l('votre bucket ') . Configuration::getGlobalValue(BerliozS3::CONF_BUCKET)
                : $this->l('plateforme Berlioz')],
            [$this->l('Multiboutique'), Shop::isFeatureActive() ? $this->l('actif — configuration globale partagée') : $this->l('inactif')],
        ];

        $html = '<div class="panel"><h3><i class="icon icon-info"></i> ' . $this->l('État du connecteur') . '</h3><table class="table">';
        foreach ($rows as $row) {
            $html .= '<tr><td style="width:260px"><strong>' . htmlspecialchars($row[0]) . '</strong></td><td>'
                . htmlspecialchars($row[1]) . '</td></tr>';
        }
        $html .= '</table><p class="help-block">'
            . $this->l('Le heartbeat est déclenché automatiquement par le trafic de la boutique (au plus une fois par heure).')
            . '</p></div>';

        return $html;
    }

    /**
     * @return array{ok: bool, message: string}
     */
    private function testConnection()
    {
        $apiKey = $this->getApiKey();
        if ($apiKey === '') {
            return ['ok' => false, 'message' => $this->l('aucune clé API enregistrée.')];
        }
        try {
            $client = $this->buildClient();
            $result = $client->heartbeat(BerliozInventory::collect(self::MODULE_VERSION), $this->buildCallbackDescriptor());
            if ($result['ok']) {
                Configuration::updateGlobalValue(self::CONF_LAST_HEARTBEAT, (string) time());
                Configuration::updateGlobalValue(self::CONF_LAST_HB_STATUS, 'ok');

                return ['ok' => true, 'message' => 'ok'];
            }

            return [
                'ok' => false,
                'message' => 'HTTP ' . $result['status'] . ($result['error'] !== '' ? ' — ' . $result['error'] : ''),
            ];
        } catch (Throwable $e) {
            return ['ok' => false, 'message' => $e->getMessage()];
        } catch (Exception $e) {
            return ['ok' => false, 'message' => $e->getMessage()];
        }
    }

    /* ------------------------------------------------------------------ */
    /* Heartbeat throttlé sur actionDispatcher                             */
    /* ------------------------------------------------------------------ */

    /**
     * Déclenché à chaque dispatch front ; throttlé à 1 exécution/heure.
     * Ne doit JAMAIS casser la navigation : tout est enveloppé.
     */
    public function hookActionDispatcher($params)
    {
        try {
            if ($this->getApiKey() === '') {
                return;
            }
            // Auto-réparation : le self-upgrade du connecteur ne rejoue pas
            // install(), donc un site mis à jour vers >= 1.0.15 n'a ni le hook
            // du capteur navigateur ni le jeton. On les met en place ici, une
            // fois (idempotent, conditions vite fausses ensuite).
            $this->ensureBrowserCaptureReady();
            // 1. Remontée d'erreurs — throttle COURT (5 min), indépendant de
            //    l'inventaire horaire : les erreurs doivent remonter vite pour
            //    alimenter Tanguy (ps_log + journaux Monolog du back-office).
            $lastErr = (int) Configuration::getGlobalValue(self::CONF_LAST_ERRORSCAN);
            if (time() - $lastErr >= self::ERRORSCAN_INTERVAL) {
                Configuration::updateGlobalValue(self::CONF_LAST_ERRORSCAN, (string) time());
                try {
                    $this->forwardErrors();
                } catch (Throwable $e) {
                    // best effort
                } catch (Exception $e) {
                    // best effort
                }
            }
            // 2. Heartbeat / inventaire — throttle LONG (1 h).
            $last = (int) Configuration::getGlobalValue(self::CONF_LAST_HEARTBEAT);
            if (time() - $last < self::HEARTBEAT_INTERVAL) {
                return;
            }
            // Réserve le créneau immédiatement pour limiter les exécutions
            // concurrentes (fenêtre de course minime et sans gravité).
            Configuration::updateGlobalValue(self::CONF_LAST_HEARTBEAT, (string) time());
            // Hook ajouté en 1.1.1 (adresses IP du back-office) : la mise à jour
            // automatique ne rejoue pas install(). Vérifié au plus une fois par heure.
            if (!$this->isRegisteredInHook('displayBackOfficeHeader')) {
                $this->registerHook('displayBackOfficeHeader');
            }
            $this->runHeartbeat();
        } catch (Throwable $e) {
            // Silencieux : le connecteur ne doit pas impacter la boutique.
        } catch (Exception $e) {
            // Silencieux : le connecteur ne doit pas impacter la boutique.
        }
    }

    /**
     * Met en place le capteur navigateur si nécessaire (jeton + hook).
     * Idempotent et bon marché : les deux conditions deviennent fausses dès
     * qu'elles sont satisfaites. Couvre les sites passés en >= 1.0.15 par
     * self-upgrade (qui ne rejoue pas install()).
     */
    private function ensureBrowserCaptureReady()
    {
        try {
            if ($this->getBrowserToken() === '') {
                $key = $this->getApiKey();
                if ($key !== '') {
                    Configuration::updateGlobalValue(
                        self::CONF_BROWSER_TOKEN, hash('sha256', $key));
                }
            }
            $hook = BerliozCompat::footerHook();
            if (!$this->isRegisteredInHook($hook)) {
                $this->registerHook($hook);
            }
        } catch (Throwable $e) {
            // best effort
        } catch (Exception $e) {
            // best effort
        }
    }

    /**
     * Chaque page du back-office (1.6 à 9, pages Symfony comprises) : note
     * l'adresse IP de l'employé connecté. PrestaShop 9 ne journalise plus les
     * connexions dans ps_log. Écrit au plus une fois par jour et par
     * (employé, IP) : sans effet sensible sur le back-office.
     */
    public function hookDisplayBackOfficeHeader($params)
    {
        try {
            BerliozSecurity::recordBackOfficeVisit();
        } catch (Throwable $e) {
            // best effort
        } catch (Exception $e) {
            // best effort
        }

        return '';
    }

    /**
     * Injecte le capteur d'erreurs JavaScript en pied de page front.
     * Ne doit JAMAIS casser la page : tout est enveloppé, et un jeton absent
     * (module non rattaché) désactive simplement le capteur.
     */
    public function hookDisplayBeforeBodyClosingTag($params)
    {
        try {
            $token = $this->getBrowserToken();
            if ($token === '') {
                return '';
            }
            $url = rtrim($this->getPlatformUrl(), '/') . '/api/v1/ingest-browser';

            return BerliozBrowserBeacon::script($token, $url);
        } catch (Throwable $e) {
            return '';
        } catch (Exception $e) {
            return '';
        }
    }

    /**
     * PrestaShop 1.6 : même capteur via displayFooter (displayBeforeBodyClosingTag
     * n'existe qu'à partir de 1.7). Inactif en 1.7+ pour ne jamais l'injecter
     * deux fois.
     */
    public function hookDisplayFooter($params)
    {
        if (!BerliozCompat::isPs16()) {
            return '';
        }

        return $this->hookDisplayBeforeBodyClosingTag($params);
    }

    /** Envoie l'inventaire puis les erreurs en attente. */
    public function runHeartbeat()
    {
        $client = $this->buildClient();
        $result = $client->heartbeat(BerliozInventory::collect(self::MODULE_VERSION), $this->buildCallbackDescriptor());
        Configuration::updateGlobalValue(
            self::CONF_LAST_HB_STATUS,
            $result['ok'] ? 'ok' : 'http_' . $result['status']
        );
        if ($result['ok']) {
            $this->sendPendingLogs($client);
        }
    }

    /**
     * Remontée d'erreurs (hors heartbeat) : entrées ps_log severity >= 3 +
     * nouvelles lignes ERROR des journaux Monolog (var/logs) — c'est là que
     * Symfony écrit les 500 du back-office que ps_log ne voit pas.
     */
    public function forwardErrors()
    {
        $this->sendPendingLogs($this->buildClient());
        BerliozErrorCapture::scanLogFiles($this);
    }

    /**
     * Remonte les entrées de ps_log (severity >= 3) non encore envoyées.
     * Borne haute persistée en Configuration (avance seulement sur succès).
     */
    private function sendPendingLogs(BerliozApiClient $client)
    {
        $sinceId = (int) Configuration::getGlobalValue(self::CONF_LAST_LOG_ID);
        $rows = BerliozInventory::collectLogs($sinceId, self::LOGS_PER_HEARTBEAT);
        foreach ($rows as $row) {
            $result = $client->ingest(BerliozInventory::formatLogEvent($row));
            if (!$result['ok']) {
                break; // on réessaiera au prochain heartbeat
            }
            Configuration::updateGlobalValue(self::CONF_LAST_LOG_ID, (string) (int) $row['id_log']);
        }
    }

    /* ------------------------------------------------------------------ */
    /* Accès configuration                                                 */
    /* ------------------------------------------------------------------ */

    public function getPlatformUrl()
    {
        $url = (string) Configuration::getGlobalValue(self::CONF_PLATFORM_URL);
        return ($url !== '') ? $url : self::DEFAULT_PLATFORM_URL;
    }

    public function buildClient()
    {
        return new BerliozApiClient($this->getPlatformUrl(), $this->getApiKey());
    }

    /**
     * Clé API en clair. Stockée chiffrée via PhpEncryption (clé _NEW_COOKIE_KEY_
     * de l'installation) quand disponible, sinon via le repli OpenSSL de
     * BerliozCompat (PrestaShop 1.6 sans _NEW_COOKIE_KEY_), jamais en
     * clair.
     */
    public function getApiKey()
    {
        return $this->readEncryptedConfig(self::CONF_API_KEY);
    }

    /**
     * @return bool false si la clé n'a pas pu être chiffrée (rien n'est enregistré)
     */
    public function storeApiKey($apiKey)
    {
        if (!$this->storeEncryptedConfig(self::CONF_API_KEY, $apiKey)) {
            return false;
        }
        // Jeton navigateur = SHA256 de la clé (non sensible, non réversible),
        // persisté en clair pour être lisible sans déchiffrement à chaque
        // rendu de page (hook du capteur JS).
        Configuration::updateGlobalValue(
            self::CONF_BROWSER_TOKEN,
            $apiKey !== '' ? hash('sha256', $apiKey) : ''
        );

        return true;
    }

    /** Jeton public de site pour le capteur navigateur ('' si non configuré). */
    public function getBrowserToken()
    {
        return (string) Configuration::getGlobalValue(self::CONF_BROWSER_TOKEN);
    }

    /* ------------------------------------------------------------------ */
    /* Secret de rappel (authentification des appels entrants)            */
    /* ------------------------------------------------------------------ */

    /**
     * Secret de rappel en clair, ou '' s'il n'a jamais été généré.
     * Généré par le module, transmis à la plateforme via le heartbeat, et
     * utilisé pour vérifier le HMAC des requêtes entrantes (la plateforme ne
     * conserve de la clé API qu'un hash et ne peut donc pas signer avec).
     */
    public function getCallbackSecret()
    {
        return $this->readEncryptedConfig(self::CONF_CALLBACK_SECRET);
    }

    /**
     * Retourne le secret de rappel, en le générant au premier besoin
     * (64 hex = 32 octets aléatoires). Jamais régénéré s'il existe déjà.
     */
    public function ensureCallbackSecret()
    {
        $existing = $this->getCallbackSecret();
        if ($existing !== '') {
            return $existing;
        }
        $secret = bin2hex(BerliozCompat::randomBytes(32));
        if (!$this->storeEncryptedConfig(self::CONF_CALLBACK_SECRET, $secret)) {
            // Sans chiffrement, pas de secret : aucune requête entrante acceptée
            return '';
        }

        return $secret;
    }

    /**
     * URL absolue du contrôleur front api sur la boutique principale
     * (même construction que la ligne « Point d'entrée plateforme » du
     * panneau d'état, épinglée sur la boutique par défaut).
     */
    public function getCallbackUrl()
    {
        $link = ($this->context !== null && isset($this->context->link) && $this->context->link !== null)
            ? $this->context->link
            : new Link();
        $idShop = (int) Configuration::get('PS_SHOP_DEFAULT');

        return $link->getModuleLink($this->name, 'api', [], true, null, $idShop > 0 ? $idShop : null);
    }

    /**
     * Bloc "callback" du heartbeat : {url, secret}. Le secret transite en
     * clair (transport HTTPS) ; la plateforme le stocke pour signer ses
     * appels entrants vers le point d'entrée.
     *
     * @return array{url: string, secret: string}
     */
    public function buildCallbackDescriptor()
    {
        return [
            'url' => $this->getCallbackUrl(),
            'secret' => $this->ensureCallbackSecret(),
        ];
    }

    /* ------------------------------------------------------------------ */
    /* Stockage chiffré : PhpEncryption / _NEW_COOKIE_KEY_ (encv1:) quand   */
    /* disponible, sinon repli OpenSSL de BerliozCompat (encv2:).          */
    /* ------------------------------------------------------------------ */

    private function readEncryptedConfig($confKey)
    {
        $stored = (string) Configuration::getGlobalValue($confKey);
        if ($stored === '') {
            return '';
        }
        if (strpos($stored, self::ENC_PREFIX) === 0) {
            $cipher = substr($stored, strlen(self::ENC_PREFIX));
            try {
                if (class_exists('PhpEncryption') && defined('_NEW_COOKIE_KEY_')) {
                    $encryptor = new PhpEncryption(_NEW_COOKIE_KEY_);
                    $plain = $encryptor->decrypt($cipher);
                    if (is_string($plain) && $plain !== '') {
                        return $plain;
                    }
                }
            } catch (Throwable $e) {
                // Déchiffrement impossible : valeur considérée absente.
            } catch (Exception $e) {
                // Déchiffrement impossible : valeur considérée absente.
            }

            return '';
        }
        if (strpos($stored, self::ENC_PREFIX_V2) === 0) {
            try {
                return BerliozCompat::decrypt(substr($stored, strlen(self::ENC_PREFIX_V2)));
            } catch (Throwable $e) {
                return '';
            } catch (Exception $e) {
                return '';
            }
        }

        // Valeur en clair laissée par une version antérieure à 1.4.0 :
        // chiffrée au passage dès que le chiffrement est disponible.
        $this->storeEncryptedConfig($confKey, $stored);

        return $stored;
    }

    /**
     * @return bool false si aucun chiffrement n'est disponible : rien n'est
     *              alors enregistré
     */
    private function storeEncryptedConfig($confKey, $plain)
    {
        if ($plain === '') {
            Configuration::updateGlobalValue($confKey, '');

            return true;
        }
        $value = $plain;
        try {
            if (class_exists('PhpEncryption') && defined('_NEW_COOKIE_KEY_')) {
                $encryptor = new PhpEncryption(_NEW_COOKIE_KEY_);
                $cipher = $encryptor->encrypt($plain);
                if (is_string($cipher) && $cipher !== '') {
                    $value = self::ENC_PREFIX . $cipher;
                }
            }
        } catch (Throwable $e) {
            // Repli ci-dessous.
        } catch (Exception $e) {
            // Repli ci-dessous.
        }
        if ($value === $plain) {
            // PrestaShop 1.6 sans _NEW_COOKIE_KEY_ : repli OpenSSL.
            try {
                $cipher = BerliozCompat::encrypt($plain);
                if ($cipher !== '') {
                    $value = self::ENC_PREFIX_V2 . $cipher;
                }
            } catch (Throwable $e) {
                // Chiffrement impossible : rien n'est enregistré.
            } catch (Exception $e) {
                // Chiffrement impossible : rien n'est enregistré.
            }
        }
        if ($value === $plain) {
            // Jamais de secret en clair en base : sans chiffrement, le module
            // reste non configuré plutôt que d'exposer la clé ou le secret.
            return false;
        }
        Configuration::updateGlobalValue($confKey, $value);

        return true;
    }
}
