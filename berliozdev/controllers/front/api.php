<?php
/**
 * Berlioz Dev — point d'entrée des commandes de la plateforme.
 *
 * URL : index.php?fc=module&module=berliozdev&controller=api
 *
 * Sécurité : chaque requête (POST uniquement) doit porter
 *   X-Berlioz-Timestamp : secondes Unix (±300 s)
 *   X-Berlioz-Signature : HMAC-SHA256(timestamp . "." . corpsBrut, secret de rappel)
 * Le secret de rappel est généré par le module et transmis à la plateforme au
 * heartbeat. Toute requête non signée (ou reçue avant qu'un secret n'existe)
 * reçoit un 404 générique sans aucune information.
 *
 * Actions (champ JSON "action") : ping, inventory, export_step, storage,
 * apply_changeset, rollback, health, block_ips...
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozdevApiModuleFrontController extends ModuleFrontController
{
    /**
     * On court-circuite l'init front classique (thème, panier, maintenance,
     * redirections) : cette API doit répondre même boutique en maintenance.
     */
    public function init()
    {
        $this->processApi();
        exit;
    }

    private function processApi()
    {
        if ((isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : '') !== 'POST') {
            $this->denyGeneric();
        }

        $rawBody = (string) file_get_contents('php://input');

        $module = ($this->module instanceof Berliozdev)
            ? $this->module
            : Module::getInstanceByName('berliozdev');
        if (!$module instanceof Berliozdev || !$module->active) {
            $this->denyGeneric();
        }

        // Secret de rappel échangé au heartbeat ; jamais généré ici : tant
        // qu'aucun secret n'existe, aucune requête entrante n'est acceptée.
        $secret = $module->getCallbackSecret();
        $timestamp = isset($_SERVER['HTTP_X_BERLIOZ_TIMESTAMP']) ? (string) $_SERVER['HTTP_X_BERLIOZ_TIMESTAMP'] : null;
        $nonce = isset($_SERVER['HTTP_X_BERLIOZ_NONCE']) ? (string) $_SERVER['HTTP_X_BERLIOZ_NONCE'] : null;
        $signature = isset($_SERVER['HTTP_X_BERLIOZ_SIGNATURE_V2']) ? (string) $_SERVER['HTTP_X_BERLIOZ_SIGNATURE_V2'] : null;

        if ($secret === '' || !BerliozAuth::verifyV2($timestamp, $nonce, $signature, $rawBody, $secret)) {
            $this->denyGeneric();
        }
        // Signature valide : le nonce ne doit jamais avoir servi (requête rejouée)
        $nonces = new BerliozNonceStore(BerliozCompat::dataDir('nonces'));
        if (!$nonces->claim($nonce)) {
            $this->denyGeneric();
        }

        $payload = json_decode($rawBody, true);
        if (!is_array($payload) || !isset($payload['action']) || !is_string($payload['action'])) {
            $this->json(400, ['ok' => false, 'error' => 'bad_request']);
        }

        try {
            switch ($payload['action']) {
                case 'ping':
                    $this->json(200, [
                        'ok' => true,
                        'module_version' => Berliozdev::MODULE_VERSION,
                        'ps_version' => _PS_VERSION_,
                        'php_version' => PHP_VERSION,
                        'shops' => BerliozInventory::shops(),
                    ]);
                    // no break (json() termine)
                case 'inventory':
                    $this->json(200, [
                        'ok' => true,
                        'inventory' => BerliozInventory::collect(Berliozdev::MODULE_VERSION),
                    ]);
                    // no break
                case 'export_step':
                    $exporter = new BerliozExporter();
                    $result = $exporter->step($payload, $module->buildClient(), $module->buildStorage());
                    $status = isset($result['status']) ? (int) $result['status'] : 200;
                    unset($result['status']);
                    $this->json($status, $result);
                    // no break
                case 'storage':
                    $result = $module->buildStorage()->run($payload);
                    $status = (int) (isset($result['status']) ? $result['status'] : 200);
                    unset($result['status']);
                    $this->json($status, $result);
                    // no break (json() termine)
                case 'apply_changeset':
                    $applier = new BerliozChangesetApplier();
                    $result = $applier->apply($payload);
                    $status = (int) (isset($result['status']) ? $result['status'] : 200);
                    unset($result['status']);
                    $this->json($status, $result);
                    // no break
                case 'file_hashes':
                    $applier = new BerliozChangesetApplier();
                    $paths = isset($payload['paths']) && is_array($payload['paths'])
                        ? $payload['paths'] : [];
                    $result = $applier->fileHashes($paths);
                    $status = (int) (isset($result['status']) ? $result['status'] : 200);
                    unset($result['status']);
                    $this->json($status, $result);
                    // no break (json() termine)
                case 'rollback':
                    $applier = new BerliozChangesetApplier();
                    $result = $applier->rollback((string) (isset($payload['changeset_id']) ? $payload['changeset_id'] : ''));
                    $status = (int) (isset($result['status']) ? $result['status'] : 200);
                    unset($result['status']);
                    $this->json($status, $result);
                    // no break
                case 'upgrade_module':
                    $upgrader = new BerliozModuleUpgrader();
                    $result = $upgrader->apply($payload);
                    $status = (int) (isset($result['status']) ? $result['status'] : 200);
                    unset($result['status']);
                    $this->json($status, $result);
                    // no break (json() termine)
                case 'backoffice_op':
                    $result = BerliozBackoffice::run($payload);
                    $status = (int) (isset($result['status']) ? $result['status'] : 200);
                    unset($result['status']);
                    $this->json($status, $result);
                    // no break (json() termine)
                case 'sitemap_setup':
                    $result = BerliozSitemap::setup($payload);
                    $status = (int) (isset($result['status']) ? $result['status'] : 200);
                    unset($result['status']);
                    $this->json($status, $result);
                    // no break (json() termine)
                case 'sitemap_status':
                    $result = BerliozSitemap::status($payload);
                    $status = (int) (isset($result['status']) ? $result['status'] : 200);
                    unset($result['status']);
                    $this->json($status, $result);
                    // no break (json() termine)
                case 'integrity_scan':
                    $since = (int) (isset($payload['since']) ? $payload['since'] : 0);
                    $this->json(200, ['ok' => true] + BerliozIntegrity::scan($since));
                    // no break (json() termine)
                case 'block_ips':
                    $result = BerliozIpBlock::run($payload);
                    $this->json(200, ['ok' => true] + $result);
                    // no break (json() termine)
                case 'health':
                    $this->json(200, ['ok' => true, 'health' => BerliozHealthCheck::run()]);
                    // no break
                default:
                    $this->json(400, ['ok' => false, 'error' => 'unknown_action']);
            }
        } catch (Throwable $e) {
            // La requête est authentifiée : le détail de l'erreur est utile
            // à la plateforme pour le diagnostic.
            $this->json(500, [
                'ok' => false,
                'error' => 'internal_error',
                'type' => get_class($e),
                'message' => $e->getMessage(),
            ]);
        } catch (Exception $e) {
            // La requête est authentifiée : le détail de l'erreur est utile
            // à la plateforme pour le diagnostic.
            $this->json(500, [
                'ok' => false,
                'error' => 'internal_error',
                'type' => get_class($e),
                'message' => $e->getMessage(),
            ]);
        }
    }

    /** 404 générique : aucune fuite d'information sans signature valide. */
    private function denyGeneric()
    {
        http_response_code(404);
        header('Content-Type: text/plain; charset=utf-8');
        echo 'Not Found';
        exit;
    }

    private function json($status, array $data)
    {
        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }
}
