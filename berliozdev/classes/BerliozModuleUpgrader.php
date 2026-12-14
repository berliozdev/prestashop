<?php
/**
 * Berlioz Dev — mise à jour d'un module tiers (action upgrade_module).
 *
 * Piloté par la plateforme après validation explicite du client :
 * 1. télécharge le zip du module depuis l'URL fournie (S3 présigné) et
 *    vérifie son empreinte SHA-256 (chaîne d'approvisionnement contrôlée
 *    par la plateforme) ;
 * 2. sauvegarde intégrale du module actuel (fichiers + version en base) ;
 * 3. remplace les fichiers puis exécute le cycle d'upgrade PrestaShop
 *    (scripts upgrade/*.php via Module::runUpgradeModule) ;
 * 4. health check ; tout échec -> restauration complète automatique.
 *
 * AUTO-MISE À JOUR DU CONNECTEUR (name === 'berliozdev') : chemin dédié et
 * sûr — on remplace les fichiers puis on aligne la version en base par SQL,
 * mais on NE ré-instancie JAMAIS le module dans la requête courante (cela
 * chargerait le nouveau code par-dessus l'ancien déjà en mémoire → plantage).
 * Tout le code berliozdev nécessaire est déjà chargé avant le swap ; après le
 * swap la requête ne fait que des opérations fichier + SQL + opcache, puis
 * json() termine (exit). Le prochain heartbeat tourne sur le nouveau code et
 * remonte l'état de santé. Les modules tiers gardent le cycle d'upgrade
 * PrestaShop complet + health check en requête.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozModuleUpgrader
{
    /** Taille max du zip accepté (Mo). */
    const MAX_ZIP_BYTES = 52428800;

    const WORK_DIR = _PS_ROOT_DIR_ . '/var/berliozdev/upgrade';

    /** Sauvegardes conservées après une mise à jour réussie (les plus récentes). */
    const KEEP_BACKUPS = 3;

    /**
     * Applique une mise à jour de module.
     *
     * @param array $payload {module_name, zip_url, sha256, expected_version}
     *
     * @return array Résultat avec clé 'status' (code HTTP)
     */
    public function apply(array $payload)
    {
        $name = (string) (isset($payload['module_name']) ? $payload['module_name'] : '');
        $zipUrl = (string) (isset($payload['zip_url']) ? $payload['zip_url'] : '');
        $sha256 = strtolower((string) (isset($payload['sha256']) ? $payload['sha256'] : ''));
        $expected = (string) (isset($payload['expected_version']) ? $payload['expected_version'] : '');

        if (!preg_match('/^[a-z0-9_]+$/', $name)) {
            return ['status' => 400, 'ok' => false, 'error' => 'bad_module_name'];
        }
        // Auto-mise à jour du connecteur : chemin sûr dédié (cf. en-tête).
        $isSelf = ($name === 'berliozdev');
        if ($zipUrl === '' || !preg_match('/^[a-f0-9]{64}$/', $sha256)) {
            return ['status' => 400, 'ok' => false, 'error' => 'bad_request'];
        }
        $moduleDir = _PS_MODULE_DIR_ . $name;
        if (!is_dir($moduleDir)) {
            return ['status' => 404, 'ok' => false, 'error' => 'module_not_installed'];
        }

        BerliozCompat::dataDir('upgrade');
        if (!is_dir(self::WORK_DIR)) {
            return ['status' => 500, 'ok' => false, 'error' => 'workdir_unwritable'];
        }

        $previousVersion = $this->dbVersion($name);
        $zipPath = self::WORK_DIR . '/' . $name . '.zip';
        $backupDir = self::WORK_DIR . '/backup_' . $name . '_' . time();

        // 1. Téléchargement + vérification d'empreinte
        $error = $this->download($zipUrl, $zipPath);
        if ($error !== null) {
            return ['status' => 502, 'ok' => false, 'error' => 'download_failed', 'detail' => $error];
        }
        if (strtolower((string) hash_file('sha256', $zipPath)) !== $sha256) {
            @unlink($zipPath);
            return ['status' => 409, 'ok' => false, 'error' => 'sha256_mismatch'];
        }

        // 2. Le zip doit contenir le répertoire du module à sa racine
        $zip = new ZipArchive();
        if ($zip->open($zipPath) !== true) {
            @unlink($zipPath);
            return ['status' => 400, 'ok' => false, 'error' => 'bad_zip'];
        }
        $first = (string) $zip->getNameIndex(0);
        if (strpos($first, $name . '/') !== 0) {
            $zip->close();
            @unlink($zipPath);
            return ['status' => 409, 'ok' => false,
                'error' => 'zip_module_mismatch',
                'detail' => 'racine du zip: ' . $first];
        }

        // 3. Sauvegarde par déplacement (rapide, restaurable)
        if (!@rename($moduleDir, $backupDir)) {
            $zip->close();
            @unlink($zipPath);
            return ['status' => 500, 'ok' => false, 'error' => 'backup_failed'];
        }

        // 4. Extraction puis cycle d'upgrade PrestaShop
        try {
            if (!$zip->extractTo(_PS_MODULE_DIR_)) {
                throw new RuntimeException('extract_failed');
            }
            $zip->close();

            // Contrôle de version des NOUVEAUX fichiers (lecture + regex, sans
            // charger aucune classe) — commun self et tiers.
            $newVersion = $this->fileVersion($name);
            if ($expected !== '' && $newVersion !== null
                    && version_compare($newVersion, $expected, '<')) {
                throw new RuntimeException('version_after_upgrade: ' . $newVersion);
            }

            if ($isSelf) {
                // Connecteur : surtout NE PAS ré-instancier le module ici.
                // On aligne la version en base par SQL brut, on purge l'opcache
                // pour que la requête suivante charge le nouveau code, et le
                // prochain heartbeat fera le contrôle de santé réel.
                if ($newVersion !== null) {
                    $this->setDbVersion($name, $newVersion);
                }
                $this->clearCaches();
                $health = ['ok' => true,
                    'note' => 'self-upgrade : santé vérifiée au prochain heartbeat'];
            } else {
                $this->runPrestashopUpgrade($name);
                $this->clearCaches();

                $health = BerliozHealthCheck::run();
                if (isset($health['ok']) && $health['ok'] === false) {
                    throw new RuntimeException('health_check_failed');
                }
            }
        } catch (Throwable $e) {
            // Restauration complète : fichiers + version en base
            self::removeDir($moduleDir);
            @rename($backupDir, $moduleDir);
            if ($previousVersion !== null) {
                $this->setDbVersion($name, $previousVersion);
            }
            $this->clearCaches();
            @unlink($zipPath);

            return ['status' => 500, 'ok' => false, 'error' => 'upgrade_failed',
                'detail' => $e->getMessage(), 'rolled_back' => true];
        } catch (Exception $e) {
            // Restauration complète : fichiers + version en base
            self::removeDir($moduleDir);
            @rename($backupDir, $moduleDir);
            if ($previousVersion !== null) {
                $this->setDbVersion($name, $previousVersion);
            }
            $this->clearCaches();
            @unlink($zipPath);

            return ['status' => 500, 'ok' => false, 'error' => 'upgrade_failed',
                'detail' => $e->getMessage(), 'rolled_back' => true];
        }

        @unlink($zipPath);
        self::purgeBackups(self::WORK_DIR);
        $version = $this->dbVersion($name);

        return [
            'status' => 200,
            'ok' => true,
            'module' => $name,
            'previous_version' => $previousVersion,
            'version' => ($version !== null) ? $version : $this->fileVersion($name),
            'backup' => basename($backupDir),
            'health' => $health,
        ];
    }

    /** Télécharge l'URL vers $dest ; message d'erreur ou null */
    private function download($url, $dest)
    {
        $fh = @fopen($dest, 'wb');
        if ($fh === false) {
            return 'destination unwritable';
        }
        $curl = curl_init($url);
        curl_setopt_array($curl, [
            CURLOPT_FILE => $fh,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_MAXREDIRS => 5,
            CURLOPT_TIMEOUT => 120,
            CURLOPT_FAILONERROR => true,
            CURLOPT_MAXFILESIZE => self::MAX_ZIP_BYTES,
        ]);
        $ok = curl_exec($curl);
        $error = $ok ? null : (curl_error($curl) ?: 'download error');
        curl_close($curl);
        fclose($fh);
        if ($error !== null) {
            @unlink($dest);
        }

        return $error;
    }

    /** Exécute le cycle d'upgrade PrestaShop du module (best effort) */
    private function runPrestashopUpgrade($name)
    {
        try {
            // Purge le cache d'instances pour recharger le nouveau fichier
            if (method_exists('Module', 'getInstanceByName')) {
                $module = Module::getInstanceByName($name);
                if ($module instanceof Module) {
                    self::prepareForUpgrade($module, $this->dbVersion($name));
                    if (Module::initUpgradeModule($module)) {
                        $module->runUpgradeModule();
                    }
                }
            }
        } catch (Throwable $e) {
            // Les scripts d'upgrade ont pu échouer partiellement : on aligne
            // au minimum la version en base sur celle du fichier principal.
        } catch (Exception $e) {
            // Les scripts d'upgrade ont pu échouer partiellement : on aligne
            // au minimum la version en base sur celle du fichier principal.
        }
        $fileVersion = $this->fileVersion($name);
        if ($fileVersion !== null && $this->dbVersion($name) !== $fileVersion) {
            $this->setDbVersion($name, $fileVersion);
        }
    }

    /**
     * Renseigne ce que Module::initUpgradeModule attend : installed et
     * database_version ne sont remplis que par Module::getModulesOnDisk, pas
     * par getInstanceByName. Sans eux, initUpgradeModule ne voit jamais de
     * mise à jour : les scripts upgrade/*.php ne tournaient pas et seule la
     * version en base était alignée (constaté le 2026-12-01 avec
     * berlioz_2fa 1.0.1 -> 1.0.2).
     *
     * @param Module $module
     * @param string|null $dbVersion version inscrite en base avant la mise à jour
     */
    public static function prepareForUpgrade($module, $dbVersion)
    {
        if ($dbVersion === null || $dbVersion === '') {
            return;
        }
        $module->installed = true;
        $module->database_version = $dbVersion;
    }

    /** Version déclarée dans la table module, null si absente */
    private function dbVersion($name)
    {
        try {
            $value = Db::getInstance()->getValue(
                'SELECT version FROM `' . _DB_PREFIX_ . 'module` '
                . "WHERE name = '" . pSQL($name) . "'");

            return ($value !== false && $value !== null) ? (string) $value : null;
        } catch (Throwable $e) {
            return null;
        } catch (Exception $e) {
            return null;
        }
    }

    private function setDbVersion($name, $version)
    {
        try {
            Db::getInstance()->execute(
                'UPDATE `' . _DB_PREFIX_ . "module` SET version = '"
                . pSQL($version) . "' WHERE name = '" . pSQL($name) . "'");
        } catch (Throwable $e) {
            // best effort
        } catch (Exception $e) {
            // best effort
        }
    }

    /** Version déclarée dans le fichier principal du module (regex, sans exécuter) */
    private function fileVersion($name)
    {
        $main = _PS_MODULE_DIR_ . $name . '/' . $name . '.php';
        $content = @file_get_contents($main, false, null, 0, 65536);
        if ($content === false) {
            return null;
        }
        if (preg_match('/\$this->version\s*=\s*[\'"]([0-9.]+)[\'"]/', $content, $m)) {
            return $m[1];
        }
        // berliozdev déclare sa version via une constante (self::MODULE_VERSION)
        if (preg_match('/MODULE_VERSION\s*=\s*[\'"]([0-9.]+)[\'"]/', $content, $m)) {
            return $m[1];
        }

        return null;
    }

    private function clearCaches()
    {
        try {
            if (function_exists('opcache_reset')) {
                @opcache_reset();
            }
            Cache::clean('Module::*');
        } catch (Throwable $e) {
            // best effort
        } catch (Exception $e) {
            // best effort
        }
    }

    /**
     * Supprime les anciennes sauvegardes (backup_<module>_<date>), tous
     * modules confondus, en gardant les KEEP_BACKUPS plus récentes : elles
     * s'accumulaient sans limite, une par mise à jour.
     *
     * @return int Nombre de sauvegardes supprimées
     */
    public static function purgeBackups($workDir, $keep = self::KEEP_BACKUPS)
    {
        $dirs = [];
        foreach ((array) @glob($workDir . '/backup_*', GLOB_ONLYDIR) as $dir) {
            if (preg_match('/^backup_[a-z0-9_]+_(\d+)$/', basename($dir), $m)) {
                $dirs[$dir] = (int) $m[1];
            }
        }
        arsort($dirs);
        $removed = 0;
        foreach (array_slice(array_keys($dirs), max(0, (int) $keep)) as $dir) {
            self::removeDir($dir);
            ++$removed;
        }

        return $removed;
    }

    private static function removeDir($dir)
    {
        if (!is_dir($dir)) {
            return;
        }
        $items = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($items as $item) {
            $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }
        @rmdir($dir);
    }
}
