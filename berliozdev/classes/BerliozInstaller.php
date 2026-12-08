<?php
/**
 * Berlioz Dev — installation/désinstallation des modules de la BIBLIOTHÈQUE
 * Berlioz (préfixe `berlioz_`).
 *
 * Principe « faire, pas recommander » : plutôt que de dire au client
 * d'installer tel module, Berlioz déploie ses PROPRES modules, développés et
 * signés par nous, depuis notre chaîne d'approvisionnement fermée (S3 +
 * sha256, comme le connecteur). Piloté par le rail back-office
 * (op `install_module` / `uninstall_module`).
 *
 * Garde-fou DUR : on n'installe QUE des modules `berlioz_*` (jamais un module
 * externe non vérifié), et JAMAIS le connecteur `berliozdev` (géré par son
 * propre chemin de self-upgrade).
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozInstaller
{
    const WORK_DIR = _PS_ROOT_DIR_ . '/var/berliozdev/install';
    const LIBRARY_PREFIX = 'berlioz_';
    const CONNECTOR = 'berliozdev';

    /** Modules officiels ADOPTÉS : liste FERMÉE, distribués par notre chaîne
     * signée. Doit rester alignée sur ADOPTED_MODULES (module_updates.py). */
    const ADOPTED_MODULES = ['autoupgrade', 'gsitemap'];

    /** Modules tiers de double authentification REMPLACÉS par berlioz_2fa :
     * liste FERMÉE. La plateforme peut les désinstaller (sans supprimer leurs
     * fichiers) puis les réinstaller depuis ces fichiers en cas d'annulation.
     * Doit rester alignée sur REPLACED_TWOFA_MODULES (module_updates.py). */
    const REPLACED_TWOFA_MODULES = ['admintwofa'];

    public static function isReplacedTwofaModule($name)
    {
        return in_array($name, self::REPLACED_TWOFA_MODULES, true);
    }

    /** Module de la bibliothèque Berlioz (nos modules maison). */
    public static function isLibraryModule($name)
    {
        return strpos($name, self::LIBRARY_PREFIX) === 0
            && $name !== self::CONNECTOR;
    }

    /** Installable par la plateforme : bibliothèque OU officiel adopté.
     * Jamais un module externe arbitraire. */
    public static function isInstallableModule($name)
    {
        return self::isLibraryModule($name)
            || in_array($name, self::ADOPTED_MODULES, true);
    }

    /**
     * Installe un module bibliothèque (téléchargé depuis notre S3 signé).
     *
     * @param array $params {module_name, zip_url, sha256}
     */
    public static function install(array $params)
    {
        $name = (string) (isset($params['module_name']) ? $params['module_name'] : '');
        $zipUrl = (string) (isset($params['zip_url']) ? $params['zip_url'] : '');
        $sha256 = strtolower((string) (isset($params['sha256']) ? $params['sha256'] : ''));

        if (!preg_match('/^[a-zA-Z0-9_]+$/', $name)
                || !self::isInstallableModule($name)) {
            return ['ok' => false, 'status' => 403, 'error' => 'not_installable_module'];
        }
        if ($zipUrl === '' || strlen($sha256) !== 64) {
            return ['ok' => false, 'status' => 400, 'error' => 'invalid_package'];
        }
        if (Module::isInstalled($name)) {
            // Déjà présent : idempotent, on s'assure juste qu'il est actif.
            if (!Module::isEnabled($name)) {
                $m = Module::getInstanceByName($name);
                if ($m) {
                    $m->enable();
                }
            }
            return ['ok' => true, 'status' => 200, 'module' => $name,
                'installed' => true, 'noop' => true];
        }

        BerliozCompat::dataDir('install');
        if (!is_dir(self::WORK_DIR)) {
            return ['ok' => false, 'status' => 500, 'error' => 'workdir_unwritable'];
        }
        $zipPath = self::WORK_DIR . '/' . $name . '.zip';
        $moduleDir = _PS_MODULE_DIR_ . $name;

        // 1. Téléchargement + empreinte.
        $data = BerliozApiClient::download($zipUrl);
        if ($data === false) {
            return ['ok' => false, 'status' => 502, 'error' => 'download_failed'];
        }
        if (@file_put_contents($zipPath, $data) === false) {
            return ['ok' => false, 'status' => 500, 'error' => 'write_failed'];
        }
        if (strtolower((string) hash_file('sha256', $zipPath)) !== $sha256) {
            @unlink($zipPath);
            return ['ok' => false, 'status' => 409, 'error' => 'sha256_mismatch'];
        }

        // 2. Le zip doit contenir le répertoire du module à sa racine.
        $zip = new ZipArchive();
        if ($zip->open($zipPath) !== true) {
            @unlink($zipPath);
            return ['ok' => false, 'status' => 400, 'error' => 'bad_zip'];
        }
        if (strpos((string) $zip->getNameIndex(0), $name . '/') !== 0) {
            $zip->close();
            @unlink($zipPath);
            return ['ok' => false, 'status' => 409, 'error' => 'zip_module_mismatch'];
        }

        // 3. Répertoire propre (retire un éventuel reliquat non installé).
        if (is_dir($moduleDir)) {
            self::rrmdir($moduleDir);
        }

        // 4. Extraction + installation, rollback (suppression) en cas d'échec.
        try {
            if (!$zip->extractTo(_PS_MODULE_DIR_)) {
                throw new RuntimeException('extract_failed');
            }
            $zip->close();
            @unlink($zipPath);

            $module = Module::getInstanceByName($name);
            if (!$module) {
                throw new RuntimeException('load_failed');
            }
            if (!$module->install()) {
                throw new RuntimeException('install_failed');
            }
            $health = class_exists('BerliozHealthCheck')
                ? BerliozHealthCheck::run() : ['ok' => true, 'skipped' => true];
            if (empty($health['ok'])) {
                // Santé KO -> on désinstalle et on retire.
                try {
                    $module->disable();
                    $module->uninstall();
                } catch (Throwable $e) {
                } catch (Exception $e) {
                }
                self::rrmdir($moduleDir);
                return ['ok' => false, 'status' => 500,
                    'error' => 'health_check_failed', 'health' => $health,
                    'rolled_back' => true];
            }
        } catch (Throwable $e) {
            if (is_dir($moduleDir)) {
                self::rrmdir($moduleDir);
            }
            @unlink($zipPath);
            return ['ok' => false, 'status' => 500, 'error' => 'install_failed',
                'message' => $e->getMessage(), 'rolled_back' => true];
        } catch (Exception $e) {
            if (is_dir($moduleDir)) {
                self::rrmdir($moduleDir);
            }
            @unlink($zipPath);
            return ['ok' => false, 'status' => 500, 'error' => 'install_failed',
                'message' => $e->getMessage(), 'rolled_back' => true];
        }

        return [
            'ok' => true, 'status' => 200, 'module' => $name, 'installed' => true,
            'version' => self::fileVersion($name),
            'undo' => ['op' => 'uninstall_module',
                'params' => ['module_name' => $name]],
        ];
    }

    /**
     * Désinstalle un module bibliothèque (annulation d'une install).
     *
     * @param array $params {module_name}
     */
    public static function uninstall(array $params)
    {
        $name = (string) (isset($params['module_name']) ? $params['module_name'] : (isset($params['module']) ? $params['module'] : ''));
        if (self::isReplacedTwofaModule($name)) {
            return self::uninstallReplaced($name);
        }
        if (!self::isInstallableModule($name)) {
            return ['ok' => false, 'status' => 403, 'error' => 'not_installable_module'];
        }
        if (!Module::isInstalled($name)) {
            return ['ok' => true, 'status' => 200, 'module' => $name,
                'installed' => false, 'noop' => true];
        }
        $module = Module::getInstanceByName($name);
        if ($module) {
            try {
                $module->disable();
                $module->uninstall();
            } catch (Throwable $e) {
                return ['ok' => false, 'status' => 500,
                    'error' => 'uninstall_failed', 'message' => $e->getMessage()];
            } catch (Exception $e) {
                return ['ok' => false, 'status' => 500,
                    'error' => 'uninstall_failed', 'message' => $e->getMessage()];
            }
        }
        $moduleDir = _PS_MODULE_DIR_ . $name;
        if (is_dir($moduleDir)) {
            self::rrmdir($moduleDir);
        }

        return ['ok' => true, 'status' => 200, 'module' => $name,
            'installed' => false];
    }

    /**
     * Désinstalle un module tiers de double authentification remplacé par
     * berlioz_2fa. Ses fichiers RESTENT sur le serveur (ce n'est pas notre
     * code) : l'annulation le réinstalle depuis eux (reinstall_module).
     */
    private static function uninstallReplaced($name)
    {
        if (!Module::isInstalled($name)) {
            return ['ok' => true, 'status' => 200, 'module' => $name,
                'installed' => false, 'noop' => true];
        }
        $module = Module::getInstanceByName($name);
        if (!$module) {
            return ['ok' => false, 'status' => 500, 'error' => 'load_failed'];
        }
        try {
            if (!$module->uninstall()) {
                return ['ok' => false, 'status' => 500, 'error' => 'uninstall_failed'];
            }
        } catch (Throwable $e) {
            return ['ok' => false, 'status' => 500,
                'error' => 'uninstall_failed', 'message' => $e->getMessage()];
        } catch (Exception $e) {
            return ['ok' => false, 'status' => 500,
                'error' => 'uninstall_failed', 'message' => $e->getMessage()];
        }

        return ['ok' => true, 'status' => 200, 'module' => $name,
            'installed' => false, 'files_kept' => true,
            'undo' => ['op' => 'reinstall_module',
                'params' => ['module_name' => $name]]];
    }

    /**
     * Réinstalle, depuis ses fichiers restés sur le serveur, un module tiers
     * de double authentification désinstallé par uninstallReplaced
     * (annulation d'un remplacement par berlioz_2fa).
     *
     * @param array $params {module_name}
     */
    public static function reinstall(array $params)
    {
        $name = (string) (isset($params['module_name']) ? $params['module_name'] : (isset($params['module']) ? $params['module'] : ''));
        if (!self::isReplacedTwofaModule($name)) {
            return ['ok' => false, 'status' => 403, 'error' => 'not_reinstallable_module'];
        }
        if (Module::isInstalled($name)) {
            return ['ok' => true, 'status' => 200, 'module' => $name,
                'installed' => true, 'noop' => true];
        }
        if (!is_file(_PS_MODULE_DIR_ . $name . '/' . $name . '.php')) {
            return ['ok' => false, 'status' => 409, 'error' => 'module_files_missing'];
        }
        $module = Module::getInstanceByName($name);
        if (!$module) {
            return ['ok' => false, 'status' => 500, 'error' => 'load_failed'];
        }
        try {
            if (!$module->install()) {
                return ['ok' => false, 'status' => 500, 'error' => 'install_failed'];
            }
        } catch (Throwable $e) {
            return ['ok' => false, 'status' => 500,
                'error' => 'install_failed', 'message' => $e->getMessage()];
        } catch (Exception $e) {
            return ['ok' => false, 'status' => 500,
                'error' => 'install_failed', 'message' => $e->getMessage()];
        }

        return ['ok' => true, 'status' => 200, 'module' => $name,
            'installed' => true,
            'undo' => ['op' => 'uninstall_module',
                'params' => ['module_name' => $name]]];
    }

    /** Version lue dans le fichier principal (regex, sans charger la classe). */
    private static function fileVersion($name)
    {
        $main = _PS_MODULE_DIR_ . $name . '/' . $name . '.php';
        if (!is_file($main)) {
            return null;
        }
        $src = (string) @file_get_contents($main);
        if (preg_match('/[\'"]version[\'"]\s*=>\s*[\'"]([^\'"]+)[\'"]/', $src, $m)
                || preg_match('/->version\s*=\s*[\'"]([^\'"]+)[\'"]/', $src, $m)) {
            return $m[1];
        }
        return null;
    }

    private static function rrmdir($dir)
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
