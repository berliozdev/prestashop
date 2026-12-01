<?php
/**
 * Berlioz ImageOpt — cœur de génération WebP (additif, non destructif).
 *
 * Produit, à côté de chaque image JPEG/PNG, un fichier .webp de même nom de
 * base (convention PrestaShop : `123-home_default.jpg` -> `123-home_default.
 * webp`). L'original n'est JAMAIS modifié ni supprimé : opération 100 %
 * réversible (il suffit de supprimer les .webp). Idempotent : une image déjà
 * convertie et à jour est ignorée.
 *
 * Classe pure (aucune dépendance PrestaShop) : testable en isolation.
 */
if (defined('_PS_VERSION_') === false && PHP_SAPI !== 'cli') {
    // Autorise le require direct en test CLI ; en contexte PrestaShop la
    // garde habituelle est portée par le module + index.php.
    return;
}

class BerliozWebp
{
    /** Qualité WebP (compromis poids/qualité perçue). */
    public const QUALITY = 82;

    /** Extensions sources converties. */
    public const SOURCE_EXTS = ['jpg', 'jpeg', 'png'];

    /** Vrai si l'environnement sait encoder du WebP. */
    public static function supported(): bool
    {
        return function_exists('imagewebp')
            || (extension_loaded('imagick') && in_array('WEBP',
                \Imagick::queryFormats('WEBP') ?: [], true));
    }

    /** Chemin .webp cible pour une source (même nom de base). */
    public static function webpPath(string $src): string
    {
        return preg_replace('/\.(jpe?g|png)$/i', '.webp', $src);
    }

    /**
     * Convertit une image source en .webp additif.
     *
     * @return string 'created' | 'skipped' | 'unsupported' | 'failed'
     */
    public static function convert(string $src): string
    {
        if (!is_file($src)) {
            return 'failed';
        }
        $ext = strtolower(pathinfo($src, PATHINFO_EXTENSION));
        if (!in_array($ext, self::SOURCE_EXTS, true)) {
            return 'skipped';
        }
        $dst = self::webpPath($src);
        // À jour : .webp existe et n'est pas plus ancien que la source.
        if (is_file($dst) && filemtime($dst) >= filemtime($src)) {
            return 'skipped';
        }
        if (!function_exists('imagewebp')) {
            return 'unsupported';
        }
        try {
            if ($ext === 'png') {
                $img = @imagecreatefrompng($src);
                if ($img === false) {
                    return 'failed';
                }
                imagepalettetotruecolor($img);
                imagealphablending($img, false);
                imagesavealpha($img, true);
            } else {
                $img = @imagecreatefromjpeg($src);
                if ($img === false) {
                    return 'failed';
                }
            }
            $tmp = $dst . '.berlioz.tmp';
            $ok = imagewebp($img, $tmp, self::QUALITY);
            imagedestroy($img);
            if (!$ok) {
                @unlink($tmp);
                return 'failed';
            }
            if (!@rename($tmp, $dst)) {
                @unlink($tmp);
                return 'failed';
            }
            return 'created';
        } catch (Throwable $e) {
            return 'failed';
        }
    }

    /**
     * Parcourt des racines d'images et convertit celles sans .webp à jour,
     * dans la limite de $limit conversions et $maxScan fichiers examinés
     * (bornes de temps par appel — la plateforme relance tant que `more`).
     *
     * @return array{processed:int, scanned:int, more:bool}
     */
    public static function scanAndConvert(array $roots, int $limit = 200,
                                          int $maxScan = 5000): array
    {
        $processed = 0;
        $scanned = 0;
        $more = false;
        foreach ($roots as $root) {
            if (!is_dir($root)) {
                continue;
            }
            $it = new RecursiveIteratorIterator(
                new RecursiveDirectoryIterator($root,
                    FilesystemIterator::SKIP_DOTS));
            foreach ($it as $file) {
                if (!$file->isFile()) {
                    continue;
                }
                $ext = strtolower($file->getExtension());
                if (!in_array($ext, self::SOURCE_EXTS, true)) {
                    continue;
                }
                $path = $file->getPathname();
                $dst = self::webpPath($path);
                if (is_file($dst) && filemtime($dst) >= $file->getMTime()) {
                    continue; // déjà à jour
                }
                if ($processed >= $limit || $scanned >= $maxScan) {
                    $more = true;
                    return ['processed' => $processed, 'scanned' => $scanned,
                            'more' => $more];
                }
                ++$scanned;
                if (self::convert($path) === 'created') {
                    ++$processed;
                }
            }
        }
        return ['processed' => $processed, 'scanned' => $scanned,
                'more' => $more];
    }
}
