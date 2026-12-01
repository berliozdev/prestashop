#!/usr/bin/env bash
#
# Berlioz Dev — construit berliozdev.zip installable dans PrestaShop 1.6.1 à 9.x.
# Le zip contient le dossier berliozdev/ à sa racine (chemin attendu par
# l'installeur de modules).
#
set -euo pipefail
cd "$(dirname "$0")"

ZIP="berliozdev.zip"
rm -f "$ZIP"

# Lint de sécurité avant empaquetage si PHP est disponible.
if command -v php >/dev/null 2>&1; then
    while IFS= read -r -d '' file; do
        php -l "$file" >/dev/null
    done < <(find berliozdev -name '*.php' -print0)
    echo "php -l : OK sur tous les fichiers PHP"
fi

zip -r -X "$ZIP" berliozdev \
    -x '*.DS_Store' \
    -x '*__MACOSX*' \
    -x '*.git*'

echo
echo "Contenu de $ZIP :"
unzip -l "$ZIP"
