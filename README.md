# Berlioz Dev — module PrestaShop (connecteur)

Connecteur installé chez le client pour la maintenance de sites par agent IA
(**Tanguy**). Le module authentifie la boutique auprès de la plateforme
Berlioz, remonte l'inventaire et les erreurs, exporte des snapshots
(code + base) vers S3 via URLs présignées, et applique des correctifs signés
avec sauvegarde et rollback automatiques.

- **Cible** : PrestaShop **1.6.1 à 9.x** (testé pour 8.2.0, 9.1.5 et 9.2.0), PHP **5.6 à 8.5**,
  **multiboutique**. Voir [Compatibilité PrestaShop 1.6](#compatibilité-prestashop-16).
- **Plateforme** : `https://api.berlioz.dev` (préfixe `/api/v1`).
- Aucune dépendance Composer, aucun `exec()`, aucun `mysqldump` : tout est
  pensé pour l'hébergement mutualisé.

## Construction du zip

```bash
./build.sh
```

Produit `berliozdev.zip` (le dossier `berliozdev/` à la racine du zip, chemin
attendu par l'installeur de modules) après un `php -l` de chaque fichier.

`php -l` ne vérifie que la version de PHP locale. Avant de livrer, contrôler
aussi la compatibilité PHP 5.6 (sinon une boutique 1.6 tombe entièrement :
le module est chargé à chaque page) :

```bash
composer global require phpcompatibility/php-compatibility
phpcs --standard=PHPCompatibility --runtime-set testVersion 5.6- berliozdev
```

Seuls doivent rester signalés `random_bytes` et `deflate_*` / `ZLIB_*`,
appelés uniquement derrière `function_exists()`.

## Installation

1. Back-office → **Modules → Gestionnaire de modules → Installer un module** →
   déposer `berliozdev.zip`.
2. Ouvrir la configuration du module, saisir la **clé API** (`bw_...`) fournie
   par Berlioz. L'URL de plateforme est préremplie (`https://api.berlioz.dev`).
3. Cliquer **« Enregistrer et tester la connexion »** : le module envoie un
   heartbeat (`POST /api/v1/connector/heartbeat`) et affiche le résultat.

### Multiboutique (important)

- La configuration est stockée **en global** (`Configuration::updateGlobalValue`) :
  **une seule clé API pour toute l'installation**, quel que soit le contexte
  boutique sélectionné dans le back-office.
- L'installation se fait dans le contexte « Toutes les boutiques »
  (forcé par le module).
- L'inventaire remonte **toutes les boutiques** (`Shop::getShops(false)` :
  id, nom, URL, actif) ; le health check post-correctif teste **toutes les
  boutiques actives** ; les erreurs remontées incluent `id_shop` dans
  `additional_context` quand la colonne existe.
- Le point d'entrée API est joignable depuis l'URL de n'importe quelle
  boutique de l'installation (même module, même clé).

## Stockage de la clé API et du secret de rappel

La clé API et le **secret de rappel** (généré par le module : 64 hex =
32 octets aléatoires, à l'installation ou au premier heartbeat, jamais
régénéré ensuite) sont chiffrés avec `PhpEncryption` (clé `_NEW_COOKIE_KEY_`
de l'installation, chiffrement Defuse utilisé par le cœur PrestaShop) et
stockés avec le préfixe `encv1:`. Si `PhpEncryption` ou `_NEW_COOKIE_KEY_`
est indisponible (PrestaShop 1.6 installé avant `_NEW_COOKIE_KEY_`), repli
AES-256-CBC + HMAC-SHA256 via OpenSSL, clés dérivées de `_COOKIE_KEY_`
(préfixe `encv2:`, `BerliozCompat::encrypt`). Sans OpenSSL, la valeur est
stockée telle quelle. Le module relit les trois formats.

## Fonctionnement

### Heartbeat + inventaire

Hook `actionDispatcher` **throttlé à 1 exécution/heure** (timestamp global en
Configuration) : c'est le trafic de la boutique qui déclenche le heartbeat, le
mécanisme le plus fiable sur mutualisé (pas de cron requis). Envoi :
`POST /api/v1/connector/heartbeat` avec header `X-Api-Key` et le corps :

```json
{
  "connector_version": "1.0.4",
  "inventory": { "..." : "..." },
  "callback": {
    "url": "https://boutique-principale.example/module/berliozdev/api",
    "secret": "<secret de rappel, 64 hex>"
  }
}
```

`callback.url` est l'URL absolue du contrôleur front `api` sur la boutique
principale (celle du panneau d'état) ; `callback.secret` est le secret de
rappel en clair (transport HTTPS), avec lequel la plateforme signera ses
appels entrants.

Inventaire : versions PrestaShop/PHP/MySQL, extensions PHP, modules
`{name, version, active}`, thème actif, toutes les boutiques, préfixe DB,
espace disque, version du module, et un bloc `server` qui permet à la
plateforme de qualifier l'hébergement (mutualisé vs VPS/dédié) :
`hostname`, `os` (`php_uname` système + version), `server_software`
(`$_SERVER['SERVER_SOFTWARE']`), `sapi`, `server_addr`, `open_basedir`
(booléen : restriction active) et `disable_functions` (booléen : des
fonctions sont désactivées par l'hébergeur). Chaîne tronquée à 255
caractères, `null` si la valeur est indisponible (fonction désactivée,
variable absente) ; la collecte n'est jamais fatale.

Depuis 1.1.0, un bloc `security` (`BerliozSecurity`) d'où la plateforme tire
les constats « comptes du back-office » et « protections de la boutique » :

- `admins` : employés `{id, email, firstname, lastname, profile, super_admin,
  active, last_connection, password_changed, hash}`. `hash` est l'algorithme
  de l'empreinte (`bcrypt`, `argon2`, `md5` hérité de 1.6), jamais l'empreinte ;
- `logins` : adresses IP du back-office des 30 derniers jours, par employé.
  Deux sources réunies : les connexions de `ps_log` (message traduit dans la
  langue du back-office, cherché dans chaque langue installée ; 1.6 à 8,
  50 000 dernières lignes) et les visites notées par le hook
  `displayBackOfficeHeader` depuis 1.1.1 (configuration `BERLIOZDEV_BO_IPS`,
  une écriture par jour et par couple employé/IP). PrestaShop 9 ne journalise
  plus les connexions : seule la seconde source y fonctionne.
  Depuis 1.2.0, chaque visite note aussi l'appareil (`devices` : jusqu'à 3
  « navigateur · système » par couple, ex. « Chrome · Windows ») ; le
  User-Agent brut ne sort pas ;
- `hardening` : mode debug, `display_errors`, SSL (et SSL partout), dossier
  `install/` présent, nombre de dossiers d'administration et nom devinable
  (le nom lui-même ne sort jamais), fichiers sensibles à la racine
  (sauvegardes, `.git/`, `phpinfo.php`…), `PS_COOKIE_CHECKIP`, politique de
  mot de passe (8.1+). Double authentification et captcha sont déduits par la
  plateforme de la liste des modules actifs.

### Copie de développement (1.3.0, renforcée en 1.3.1)

`export_step` accepte `scrub: true` pour un export de base : les données
personnelles sont réécrites ligne par ligne avant d'entrer dans le dump
(`BerliozScrubber`), et le manifeste porte `scrubbed: true` et
`scrub_version`. La base d'origine ne quitte pas le serveur.

- Tables vidées (structure seule) : messages et fils du service client,
  `message`, `mail`, `log`, sessions, connexions, `guest`, statistiques.
- Colonnes réécrites dans toutes les tables, modules tiers compris, d'après
  leur nom : `email`, `passwd`, `lastname`, `firstname`, `address1`,
  `address2`, `other`, `phone`, `phone_mobile`, `birthday`, `dni`,
  `vat_number`, `siret`, `ape`, `website`, adresses IP, données de carte,
  `secure_key`, `company` (clients et adresses). Un nom seulement approchant
  (`customer_email`, `telephone`) n'est réécrit que si la valeur a la forme
  attendue : un `send_email` à 1 reste à 1.
- La réécriture est stable dans un export (même adresse réelle, même adresse
  factice dans toutes les tables) ; son sel est tiré à l'ouverture de
  l'export et ne quitte pas le serveur.
- Le choix est figé dans l'état de l'export : un appel qui le contredit est
  refusé (409 `scrub_mismatch`).
- Depuis la 1.3.1 : toute adresse
  e-mail est réécrite où qu'elle soit, seule ou au milieu d'un texte, sauf
  dans les tables de contenu et de réglages (`*_lang`, `configuration*`,
  `cms*`, `meta*`, `translation`), qui portent les adresses publiques de la
  boutique. Une table hors du cœur dont le premier lot porte une adresse
  dans une colonne non reconnue est un fichier de clients d'un module tiers :
  elle part vide (`scrub_emptied_tables` dans le manifeste).
- Non couvert : un nom ou un téléphone, sans adresse e-mail à côté, qu'un
  module tiers range dans une colonne au nom sans rapport.

Test : `php tests/test_scrubber.php`.

### Stockage du client (1.3.0)

Le client peut ranger les copies de développement et ses sauvegardes dans
son propre bucket S3 (AWS, OVH, Scaleway, MinIO…) : formulaire « Votre
stockage » de la configuration du module (bucket, région, adresse du
service, dossier, clé d'accès, clé secrète chiffrée comme la clé API ;
« Enregistrer et essayer le bucket » écrit, relit et supprime un objet).

**Les clés ne quittent pas ce serveur.** La plateforme ne reçoit que le nom
du bucket (inventaire, clé `storage`). Tout est signé ici, en AWS Signature
Version 4 (`BerliozS3`) :

- `export_step` avec `storage: "own"` et `storage_folder: "{id}-{type}"` :
  les parts partent dans le bucket par des liens que le module signe, sous
  `{dossier}/berlioz/{id}-{type}/part-0001…`. La plateforme n'envoie aucune
  URL. La destination est figée dans l'état de l'export (409
  `storage_mismatch`), et le manifeste porte `storage: {kind: "own", folder,
  bucket, host…}`.
- Types de dossier : `dev_code`, `dev_db` (copies de développement) et
  `own_code`, `own_db` (sauvegardes). Un `dev_db` est forcément réécrit
  (`scrub`), un `own_db` ne l'est jamais (400 `storage_scrub_mismatch`).
- Action `storage` : `op: "status"` (nom du bucket, `test: true` pour un
  essai réel), `op: "urls"` (liens de téléchargement d'une heure, pour les
  **seules** copies de développement — une sauvegarde contient la base
  d'origine et ne sort du bucket que par son propriétaire : 403
  `not_downloadable`), `op: "delete"` (retire les parts d'un export périmé).

Droits à donner à la clé : lecture, écriture et suppression d'objets sur ce
bucket, rien d'autre. Adressage : bucket dans le nom d'hôte pour
`*.amazonaws.com`, dans le chemin pour les autres services.

Restaurer une sauvegarde à la main : les parts `own_code` sont des ZIP à
extraire dans l'ordre à la racine de la boutique ; les parts `own_db` se
concatènent en un dump (`cat part-* | gunzip | mysql …`).

Test : `php tests/test_storage.php` (signature vérifiée sur l'exemple publié
par AWS).

### Remontée d'erreurs

À chaque heartbeat, lecture des entrées de `ps_log` avec `severity >= 3`
au-delà de la dernière borne envoyée (id persisté en Configuration), puis
`POST /api/v1/ingest` par événement (20 max par heartbeat) :

```json
{
  "timestamp": "...", "error_id": "ps_log_123", "microservice": "prestashop",
  "error_category": "error|critical",
  "error_hash": "sha256(message|severity)",
  "exception": {"type": "...", "message": "..."},
  "environment": {"prestashop_version": "...", "php_version": "...", "shop_url": "..."},
  "additional_context": {"id_shop": 2, "error_code": 0, "object_id": 0, "severity": 3}
}
```

La borne n'avance que sur succès : aucun événement perdu, rejeu au heartbeat
suivant.

## Point d'entrée plateforme

```
POST index.php?fc=module&module=berliozdev&controller=api
```

### Sécurité (strictement appliquée)

La plateforme ne stocke que le **hash sha256 de la clé API** : elle ne peut
donc pas signer avec. Le HMAC entrant utilise le **secret de rappel** généré
par le module et échangé au heartbeat (`callback.secret`), pas la clé API.

Chaque requête doit porter :

- `X-Berlioz-Timestamp` : secondes Unix, tolérance **±300 s** ;
- `X-Berlioz-Signature` :
  `HMAC-SHA256(timestamp . "." . corpsBrut, secret de rappel)`, hex, comparé
  via `hash_equals`.

Toute requête non signée / mal signée / hors fenêtre — ou reçue **avant
qu'un secret de rappel n'existe** — reçoit un **404 générique** sans le
moindre détail (pas de différence observable entre « module inconnu »,
« mauvaise signature » et « horloge décalée »). Seul POST est accepté. Le
contrôleur court-circuite l'init front (il répond aussi **boutique en
maintenance**, indispensable pour appliquer un correctif).

### Actions (champ JSON `action`)

| action | description |
|---|---|
| `ping` | `{ok, module_version, ps_version, php_version, shops[]}` |
| `inventory` | inventaire complet immédiat |
| `export_step` | export par étapes (voir ci-dessous) |
| `storage` | bucket du client : `status`, `urls`, `delete` (voir « Stockage du client ») |
| `apply_changeset` | application d'un correctif |
| `rollback` | restauration depuis un backup |
| `health` | health check de toutes les boutiques actives |
| `block_ips` | `{add?, remove?}` : IP/CIDR refusées par le bloc `# BEGIN Berlioz IP` du `.htaccess` racine → `{success, blocked[], rejected[], sha256, server_software, applies}` (`applies=false` sous nginx) |

## Export par étapes (`export_step`)

Conçu pour les timeouts des mutualisés : machine à états **persistée en JSON**
dans `var/berliozdev/exports/`, pilotée par des appels répétés :

```json
{"action": "export_step", "export_kind": "code|db", "snapshot_id": "snap_x",
 "upload_urls": ["https://s3...presign1", "..."], "budget_seconds": 18}
```

Chaque appel travaille ≤ ~18 s (borné, ajustable 5–25 s) puis répond
`{done:false, progress:{percent, phase, parts_uploaded}, next_hint, part_index}`
jusqu'à `{done:true, manifest}`. `next_hint` ∈ `call_again`,
`need_upload_urls`, `retry_upload`, `busy_retry_later`.

- **`upload_urls`** : soit une liste (consommée séquentiellement dans l'appel),
  soit un objet `{index_de_part: url}`. Au plus une part est uploadée par
  étape en pratique.
- **Idempotence** : la position « commitée » (fichier / table+curseur) n'avance
  qu'après upload réussi ; un appel en échec se rejoue sans corruption
  (la part est reconstruite depuis la position commitée si besoin).
- Un verrou `flock` empêche deux étapes concurrentes sur le même snapshot.
- À la fin, la plateforme appelle elle-même `export/complete` : le module se
  contente de renvoyer le manifest.

### Code

Parcours de `_PS_ROOT_DIR_` en excluant par défaut `img/`, `download/`,
`var/cache/`, `var/logs/`, `var/sessions/`, `var/berliozdev/`, `.git/`,
`node_modules/` (+ `.git`/`.svn`/`node_modules` à toute profondeur, liens
symboliques ignorés). La liste est surchargée par `GET /api/v1/connector/config`
(clé `code_excludes`) quand la plateforme répond. Parts **ZIP** (`ZipArchive`,
choisi plutôt que `PharData` : pas d'`exec()`, gestion fiable des chemins longs
et des gros volumes) d'≈ ≤ 50 Mo de source, `sha256` par part, upload en
`HTTP PUT` sur l'URL présignée (sans `Content-Type` : présigner sans contrainte
de type). Manifest : fichiers par part, tailles, hashes, exclusions.

### Base de données

Dump SQL **pur PHP** (pas de `mysqldump`) : par table via `Db::getInstance()`,
`DROP TABLE IF EXISTS` + `SHOW CREATE TABLE` + `INSERT` multi-lignes,
échappement de type mysqldump (`\` `\0` `\n` `\r` `'` `"` `\Z`), une
instruction par ligne.

- **Pagination par keyset** : si la table a une clé primaire mono-colonne
  entière (détectée via `information_schema.COLUMNS`), lecture par
  `WHERE pk > :dernier ORDER BY pk LIMIT n` (coût constant) ; repli
  `LIMIT offset, n` sinon (PK composite/texte, vues).
- **Lots adaptatifs** : premier lot de 500 lignes, puis taille recalculée
  d'après la taille moyenne de ligne observée pour viser ~2 Mo de SQL par
  `SELECT` (borné 200–5000 lignes) — RAM bornée, moins d'allers-retours.
- **Parts accumulées** : une part `.sql.gz` couvre plusieurs tables et
  plusieurs appels `export_step` (un membre gzip par appel, membres
  concaténés lisibles par `gunzip`/zlib) et n'est finalisée + uploadée qu'à
  **~50 Mo compressés** (garde-fou à 512 Mo de SQL brut) ou à la fin de la
  dernière table. Chaque membre est journalisé dans l'état (position de fin
  + taille compressée cumulée) : un tmp disparu ou tronqué est reconstruit à
  l'identique depuis la position commitée, sans perte ni doublon de lignes.

Tables exclues par défaut (nom sans préfixe, surchargées par
`connector/config`, clé `db_exclude_tables`) : `connections`,
`connections_page`, `connections_source`, `guest`, `statssearch`,
`pagenotfound`, `log`, `mail`, `smarty_cache`, `smarty_last_flush`,
`smarty_lazy_cache`. Seules les tables portant `_DB_PREFIX_` sont dumpées.
Manifest : tables + nombre de lignes réellement dumpées, parts, boutiques.

## Correctifs (`apply_changeset`)

```json
{"action": "apply_changeset", "changeset_id": "cs_001",
 "files": [{"path": "modules/x/y.php", "action": "replace|create|delete",
            "sha256_before": "…|null si create",
            "content_b64": "…"  /* ou "download_url": "https://…" */}],
 "sql": ["UPDATE …"], "clear_cache": true, "allow_parameters": false}
```

Étapes, dans l'ordre, avec arrêt net à la première anomalie :

1. **Validation des chemins** : relatifs uniquement, aucun `..`/`.`, pas
   d'absolu ni d'antislash ni d'octet nul, `realpath` de l'ancêtre existant le
   plus profond **dans `_PS_ROOT_DIR_`**, cible non-symlink. Interdits :
   `.git` (toute profondeur), `var/berliozdev/`, et
   `app/config/parameters.php|yml` sauf `allow_parameters: true` explicite.
2. **Drift** : `sha256_before` vérifié sur **chaque** fichier (`create` ⇒ le
   fichier ne doit pas exister). Toute dérive ⇒ **refus 409** avec la liste.
3. **Contenus récupérés avant toute écriture** (`content_b64` ou
   `download_url`, borné à 50 Mo).
4. **Backup** dans `var/berliozdev/backups/{changeset_id}/` (copies des
   fichiers + dump des tables touchées par le SQL, détectées par analyse des
   instructions) + `manifest.json`.
5. **Application atomique** : écriture `.tmp` puis `rename`.
6. **SQL** via `Db` ; échec ⇒ restauration fichiers + tables, rapport.
7. `Tools::clearAllCache()` (+ `clearSf2Cache`) si `clear_cache`.
8. **Health check** : cURL sur les URLs de **toutes les boutiques actives**,
   vérifie HTTP 200 et l'absence de motif d'erreur fatale dans le corps.
   Échec ⇒ **rollback automatique** depuis le backup + rapport.

Réponse : `{ok, applied:{files,sql}, health, rolled_back}` (409 `drift_detected`,
400 chemins/contenus invalides, 500 + `rolled_back:true` en échec).

`{"action":"rollback","changeset_id":"cs_001"}` restaure à la demande.
Les **5 derniers backups** sont conservés, purge au-delà.

## Arborescence

```
berliozdev/
├── berliozdev.php                     # classe principale (config, hook heartbeat)
├── config.xml
├── logo.png                           # carré corail #ff7e5f
├── controllers/front/api.php          # point d'entrée signé HMAC
├── classes/
│   ├── BerliozCompat.php              # écarts PrestaShop 1.6 / PHP 5.6
│   ├── BerliozApiClient.php           # sortant : heartbeat, ingest, config, PUT S3
│   ├── BerliozAuth.php                # HMAC entrant (pur, testé standalone)
│   ├── BerliozInventory.php           # inventaire + lecture ps_log
│   ├── BerliozSecurity.php            # comptes du back-office + durcissement
│   ├── BerliozExporter.php            # export code+DB par étapes
│   ├── BerliozChangesetApplier.php    # correctifs, backup, rollback
│   └── BerliozHealthCheck.php
└── upgrade/                           # migrations futures (vide en 1.0.0)
```

Données d'exécution dans `var/berliozdev/` (créé à la volée, protégé par
`.htaccess` `Require all denied` + `index.php`) : `exports/` (états + listes),
`tmp/` (parts avant upload), `backups/`. Aucune table SQL dédiée.

## Compatibilité PrestaShop 1.6

Une seule base de code pour 1.6.1 → 9.x ; les écarts sont isolés dans
`classes/BerliozCompat.php`.

- **PHP 5.6 minimum** : pas de types scalaires ni de retour, pas de `??`, pas
  de visibilité sur les constantes. Chaque `catch (Throwable $e)` est doublé
  d'un `catch (Exception $e)` (Throwable n'existe pas en PHP 5).
  `random_bytes` → repli OpenSSL ; sans `deflate_init` (PHP 5.6), les membres
  gzip du dump sont écrits par tranches `gzencode` de 1 Mo (déterministes,
  donc le rejeu reste exact).
- **Capteur JS** : hook `displayFooter` en 1.6 (`displayBeforeBodyClosingTag`
  n'existe qu'à partir de 1.7), choisi par `BerliozCompat::footerHook()`.
- **Journaux** : en plus de `var/logs/*.log` (Monolog, 1.7+), lecture de
  `log/*.log` (FileLogger 1.6 : `*ERROR* \t2026/09/10 - 11:48:21: message`),
  offsets persistés sous la clé `log/<fichier>`.
- **Caches** : `Tools::clearAllCache()` n'existe pas en 1.6 → Smarty + XML +
  CCC (`Media::clearCache`) + index des classes, comme le bouton « Vider le
  cache ».
- **`var/berliozdev/`** : créé aussi en 1.6 (qui n'a pas de `var/`) et protégé
  explicitement par `.htaccess` + `index.php` (`BerliozCompat::dataDir`), car
  PrestaShop 1.6 ne livre pas de `var/.htaccess`.
- **Correctifs** : `config/settings.inc.php` (identifiants base 1.6) est
  protégé comme `app/config/parameters.php`.
- **Export code** : exclusions par défaut complétées des caches 1.6
  (`cache/smarty/cache`, `cache/smarty/compile`, `cache/cachefs`,
  `cache/purifier`, `log`). Si la plateforme surcharge `code_excludes` via
  `connector/config`, elle doit inclure ces chemins pour les sites 1.6.
- **Sitemap** : URL de cron calculée comme la version installée de gsitemap
  (`gsitemap-cron.php` + `Tools::encrypt` en 1.6, contrôleur `cron` +
  `Tools::hash` sur les versions récentes).
- **Restauration** : le worker lit `config/settings.inc.php` quand
  `app/config/parameters.php` est absent.
- **MAJ cœur** (`core_upgrade_*`) : pilote la console de autoupgrade
  (`modules/autoupgrade/bin/console`), absente des versions de autoupgrade
  compatibles 1.6 → la sonde renvoie `capable: false` et la plateforme
  escalade.

## Limites connues

- Le heartbeat dépend du trafic front (hook `actionDispatcher`) : une boutique
  sans visite ne « bat » pas. La plateforme peut compenser en appelant
  l'action `inventory` via l'API signée.
- Sur `.htaccess`-less (nginx), `var/` doit déjà être hors webroot ou bloqué
  par la configuration serveur (cas standard PrestaShop).
- Le dump pagine par **keyset** dès que la table a une PK mono-colonne
  entière ; les tables à PK composite/texte (et les vues) retombent sur
  `LIMIT offset, n`, coûteux sur de très gros volumes sans être bloquant.
- Les parts DB visent **~50 Mo compressés** : les fichiers `.sql.gz` sont des
  **membres gzip concaténés** (un par appel), valides pour `gunzip`/zlib mais
  pas pour un `gzdecode()` naïf limité au premier membre. Un état d'export
  d'une version < 1.0.4 est ignoré (reset propre via `state_version`).
- L'upload d'une part (≤ ~50 Mo) peut dépasser le budget de 18 s sur un lien
  lent ; `set_time_limit` est tenté mais peut être ignoré en mutualisé —
  réduire `budget_seconds` et la taille des parts côté plateforme si besoin.
- Le health check tolère les certificats auto-signés (appel local vers ses
  propres boutiques, aucune donnée sensible transmise).
- Les instructions SQL d'un changeset sont exécutées telles quelles (elles
  sont signées) ; le backup ne couvre que les tables détectées dans ces
  instructions.
