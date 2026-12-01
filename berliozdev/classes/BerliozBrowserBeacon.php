<?php
/**
 * Berlioz Dev — capteur d'erreurs JavaScript côté navigateur.
 *
 * Génère un petit script inline, injecté en pied des pages FRONT (hook
 * displayBeforeBodyClosingTag), qui remonte à la plateforme les erreurs JS
 * du visiteur (window.onerror, promesses rejetées, ressources en échec) —
 * invisibles côté serveur. Contraintes propres au navigateur, traitées ici :
 *
 *  - AUTHENTIFICATION : le navigateur ne peut pas porter la clé API secrète.
 *    On expose le SHA256 de la clé (api_key_hash) comme jeton de site : non
 *    réversible, et inutilisable sur /ingest (qui exige la vraie clé). Le
 *    backend l'accepte sur /ingest-browser avec rate-limit strict.
 *  - BRUIT : filtrage côté client — on ignore les « Script error. »
 *    cross-origin opaques et les scripts hors du domaine de la boutique
 *    (extensions, tiers). Déduplication en session + plafond d'envois.
 *  - ROBUSTESSE : tout est encapsulé (try/catch), envoi via sendBeacon (ou
 *    fetch keepalive en repli), jamais bloquant pour la page.
 */
if (!defined('_PS_VERSION_')) {
    exit;
}

class BerliozBrowserBeacon
{
    /** Plafond d'erreurs envoyées par chargement de page (anti-flood). */
    const MAX_PER_PAGE = 10;

    /**
     * Script inline à injecter, ou '' si le capteur ne doit pas s'activer.
     *
     * @param string $token   jeton de site (api_key_hash, 64 hex)
     * @param string $ingestUrl URL absolue de l'endpoint navigateur
     */
    public static function script($token, $ingestUrl)
    {
        if ($token === '' || $ingestUrl === '') {
            return '';
        }
        // Valeurs injectées en JSON (échappement sûr dans un contexte script).
        $cfg = json_encode([
            'url' => $ingestUrl,
            'token' => $token,
            'max' => self::MAX_PER_PAGE,
        ], JSON_UNESCAPED_SLASHES | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);

        // Script volontairement compact et autonome. Aucune donnée du visiteur
        // n'est collectée : uniquement message/source/ligne de l'erreur + URL
        // de la page.
        $js = <<<JS
(function(){
  try {
    var C = $cfg;
    var origin = window.location.origin;
    var sent = 0, seen = {};
    function post(evt){
      try {
        if (sent >= C.max) return;
        var key = evt.type + '|' + evt.message + '|' + evt.source + '|' + evt.lineno;
        if (seen[key]) return;
        seen[key] = 1; sent++;
        evt.page_url = window.location.href;
        evt.timestamp = new Date().toISOString();
        var body = JSON.stringify(evt);
        if (navigator.sendBeacon) {
          var blob = new Blob([body], {type: 'application/json'});
          // sendBeacon ne pose pas d'en-tête custom : le token passe en query.
          navigator.sendBeacon(C.url + '?t=' + C.token, blob);
        } else if (window.fetch) {
          fetch(C.url, {method:'POST', keepalive:true,
            headers:{'Content-Type':'application/json','X-Site-Token':C.token},
            body: body}).catch(function(){});
        }
      } catch(e){}
    }
    function sameOrigin(src){
      if (!src) return false;
      if (src.indexOf('http') !== 0) return true; // inline/relatif = notre page
      return src.indexOf(origin) === 0;
    }
    window.addEventListener('error', function(e){
      try {
        // Erreur de chargement de ressource (img/script/css).
        if (e.target && (e.target.src || e.target.href)) {
          var res = e.target.src || e.target.href;
          if (!sameOrigin(res)) return;
          post({type:'resource_error', message:'Échec de chargement: ' + res,
                source: res, lineno: 0});
          return;
        }
        // « Script error. » cross-origin opaque : inexploitable, on ignore.
        if (!e.message || e.message === 'Script error.') return;
        if (!sameOrigin(e.filename)) return;
        post({type:'js_error', message: String(e.message),
              source: e.filename || '', lineno: e.lineno || 0});
      } catch(x){}
    }, true);
    window.addEventListener('unhandledrejection', function(e){
      try {
        var r = e.reason;
        var msg = (r && (r.message || r.toString)) ? (r.message || String(r)) : 'Promesse rejetée';
        var src = (r && r.stack) ? String(r.stack).split('\\n')[0] : '';
        post({type:'unhandled_rejection', message: String(msg).slice(0,2000),
              source: src, lineno: 0});
      } catch(x){}
    });
  } catch(e){}
})();
JS;

        return "<script>\n" . $js . "\n</script>\n";
    }
}
