# Audit cryptographique adversarial — muse-ai-connector-pq

Date : 25 décembre 2026. Périmètre : `src/crypto.mjs`, `src/vault.mjs`,
`src/cli.mjs` au commit `722af66`, avant correctifs de cet audit.
Méthode : lecture adversariale ligne à ligne, composition hybride, HKDF, AAD,
signature, rejeu, fingerprint, scrypt, fuites plaintext, permissions, erreurs
CLI, zeroization. Aucune faille critique trouvée dans la composition
cryptographique elle-même ; les failles hautes sont dans la gestion d'état et
les fichiers.

## Ce qui tient (vérifié, pas de trouvaille)

- **Combineur hybride correct** : secrets ML-KEM-1024 (32 o) et X25519 (32 o)
  de longueur fixe concaténés en IKM HKDF-SHA-512, sel = SHA3-256 du
  transcript (en-tête complet + clés publiques du destinataire), info liée à
  la suite. Casser une enveloppe exige de casser les deux composants.
- **AAD complet** : l'en-tête entier (contexte, horodatage, fingerprints,
  ciphertext KEM, éphémère X25519, nonce) est l'AAD de XChaCha20-Poly1305 et
  est couvert par la signature ML-DSA-87 sur `headerBytes || ciphertext`.
- **Vérification avant déchiffrement** : signature vérifiée avant
  décapsulation, pas d'oracle de déchiffrement pour un non-signataire.
- **Nonce** : 24 octets aléatoires, clé unique par enveloppe (KEM frais +
  éphémère X25519 frais), aucun risque de réutilisation nonce/clé.
- **X25519** : noble rejette les points d'ordre faible ; **ML-KEM** : rejet
  implicite, pas d'oracle d'échec de décapsulation exploitable ici puisque la
  signature est exigée avant.
- **scrypt** N=2^17, r=8, p=1, sel 32 o : conforme au plancher OWASP,
  ~128 Mio par tentative, anti-GPU raisonnable.
- **Coffre** : noms d'entrées en AAD (pas d'échange entre slots), fichier
  0600, écriture atomique par rename, aucun plaintext sur disque (testé).

## Trouvailles

### HAUTE-1 — Coffre utilisable après `lock()`, chiffrement sous clé zéro — CORRIGÉE

`lock()` zéroïse `#key` mais rien n'empêchait `put()` ensuite : l'entrée
était chiffrée avec la clé **toute à zéro**, connue de tout attaquant, puis
sauvegardée. Confidentialité nulle pour toute entrée écrite après verrouillage,
silencieusement. Correctif appliqué : drapeau `#locked`, `put/get/list/delete`
lèvent `vault is locked` après `lock()`. Test dans
`test/audit-fixes.test.mjs`.

### HAUTE-2 — `keygen` CLI écrase silencieusement une identité existante — CORRIGÉE

`writeFileSync(path, ..., {mode: 0o600})` tronque un fichier existant : relancer
`keygen` sur le même chemin détruisait les clés secrètes sans avertissement, et
si le fichier préexistait avec des permissions larges, les secrets y étaient
écrits avant le `chmod` correctif (fenêtre d'exposition). Correctif appliqué :
`flag: 'wx'`, refus d'écraser, contrôle d'argument. Test ajouté.

### HAUTE-3 — Rejeu libre dans la fenêtre de 10 minutes — CORRIGÉE PARTIELLEMENT

L'horodatage signé borne le rejeu à 10 minutes mais, dans la fenêtre, une
enveloppe capturée pouvait être ré-ouverte indéfiniment : pour un contexte
`tool-call`, c'est une ré-exécution d'outil ; pour `cookie-sync`, une
réinjection d'anciens cookies. Correctif appliqué : `msgId` aléatoire 16 o
dans l'en-tête signé, et option `seen` (Set persistant) dans `open()` qui rend
chaque enveloppe à usage unique, clé de rejeu = SHA3-256 de la signature
(couvre aussi les enveloppes pré-`msgId`). **Reste à faire côté bridge** :
passer un `seen` persistant (sur disque, borné à la fenêtre) pour tout
contexte à effet de bord ; sans cela le rejeu reste possible dans la fenêtre.
Test ajouté.

### HAUTE-4 — Clés secrètes d'identité en clair sur disque — NON CORRIGÉE (design)

`identity.json` contient les trois clés secrètes en base64, protégées par le
seul mode 0600. Vol du fichier = déchiffrement de toutes les enveloppes
passées et futures adressées à la machine + signature en son nom. Le coffre
existe mais l'identité n'y est pas. Correctif précis proposé : chiffrer le
fichier d'identité avec la même mécanique que le coffre (passphrase scrypt
ou clé OS keystore), `keygen` demande la passphrase, `seal/open` déverrouillent
en mémoire seulement. Changement de format, à décider avant v0.2 ; en
attendant, chiffrement disque complet obligatoire (déjà dans SECURITY.md).

### MOYENNE-1 — Fingerprint dépendant de l'ordre des clés JSON — CORRIGÉE

`fingerprint()` hashait `JSON.stringify(bundle)` : le même bundle chargé
depuis un fichier aux clés réordonnées donnait un autre fingerprint, donc
rejet d'enveloppes légitimes et confusion d'épinglage. Correctif appliqué :
JSON canonique à clés triées récursivement. Les fingerprints des bundles
générés par `generateIdentity()` sont inchangés (ordre d'origine déjà celui
du tri ? non : l'ordre change, donc le fingerprint d'un même bundle change
par rapport à la v0.1.0 — ré-épingler après mise à jour). Test ajouté.

### MOYENNE-2 — Décodage base64url laxiste, aucune validation de longueur/type — CORRIGÉE

`Buffer.from(s, 'base64url')` ignore les caractères invalides et accepte
padding et encodages non canoniques : mêmes octets, chaînes multiples
(confusion de cache anti-rejeu et d'épinglage). Aucune longueur n'était
vérifiée (clés, nonce, ciphertext KEM, signature), ni le type de `ts` : un
`ts` non numérique rendait la comparaison d'âge `NaN`, donc **faux**, donc
fenêtre anti-rejeu contournée pour toute enveloppe signée ainsi (l'attaquant
sans clé ne peut pas forger, mais un émetteur buggé ou compromis le pouvait).
Correctifs appliqués : `unb64` strict (rejet padding, espaces, junk,
non-canonique, longueur attendue optionnelle), validation des bundles publics
(suite exacte + longueurs 1568/32/2592) et secrets (3168/32/4896), longueurs
d'en-tête (1568/32/24/16), signature 4627, `ts` nombre fini exigé, contexte
chaîne courte. Tests ajoutés.

### MOYENNE-3 — Entrée `__proto__` silencieusement perdue dans le coffre — CORRIGÉE

`entries['__proto__'] = {...}` assignait le prototype au lieu d'une propriété :
entrée perdue sans erreur, `get` levait. Correctif appliqué : objet à
prototype nul pour les entrées, nom d'entrée validé. Test ajouté.

### MOYENNE-4 — Passphrase vide acceptée par l'API coffre — CORRIGÉE

`Vault.create(path, '')` créait un coffre déverrouillable par `''` ; seul le
CLI gardait. Correctif appliqué : passphrase chaîne non vide exigée à la
création et au déverrouillage. Reste recommandé : longueur minimale imposée
par l'opérateur (une passphrase courte reste cassable hors-ligne malgré
scrypt). Test ajouté.

### MOYENNE-5 — Intégrité du coffre : rollback et suppression d'entrées — NON CORRIGÉE

Chaque entrée est authentifiée individuellement, mais pas l'ensemble : un
attaquant avec accès en écriture au fichier peut restaurer une ancienne
version d'une entrée (anciens cookies), supprimer des entrées, ou modifier
`updatedAt` (non authentifié), sans détection. Correctif précis proposé :
manifeste authentifié (HMAC-SHA-512 ou XChaCha20-Poly1305 sur le JSON
canonique des entrées + sel + wrapped, clé dérivée de la clé du coffre),
vérifié à `unlock()`, bump de version du format à 2 avec migration. Non
appliqué ici pour ne pas casser le format v1 en silence.

### MOYENNE-6 — Pas de secret persistant avant (forward secrecy) — NON CORRIGÉE (design)

Le destinataire utilise des clés statiques ML-KEM et X25519 : compromettre
`identity.json` déchiffre rétroactivement toutes les enveloppes enregistrées.
L'hybride protège contre le quantique futur, pas contre le vol de clé futur.
Correctif précis proposé : pré-clés éphémères rotatives du destinataire
(one-time ML-KEM + X25519, signées ML-DSA-87, détruites après usage), ou à
minimum rotation périodique d'identité avec destruction des anciennes clés.
À documenter comme limite dans le README (le modèle de menace actuel ne le
dit pas explicitement).

### MOYENNE-7 — Création du coffre : fenêtre TOCTOU d'écrasement — CORRIGÉE

`existsSync` puis `rename` : un coffre créé entre les deux était écrasé.
Correctif appliqué : publication exclusive par `link(2)` à la création
(échoue si la destination existe), tmp en `wx` avec suffixe 96 bits et
`fsync` avant publication (durabilité). Le tmp ne suit plus un symlink
pré-planté.

### BASSE-1 — Zeroization incomplète — CORRIGÉE PARTIELLEMENT

Sur chemin d'erreur, `seal`/`open` ne zéroïsaient pas les secrets déjà
dérivés ; l'IKM concaténé et la copie Buffer de la clé scrypt n'étaient
jamais zéroïsés. Correctifs appliqués : `try/finally` partout, IKM zéroïsé
dans `deriveKey`, copies scrypt zéroïsées. Reste hors de portée : copies
internes aux primitives noble, chaînes base64 immuables, plaintext appelant,
passphrase en mémoire. Ne pas survendre la zeroization en JS.

### BASSE-2 — Signature sans séparation de domaine ni hybride classique

Le message signé est `headerBytes || ciphertext` sans préfixe de domaine :
une signature ne peut pas être rejouée dans ce protocole (l'en-tête contient
suite, contexte, fingerprints), mais un préfixe `muse-connector-pq/v1\0`
serait plus propre pour une v2. De même, l'authentification repose uniquement
sur ML-DSA-87 ; ajouter Ed25519 en hybride protégerait si ML-DSA faiblissait,
symétrique du choix fait pour l'échange de clés. Changement de format, v2.

### BASSE-3 — Métadonnées en clair

Noms d'entrées du coffre, `updatedAt`, tailles de ciphertext, contexte et
fingerprints d'enveloppe sont lisibles : fuite d'activité, pas de contenu.
Correctif possible : noms d'entrées hashés, padding des enveloppes. À
arbitrer selon le modèle de menace.

### BASSE-4 — CLI : passphrase en variable d'environnement, stdin non borné, erreurs brutes

`MUSEBRIDGE_PASSPHRASE` est visible dans `/proc/<pid>/environ` (même
utilisateur, root) et héritée par les processus enfants. `stdin` est lu sans
limite (DoS mémoire local). Les erreurs non interceptées affichent des stack
traces (chemins, pas de secrets). `vault-put` stocke le saut de ligne final
de stdin dans le secret. Correctifs proposés : lecture passphrase sur
`/dev/tty` ou fd dédié, plafond de taille stdin, messages d'erreur propres,
option `--strip-newline` explicite. Non appliqués (périmètre CLI à décider).

### BASSE-5 — Coût de vérification avant rejet (DoS CPU)

`open()` vérifie une signature ML-DSA-87 (4627 o) avant tout rejet
cryptographique : un flot d'enveloppes forgées coûte du CPU. Les contrôles
bon marché (suite, contexte, fingerprints, âge, longueurs) passent avant,
ce qui limite la surface ; un rate-limit côté transport reste nécessaire.

## Correctifs appliqués dans cet audit

- `src/crypto.mjs` : base64url strict + longueurs, fingerprint canonique,
  validation bundles/secrets/suite/contexte/`ts`, `msgId`, option `seen`
  anti-rejeu, zeroization `try/finally`, IKM zéroïsé.
- `src/vault.mjs` : verrouillage effectif, entrées prototype-nul,
  passphrase non vide, validation à l'unlock (sel 32 o, nonce 24 o, wrapped
  48 o, entrées objet), tmp `wx` + fsync, création exclusive par `link(2)`,
  zeroization des clés de wrap.
- `src/cli.mjs` : `keygen` en `wx`, refus d'écraser, contrôle d'argument.
- `test/audit-fixes.test.mjs` : 9 tests de régression.

Compatibilité : API publique inchangée (option `seen` additive, `msgId`
additif, anciennes enveloppes toujours ouvrables). Deux changements de
comportement assumés : fingerprint recalculé en JSON canonique (ré-épingler),
et rejets stricts là où des entrées malformées passaient.

## Tests

- `node --test test/audit-fixes.test.mjs test/crypto.test.mjs` : **19/19**.
- `npm test` (suite complète, fronts parallèles inclus) : voir rapport de
  livraison ; les tests `TODO-FAIL` du front adversarial qui documentaient
  MOYENNE-1/3/4 doivent être inversés puisque les failles sont corrigées.
