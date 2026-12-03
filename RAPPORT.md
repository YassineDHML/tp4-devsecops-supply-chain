# TP4 — Sécurisation de la Supply Chain logicielle et gouvernance Policy-as-Code

| | |
|---|---|
| **Étudiants** | Yassine Dahmoul, Mohamed Sahbi Ben Kalaia, Mohamed Dhia Medini, Takoua Ayadi — GRP1 |
| **Encadrante** | Saloua BEN YAHIA |
| **Date** | 3 décembre 2026 |
| **Projet** | *Notes API* — application web Python/Flask (API REST + interface front-end), issue de la série de TP DevSecOps |
| **Dépôt** | [`YassineDHML/tp4-devsecops-supply-chain`](https://github.com/YassineDHML/tp4-devsecops-supply-chain) (dépôt **public** ; paquet d'images GHCR **privé**, voir [§11.5](#115-visibilité-du-dépôt-et-du-registre)) |
| **Plateforme CI/CD** | GitHub Actions (registre d'images : GHCR) |
| **Outils** | Gitleaks 8.30.1 · SOPS 3.13.3 / Age 1.x · Trivy 0.77.0 · Checkov 3.4.14 · Syft 1.57.2 · Cosign 3.1.6 · kind 0.33.0 (Kubernetes 1.37) · Kyverno 1.19.2 · DefectDojo 3.5.400 · pytest 9.2.0 · Bandit 1.9.4 · pip-audit 2.10.1 |

> Les preuves d'exécution citées dans ce rapport se trouvent dans le dossier [`evidence/`](evidence/) (journaux de pipeline, sorties de terminal). Chaque section indique le fichier correspondant.

---

## Sommaire

1. [Objectifs et architecture](#1-objectifs-et-architecture)
2. [Dépôt de départ et audit initial](#2-dépôt-de-départ-et-audit-initial)
3. [Étape 1 — Verrouillage des secrets](#3-étape-1--verrouillage-des-secrets)
4. [Étape 2 — Sécurisation de l'Infrastructure as Code](#4-étape-2--sécurisation-de-linfrastructure-as-code)
5. [Étape 3 — Chaîne de confiance : SBOM et signature](#5-étape-3--chaîne-de-confiance--sbom-et-signature)
6. [Étape 4 — Gouvernance au déploiement (Kyverno)](#6-étape-4--gouvernance-au-déploiement-kyverno)
7. [Le pipeline CI/CD de bout en bout](#7-le-pipeline-cicd-de-bout-en-bout)
8. [Étape 5 (bonus) — DefectDojo](#8-étape-5-bonus--defectdojo)
9. [Scénarios de validation T1 à T4 (et T5)](#9-scénarios-de-validation-t1-à-t4-et-t5)
10. [Synthèse technique](#10-synthèse-technique)
11. [Difficultés rencontrées et décisions](#11-difficultés-rencontrées-et-décisions)
12. [Limites et pistes d'amélioration](#12-limites-et-pistes-damélioration)
13. [Annexes](#13-annexes)

---

## 1. Objectifs et architecture

### 1.1 Le problème posé

L'audit décrit dans l'énoncé révèle deux failles **critiques** qui ne sont pas des vulnérabilités du code applicatif (celles-ci relèvent des TP précédents : SAST, SCA, DAST) mais des failles de la **chaîne de livraison** :

1. un développeur peut déployer **à la main** une image non vérifiée sur le cluster de production ;
2. l'infrastructure de déploiement expose des **configurations trop permissives** et des **secrets en clair**.

Détecter des vulnérabilités ne suffit donc plus : il faut **prouver cryptographiquement** que ce qui s'exécute dans le cluster a été **produit, analysé et signé par le pipeline**, et refuser tout le reste. C'est le principe **Zero-Trust** appliqué à la livraison : aucune image n'est de confiance par défaut, ni parce qu'elle vient « de l'équipe », ni parce qu'elle porte un nom connu.

### 1.2 Vocabulaire

| Terme | Signification |
|---|---|
| **Supply chain logicielle** | Tout ce qui sépare le code source de son exécution : dépendances, build, registre d'images, manifestes de déploiement, cluster. Une attaque sur n'importe quel maillon compromet la production. |
| **SBOM** (*Software Bill of Materials*) | Inventaire de tous les composants d'une image (paquets système, bibliothèques Python…). Il permet de savoir si une image est touchée par une CVE publiée après coup. Format utilisé : **CycloneDX**. |
| **Digest** | Empreinte SHA-256 du contenu exact d'une image (`image@sha256:…`). Contrairement à un **tag** (`:latest`, `:1.0`), qui peut être déplacé vers une autre image, un digest est **immuable**. |
| **Signature Cosign** | Signature numérique (ECDSA) d'un digest d'image, stockée dans le registre à côté de l'image. Seul le détenteur de la clé privée peut la produire ; tout le monde peut la vérifier avec la clé publique. |
| **SOPS / Age** | SOPS chiffre les *valeurs* d'un fichier YAML (les clés restent lisibles, donc les diffs Git restent utiles) ; Age fournit la cryptographie (paire de clés publique/privée). |
| **Contrôle d'admission** | Composant de l'API Kubernetes qui peut accepter, modifier ou **refuser** un objet *avant* qu'il soit créé. **Kyverno** en est un. |
| **ClusterPolicy / Enforce** | Politique Kyverno applicable à tout le cluster. En mode **Enforce**, une violation bloque la requête ; en mode *Audit*, elle est seulement journalisée. |
| **Policy-as-Code** | Les règles de gouvernance sont des fichiers versionnés, relus et testés comme du code, et non des consignes orales. |

### 1.3 Architecture cible

```
                          POSTE DU DÉVELOPPEUR
                 git commit ──► hook pre-commit (Gitleaks) ──► refus si secret
                                         │ git push
                                         ▼
 ┌──────────────────────────────── GitHub Actions ─────────────────────────────────┐
 │                                                                                 │
 │  secret-scan (Gitleaks, historique complet)                                     │
 │        │                                                                        │
 │        ├──► iac-scan (Trivy config + Checkov) ──┐   un échec arrête le pipeline │
 │        └──► app-checks (tests, SAST, SCA) ──────┤   AVANT la construction       │
 │                                                  ▼                              │
 │  build : docker build ► scan Trivy de l'image ► SBOM Syft ► push GHCR (main)    │
 │                                                  │ digest                       │
 │  sign  : [environnement protégé « release », branche main uniquement]           │
 │          cosign sign (clé privée) ► cosign attest (SBOM) ► cosign verify        │
 │                                                  │                              │
 │  deploy: kind éphémère ► Kyverno (Enforce) ► SOPS ► kubectl apply ► pod actif   │
 │                                                  │                              │
 │  security-gate : agrège tout (seul contrôle exigé par la protection de main)    │
 └─────────────────────────────────────────────────────────────────────────────────┘
                                         │
              CLUSTER KUBERNETES : Kyverno en mode Enforce
              ① l'image est-elle signée par la clé du pipeline ?   (verifyImages)
              ② le Pod respecte-t-il le durcissement ?              (validate)
              sinon l'API Kubernetes REFUSE la création.
```

### 1.4 Principes de conception

| # | Principe | Mise en œuvre |
|---|---|---|
| 1 | **Échouer fermé** | pas de preuve = pas de feu vert : `failurePolicy: Fail` sur le webhook Kyverno, `security-gate` exige `success` (et traite un `skipped` inattendu comme un échec), le hook pre-commit refuse le commit si ni Gitleaks ni Docker ne sont disponibles |
| 2 | **Construire une fois** | l'image scannée, signée et déployée est *la même* (même digest) |
| 3 | **Moindre privilège** | `permissions: contents: read` par défaut ; seuls `build`/`sign` reçoivent `packages: write` ; les clés ne sont lisibles que par les jobs de l'environnement `release` |
| 4 | **Chaîne d'outils épinglée** | actions GitHub épinglées par empreinte de commit ; images d'outils épinglées par digest ; manifeste Kyverno vérifié par SHA-256 avant application |
| 5 | **Même contrôle en local et en CI** | `scripts/iac-scan.sh`, `scripts/gitleaks-staged.sh`… sont exécutés tels quels par le pipeline |
| 6 | **Défense en profondeur** | un défaut est arrêté par plusieurs couches (pre-commit, CI, admission) ; contourner l'une ne contourne pas les autres |

---

## 2. Dépôt de départ et audit initial

L'énoncé suppose un « dépôt de départ fourni ». Aucun dépôt n'était joint : **je l'ai donc reconstitué à l'identique de la description** (les 4 premiers commits de l'historique, `fc547f7` à `2234962`). Il contient volontairement :

| Commit | Contenu | Défaut volontaire |
|---|---|---|
| `fc547f7` | application Flask, tests, `Dockerfile` | clé d'API **en dur** dans `app/app.py` (ligne 18) |
| `9c0c0b8` | manifestes Kubernetes | `privileged: true`, `runAsUser: 0`, `allowPrivilegeEscalation: true`, tag `:latest`, aucune limite de ressources, aucune `NetworkPolicy`, **`Secret` en clair** (`k8s/secret.yaml`) |
| `47da93e` | fichier `.env` « pour le développement local » | la même clé, committée dans un fichier de configuration |
| `2234962` | « Retrait du fichier `.env` du dépôt » | le fichier disparaît du dernier état **mais reste dans l'historique** — cas classique d'une fuite que l'on croit corrigée |

> Les valeurs sont **fictives** (générées aléatoirement pour ce TP) : aucun identifiant réel n'a été exposé.

### 2.1 Audit du dépôt de départ

Trois scanners lancés sur l'état de départ (dossier [`evidence/00-depart/`](evidence/00-depart/)) :

| Outil | Résultat | Détail |
|---|---|---|
| **Gitleaks** (historique complet, 4 commits) | **3 fuites** | `app/app.py:18` (commit `fc547f7`), `k8s/secret.yaml:8` (`9c0c0b8`), `.env:2` (`47da93e`) — règle `generic-api-key` |
| **Trivy config** (manifestes) | **19 non-conformités** : 3 HIGH, 5 MEDIUM, 11 LOW | dont `KSV-0017` (privilégié), `KSV-0014` (rootfs inscriptible), `KSV-0118` (contexte de sécurité par défaut), `KSV-0013` (`:latest`) |
| **Checkov** (manifestes) | **20 contrôles échoués** (71 réussis) | dont `CKV_K8S_16` (privilégié), `CKV_K8S_20`, `CKV_K8S_22`, `CKV_K8S_40`, `CKV2_K8S_6` (pas de NetworkPolicy) |

La fuite du `.env` montre que **supprimer un fichier ne suffit pas** : un secret committé est compromis tant qu'il n'est pas **révoqué**, quel que soit l'état actuel du code.

---

## 3. Étape 1 — Verrouillage des secrets

### 3.1 Trois lignes de défense

| Moment | Contrôle | Fichiers |
|---|---|---|
| Avant le commit | hook **pre-commit** Gitleaks sur les fichiers indexés | `.pre-commit-config.yaml`, `scripts/gitleaks-staged.sh` |
| Dans la CI | job **`secret-scan`**, premier du pipeline, **bloquant**, qui analyse **tout l'historique** | `.github/workflows/ci.yml` |
| Au stockage | secret applicatif **chiffré dans le dépôt** (SOPS + Age) | `.sops.yaml`, `secrets/notes-api-secret.enc.yaml` |

La CI est indispensable en plus du hook : un hook local peut être **contourné** (`git commit --no-verify`, hook non installé, poste différent). Le scénario T1 démontre les deux.

### 3.2 Hook pre-commit

`pre-commit install` installe un hook Git qui exécute `scripts/gitleaks-staged.sh`. Ce script lance `gitleaks git --pre-commit --staged` : seuls les fichiers **indexés** (`git add`) sont analysés, ce qui est rapide. Si le binaire `gitleaks` n'est pas installé, il utilise l'**image Docker officielle épinglée par digest** (la même que la CI). Si ni l'un ni l'autre n'est disponible, il **refuse le commit** (échec fermé).

La configuration [`.gitleaks.toml`](.gitleaks.toml) étend les règles par défaut (`useDefault = true`) : AWS, GitHub, Stripe, clés privées, clés d'API génériques… aucune règle n'est désactivée.

### 3.3 Étape `secret-scan` de la CI

```yaml
- uses: actions/checkout@…            # fetch-depth: 0 → tout l'historique
- run: docker run --rm -v "$PWD:/repo" … "$GITLEAKS_IMAGE" detect --source /repo \
         --config /repo/.gitleaks.toml --log-opts="HEAD" --redact --exit-code 1 \
         --report-format json --report-path /repo/ci-reports/gitleaks.json
```

- `fetch-depth: 0` : sans lui, `actions/checkout` ne récupère que le dernier commit et un secret ancien passerait inaperçu.
- `--log-opts="HEAD"` : tous les commits atteignables depuis le commit testé. J'ai évité `--all` car il analyserait aussi les **autres branches** (dont les branches de test T1 qui contiennent volontairement une fausse clé) et ferait échouer `main`.
- `--redact` : la valeur du secret n'apparaît jamais dans les journaux (qui sont, eux, lisibles par toute personne ayant accès au dépôt).
- Tous les autres jobs ont `needs: secret-scan` : **rien ne s'exécute tant que les secrets ne sont pas validés**.

### 3.4 Révocation, remplacement, externalisation

1. **Révocation** : la clé exposée (`nts_live_7f70…`) est déclarée **révoquée**. Comme elle est fictive, il n'y a pas de fournisseur auprès duquel la révoquer ; en situation réelle, c'est *la* première action (avant tout nettoyage Git), car la clé est à considérer comme connue de tiers dès le premier `git push`.
2. **Remplacement** : une **nouvelle** clé aléatoire (`secrets.token_hex(16)`) est générée. Elle n'a jamais transité par le dépôt en clair ni par ce rapport.
3. **Externalisation dans le code** : `app/app.py` ne contient plus de clé ; elle est lue depuis `API_KEY` (développement local) ou `API_KEY_FILE` (secret Kubernetes monté en fichier, préféré car la valeur n'apparaît pas dans l'environnement du processus). Sans clé configurée, les routes d'administration répondent **503** (échec fermé), et la comparaison utilise `hmac.compare_digest` (temps constant). Les tests ne contiennent plus aucune clé en dur : `conftest.py` en génère une aléatoire à chaque exécution.
4. **Chiffrement SOPS/Age** : `secrets/notes-api-secret.enc.yaml` est le manifeste `Secret` Kubernetes dont la valeur `stringData.API_KEY` est chiffrée (`ENC[AES256_GCM,…]`). Le dépôt ne contient que la **clé publique** Age (`.sops.yaml`). La **clé privée** n'est jamais versionnée : elle est sur le poste du développeur et dans le secret protégé `SOPS_AGE_KEY` de l'environnement GitHub `release`. Le déploiement fait `sops decrypt … | kubectl apply -f -` : le secret en clair n'existe jamais sur disque.

Preuve ([`evidence/step1-secrets/`](evidence/step1-secrets/01-sops-chiffrement-dechiffrement.txt)) : le fichier versionné est illisible ; avec la clé Age il se déchiffre (41 caractères, valeur non affichée) ; sans elle, `sops` répond `Failed to get the data key … FAILED`.

### 3.5 Pourquoi l'historique n'est pas réécrit

Les trois empreintes de fuite historiques sont listées dans [`.gitleaksignore`](.gitleaksignore) (commit + fichier + règle + ligne). Ce choix est **assumé et limité** :

- la clé est **révoquée** : la retirer de l'historique n'ajoute pas de sécurité (elle ne donne plus accès à rien) ;
- réécrire l'historique (`git filter-repo`) change tous les identifiants de commit, casse les clones et forks existants, et ne retire pas la clé des copies déjà faites ;
- les entrées sont **exactes** : toute *autre* fuite, ou tout nouveau commit qui réintroduirait ces fichiers, reste détecté et bloquant. Avec ce fichier, `gitleaks detect --log-opts=HEAD` répond « no leaks found » sur les 5 premiers commits.

### 3.6 Fichiers `.gitignore`

`.env`, `.env.*` (sauf `.env.example`), `*.key`, `age.key`, `keys.txt`, `cosign.key`, `*.dec.yaml` sont ignorés : une clé privée ou un secret déchiffré ne peut pas être ajouté par erreur avec `git add .`.

---

## 4. Étape 2 — Sécurisation de l'Infrastructure as Code

### 4.1 Analyse IaC bloquante dans la CI

Le script [`scripts/iac-scan.sh`](scripts/iac-scan.sh) (identique en local et en CI) exécute deux moteurs indépendants sur `k8s/` :

| Outil | Règle de blocage |
|---|---|
| **Trivy config** | échec si une non-conformité de sévérité **HIGH ou CRITICAL** est trouvée (`--exit-code 1`) ; les niveaux inférieurs sont rapportés (JSON conservé comme artefact) mais ne bloquent pas |
| **Checkov** | échec dès qu'**un** contrôle échoue (aucun *soft-fail*) |

Deux moteurs, car leurs catalogues se recoupent sans être identiques (par exemple `CKV_K8S_35` « secrets en fichier plutôt qu'en variable d'environnement » n'a pas d'équivalent Trivy). `iac-scan` est exigé par `build` (`needs`) : **si le manifeste est non conforme, aucune image n'est construite** (scénario T2).

**Résultat** sur le dépôt corrigé : Trivy **0** non-conformité restante, toutes sévérités confondues (contre 19 au départ), moyennant l'unique exception documentée ci-dessous ; Checkov **92 contrôles réussis, 0 échec** (contre 20 échecs au départ). La seule exception est documentée et bornée dans [`.trivyignore.yaml`](.trivyignore.yaml) : `KSV-0125` (MEDIUM, « registre de confiance ») pour `deployment.yaml`, car `ghcr.io` ne figure pas dans la liste par défaut de Trivy ; la confiance est garantie plus fortement par Kyverno (signature).

### 4.2 Manifestes durcis : défauts corrigés

Fichiers : [`k8s/deployment.yaml`](k8s/deployment.yaml), [`namespace.yaml`](k8s/namespace.yaml), [`serviceaccount.yaml`](k8s/serviceaccount.yaml), [`service.yaml`](k8s/service.yaml), [`networkpolicy.yaml`](k8s/networkpolicy.yaml).

| Défaut (départ) | Risque | Correction | Détecté par |
|---|---|---|---|
| `privileged: true` | le conteneur partage les périphériques et presque tous les droits de l'hôte : évasion triviale | `privileged: false` | Trivy `KSV-0017` (HIGH) · Checkov `CKV_K8S_16` · Kyverno `disallow-privileged` |
| exécution en **root** (`runAsUser: 0`) | un attaquant qui compromet l'application est root dans le conteneur | `runAsNonRoot: true`, `runAsUser/runAsGroup: 10001` (UID élevé, pour éviter tout conflit avec les utilisateurs de l'hôte) | `KSV-0012`, `KSV-0105`, `KSV-0020/21` · `CKV_K8S_40` · Kyverno `require-run-as-non-root` |
| `allowPrivilegeEscalation: true` | un binaire setuid peut regagner des droits | `allowPrivilegeEscalation: false` | `KSV-0001` · `CKV_K8S_20` · Kyverno `disallow-privilege-escalation` |
| système de fichiers racine inscriptible | persistance de logiciels malveillants, modification du code | `readOnlyRootFilesystem: true` ; seuls `/data`, `/tmp` (volumes `emptyDir` bornés) et le secret (lecture seule) sont montés | `KSV-0014` (HIGH) · `CKV_K8S_22` · Kyverno `require-read-only-root-filesystem` |
| capabilities Linux par défaut (`NET_RAW`…) | élargissement de la surface d'attaque réseau/noyau | `capabilities.drop: ["ALL"]` | `KSV-0003/0004/0106` · `CKV_K8S_28/37` · Kyverno `require-drop-all-capabilities` |
| pas de profil seccomp | tous les appels système sont autorisés | `seccompProfile: RuntimeDefault` | `KSV-0104`, `KSV-0030` |
| aucune limite CPU/mémoire | un pod peut affamer le nœud (déni de service) | `requests` et `limits` CPU/mémoire | `KSV-0011/0015/0016/0018` · `CKV_K8S_10–13` · Kyverno `require-resource-limits` |
| image `:latest`, `imagePullPolicy` implicite | un tag **mutable** : l'image exécutée peut changer sans modification du dépôt | référence par **digest SHA-256** (`@sha256:…`), `imagePullPolicy: Always` | `KSV-0013` · `CKV_K8S_14/15` · Kyverno `disallow-latest-or-missing-tag` |
| aucune `NetworkPolicy` | tout pod peut parler à tout pod et sortir sur Internet (mouvement latéral, exfiltration) | `default-deny-all` (entrant **et** sortant), + entrant limité au port 5000, + sortant limité au DNS (CoreDNS) | `CKV2_K8S_6` |
| `Secret` en clair dans Git, injecté en variable d'environnement | fuite via le dépôt, `kubectl describe`, journaux | secret chiffré SOPS, **monté en fichier** en lecture seule (`defaultMode: 0440`) | Gitleaks · `CKV_K8S_35` |
| jeton de compte de service monté par défaut | un pod compromis peut interroger l'API Kubernetes | `ServiceAccount` dédié, `automountServiceAccountToken: false` | `CKV_K8S_38` |
| pas de sondes | un pod défaillant reste dans le trafic | `readinessProbe` et `livenessProbe` sur `/healthz` | `CKV_K8S_8/9` |

### 4.3 Le digest et son « marqueur de place »

L'énoncé demande une référence par digest **ou** version immuable. Le digest n'est connu qu'**après** la construction de l'image ; il ne peut donc pas être écrit à la main dans le dépôt. Le manifeste contient un digest marqueur (`sha256:000…0`, invalide : un déploiement direct échoue de manière sûre) que [`scripts/render-manifests.sh`](scripts/render-manifests.sh) remplace, dans le job `deploy`, par le digest de l'image qui vient d'être signée. Les scanners voient une référence par digest (conforme), et le cluster ne reçoit jamais autre chose qu'un digest vérifié.

### 4.4 Image Docker

Le [`Dockerfile`](Dockerfile) applique les mêmes principes :

- image de base **épinglée par digest** (`python:3.13-slim@sha256:168d…`) ;
- `apt-get upgrade` des correctifs de sécurité Debian publiés après la construction de la base ;
- **`pip` désinstallé après usage** : l'image finale n'a plus d'installeur de paquets (surface d'attaque réduite) ;
- utilisateur **numérique** `10001` (indispensable : Kubernetes ne peut pas vérifier `runAsNonRoot` avec un nom d'utilisateur) ;
- étiquette `org.opencontainers.image.source` reliant l'image au dépôt.

Effet mesuré par Trivy sur la première version de l'image : **10 vulnérabilités HIGH/CRITICAL corrigibles** (4 paquets Debian — `apt`, `libapt-pkg7.0`, `libzstd1`, `zlib1g` — et 6 bibliothèques embarquées dans `pip` : `certifi` CRITICAL, `msgpack`, `urllib3`, `setuptools`). Après `apt-get upgrade` et retrait de `pip` : **0**.

---

## 5. Étape 3 — Chaîne de confiance : SBOM et signature

### 5.1 SBOM avec Syft

Le job `build` génère, **sur l'image qui va être publiée**, un SBOM CycloneDX :

```
docker run … anchore/syft:v1.57.2@sha256:… docker:tp4-notes-api:ci -o cyclonedx-json=/out/sbom.cdx.json
```

Résultat ([`evidence/T4-pipeline/04-sbom.cdx.json`](evidence/T4-pipeline/04-sbom.cdx.json)) : **CycloneDX 1.7, 2 765 composants** (95 bibliothèques, 1 système d'exploitation, 1 application, 2 668 fichiers). Il est conservé comme **artefact de build** (`rapport-image-et-sbom`) et, en plus, **attaché à l'image** sous forme d'attestation signée (voir §5.3). Si une CVE est publiée demain sur un composant, le SBOM permet de savoir *sans réanalyser* quelles images sont concernées.

### 5.2 Paire de clés Cosign

```
COSIGN_PASSWORD=… cosign generate-key-pair      # → cosign.key (chiffrée) + cosign.pub
```

| Fichier | Où il est | Pourquoi |
|---|---|---|
| `cosign.key` (privée, chiffrée par mot de passe) | **uniquement** dans le secret `COSIGN_PRIVATE_KEY` de l'environnement GitHub `release` (+ mot de passe dans `COSIGN_PASSWORD`) | seul le job `sign` peut signer |
| `cosign.pub` (publique) | dans le dépôt et dans la politique Kyverno | tout le monde peut vérifier, personne ne peut signer |

L'environnement **`release`** joue le rôle des « variables protégées » demandées par l'énoncé : il est **restreint à la branche `main`** (politique de déploiement par branche). Une branche, une pull request ou un workflow modifié sur une autre branche **ne peut pas lire ces secrets** : c'est le test T5 (§9.5).

### 5.3 Signature, attestation, vérification

Dans le job `sign` (`environment: release`, uniquement sur `main`) :

```
cosign sign   --key env://COSIGN_PRIVATE_KEY … ghcr.io/…/tp4-notes-api@sha256:b0429e39…
cosign attest --key env://COSIGN_PRIVATE_KEY --type cyclonedx --predicate sbom.cdx.json … @sha256:b0429e39…
cosign verify              --key cosign.pub … @sha256:b0429e39…       # contrôle immédiat
cosign verify-attestation  --key cosign.pub --type cyclonedx … @sha256:b0429e39…
```

Points à retenir :

- **On signe un digest, jamais un tag.** Une signature sur `:1.0` n'aurait aucune valeur, le tag pouvant être déplacé.
- La signature est déposée **dans le registre** (tag `sha256-<digest>.sig`), à côté de l'image ; l'attestation du SBOM dans `sha256-<digest>.att`.
- Le job **vérifie immédiatement** ce qu'il vient de signer avec la clé *publique* du dépôt : si la clé publique du dépôt ne correspond plus à la clé privée de la CI, le pipeline échoue ici et pas seulement au déploiement.
- Journal de transparence (Rekor) **désactivé** (`--tlog-upload=false`, `ignoreTlog: true` côté Kyverno) : la vérification est locale, déterministe et ne dépend d'aucun service externe. Voir limites (§12).
- **Format de signature « legacy »** : Cosign 3 produit par défaut un *bundle* au format récent que Kyverno 1.19 ne sait pas encore lire (« no signatures found »). `--new-bundle-format=false` produit le format `.sig`/`.att` compris par Kyverno (voir §11.2).

Preuve : [`evidence/T4-pipeline/02-ci-job-signature-cosign.log`](evidence/T4-pipeline/02-ci-job-signature-cosign.log) (« Signature et attestation SBOM verifiees pour ghcr.io/yassinedhml/tp4-notes-api@sha256:b0429e39… »).

---

## 6. Étape 4 — Gouvernance au déploiement (Kyverno)

### 6.1 Cluster et installation

Un cluster **kind** (Kubernetes dans Docker, v1.37) est utilisé de deux façons : en **local** (laboratoire des scénarios, cluster `tp4`) et dans la **CI** (cluster éphémère créé par le job `deploy`). Kyverno est installé par [`scripts/install-kyverno.sh`](scripts/install-kyverno.sh) : version `v1.19.2` **et** empreinte SHA-256 du manifeste d'installation sont figées ; un manifeste modifié en amont serait refusé avant d'être appliqué au cluster.

### 6.2 Politique n°1 — `verify-image-signatures` (Enforce)

[`policies/verify-image-signatures.yaml`](policies/verify-image-signatures.yaml) : toute image d'un Pod du namespace `notes` doit porter une **signature Cosign valide pour la clé publique du pipeline**.

| Paramètre | Rôle |
|---|---|
| `imageReferences: ["*"]` | **toutes** les images sont vérifiées. Avec un motif limité à notre registre, une image d'un autre registre échapperait à la politique |
| `failureAction: Enforce` | violation = requête **refusée** |
| `required: true` | une image **sans** signature est refusée (pas seulement une signature invalide) |
| `verifyDigest` + `mutateDigest` | Kyverno remplace le tag par le **digest vérifié** : ce qui s'exécute est exactement ce qui a été signé (pas de fenêtre entre vérification et téléchargement) |
| `webhookConfiguration.failurePolicy: Fail` | si Kyverno est indisponible, l'API **refuse** au lieu de laisser passer (échec fermé) |
| `attestors.keys.publicKeys` | la clé publique `cosign.pub` |
| `imageRegistryCredentials.secrets: [ghcr-pull]` | identifiants de lecture du registre privé GHCR (secret `kubernetes.io/dockerconfigjson` du namespace `kyverno`, créé par la CI avec le jeton éphémère du workflow) |

Comme Kyverno génère automatiquement les règles équivalentes pour les contrôleurs (`autogen`), un **Deployment** non conforme est refusé dès sa création, avant même que ses Pods existent.

### 6.3 Politique n°2 — `require-pod-hardening` (Enforce)

[`policies/require-pod-hardening.yaml`](policies/require-pod-hardening.yaml) transforme les règles de l'étape 2 en **obligations du cluster**. Même si quelqu'un modifie un manifeste ou contourne la CI, un Pod non conforme est rejeté. Sept règles, chacune avec un message explicite :

| Règle | Exigence |
|---|---|
| `disallow-latest-or-missing-tag` | un tag ou digest explicite, **jamais `:latest`** |
| `disallow-privileged` | `privileged` doit être `false` (ou absent) |
| `require-run-as-non-root` | `runAsNonRoot: true` |
| `disallow-privilege-escalation` | `allowPrivilegeEscalation: false` |
| `require-read-only-root-filesystem` | `readOnlyRootFilesystem: true` |
| `require-drop-all-capabilities` | `capabilities.drop: ["ALL"]` |
| `require-resource-limits` | limites CPU et mémoire |

Test **hors ligne** avec le Kyverno CLI ([`scripts/policy-test.sh`](scripts/policy-test.sh), preuve : [`evidence/T3-admission/02-…`](evidence/T3-admission/02-test-hors-ligne-politique-durcissement.txt)) : le manifeste du dépôt de départ échoue les **7 règles sur 7** ; le manifeste durci les réussit **7 sur 7**.

### 6.4 Périmètre

Les deux politiques ciblent le **namespace applicatif `notes`** (« toute image déployée dans le namespace applicatif »). Appliquées à tout le cluster, elles bloqueraient `kube-system` (plugin réseau privilégié) et Kyverno lui-même. Le namespace porte aussi les étiquettes *Pod Security Admission* `warn`/`audit: restricted` : Kubernetes signale les écarts, et **Kyverno est l'unique point de décision** qui refuse (messages cohérents, une seule politique à auditer).

---

## 7. Le pipeline CI/CD de bout en bout

Fichier : [`.github/workflows/ci.yml`](.github/workflows/ci.yml). Déclenché sur `main`, sur les branches `test/**` (scénarios), sur les pull requests vers `main`, chaque lundi (nouvelles CVE sans nouveau commit) et manuellement.

| Job | Rôle | Bloque si… | Dépend de |
|---|---|---|---|
| `secret-scan` | Gitleaks, historique complet | un secret est détecté | — |
| `iac-scan` | Trivy config + Checkov | HIGH/CRITICAL (Trivy) ou tout échec (Checkov) | `secret-scan` |
| `app-checks` | pytest (couverture ≥ 90 %), Bandit (SAST), pip-audit (SCA) | test en échec, HIGH Bandit, dépendance vulnérable | `secret-scan` |
| `build` | build, **scan Trivy de l'image**, SBOM Syft, push GHCR (main seulement) | HIGH/CRITICAL corrigible dans l'image | `iac-scan`, `app-checks` |
| `sign` | signature + attestation SBOM + vérification (environnement `release`) | signature ou vérification impossible | `build` |
| `deploy` | kind éphémère, Kyverno Enforce, **2 contrôles négatifs**, SOPS, déploiement, test de l'API | une image non signée ou un Pod privilégié est *accepté*, ou le pod n'est pas actif | `build`, `sign` |
| `defectdojo` (bonus) | envoi des rapports JSON | non bloquant ; ignoré sans `DEFECTDOJO_URL` | scans |
| `security-gate` | agrège tous les résultats | tout job obligatoire n'est pas `success` | tous |

`security-gate` est le **seul contrôle exigé par la protection de la branche `main`** (statut requis, historique linéaire, pas de force-push, voir [`evidence/gouvernance/`](evidence/gouvernance/01-protection-branche-et-environnement-release.txt)). Il traite un job « ignoré » comme un échec sur `main` (un `sign` ou `deploy` sauté ne doit jamais donner un feu vert) et comme normal sur les autres branches.

**Les contrôles négatifs du job `deploy`** prouvent que la barrière fonctionne *dans* le pipeline, pas seulement dans mes essais manuels :

1. déployer `nginx:1.27` (non signé) doit être **refusé** (`no signatures found`) ;
2. déployer notre image **signée** avec `privileged: true` doit être **refusé** par `require-pod-hardening`.

Si l'un des deux était accepté, le job échouerait.

Durée d'un pipeline complet sur `main` : **environ 5 minutes** (run [47085652932](https://github.com/YassineDHML/tp4-devsecops-supply-chain/actions/runs/47085652932) : secret-scan 8 s, iac-scan 41 s, build 1 min 29 s, sign 19 s, deploy 1 min 56 s).

---

## 8. Étape 5 (bonus) — DefectDojo

### 8.1 Mise en œuvre

[`scripts/defectdojo-upload.sh`](scripts/defectdojo-upload.sh) envoie les rapports JSON à l'API REST `POST /api/v2/import-scan/` :

| Rapport | `scan_type` DefectDojo |
|---|---|
| `gitleaks.json` | Gitleaks Scan |
| `trivy-config.json`, `trivy-image.json` | Trivy Scan |
| `checkov.json` | Checkov Scan |
| `bandit.json` | Bandit Scan |
| `pip-audit.json` | pip-audit Scan |
| `sbom.cdx.json` | CycloneDX Scan |

L'import utilise `auto_create_context` (produit « Notes API » et engagement créés au premier envoi) et `deduplication_on_engagement`. Le jeton d'API est un **secret** (`DEFECTDOJO_TOKEN`), jamais dans le dépôt. Le job CI `defectdojo` appelle le même script, mais reste **ignoré** tant que la variable `DEFECTDOJO_URL` n'est pas définie : un DefectDojo local n'est pas joignable depuis un runner GitHub (voir limites).

### 8.2 Démonstration locale (DefectDojo 3.5.400 en Docker)

Preuves : [`evidence/step5-defectdojo/`](evidence/step5-defectdojo/).

| Envoi | Résultat |
|---|---|
| 1. audit du dépôt de départ (Gitleaks + Trivy config + Checkov) | **42 alertes** (3 + 19 + 20) |
| 2. **le même rapport est renvoyé** | alertes actives hors doublons : toujours **42** ; **42 marquées doublon** |
| 3. rapports de la CI sur le dépôt corrigé (7 outils) | 0 secret, 0 alerte Checkov, 0 alerte image/SAST/SCA, **1 MEDIUM** Trivy (`KSV-0125`) : l'exception correspondante n'était pas encore effective à ce moment (chemin erroné, voir [§11.7](#117-autres-points)) |

État final : **43 alertes actives** (6 High, 26 Medium, 11 Low), 42 doublons écartés. Le triage se fait donc sur 43 lignes au lieu de 85, et l'écart entre l'état de départ (42 alertes dont 6 High) et l'état corrigé (1 seule alerte MEDIUM, aujourd'hui couverte par l'exception documentée) est visible d'un coup d'œil.

> **Piège rencontré** : par défaut, DefectDojo n'applique **aucune** déduplication (« Deduplicate findings » est désactivé dans les paramètres système). Au premier essai, le re-import a produit 42 alertes en double. Il faut activer ce paramètre (`PUT /api/v2/system_settings/1/ {"enable_deduplication": true}`) avant d'importer.

---

## 9. Scénarios de validation T1 à T4 (et T5)

| Test | Action simulée | Contrôle sollicité | Résultat attendu | Résultat observé |
|---|---|---|---|---|
| **T1** | commit contenant une fausse clé AWS/API | hook pre-commit puis `secret-scan` | rejet du commit ou échec de la CI | ✅ **commit rejeté** par le hook ; une fois le hook contourné, **CI en échec** au premier job |
| **T2** | `privileged: true` dans le manifeste | `iac-scan` | échec avant toute construction d'image | ✅ `iac-scan` **échoue**, `build` **non exécuté** |
| **T3** | image construite localement, poussée, `kubectl apply` | Kyverno | blocage par l'API K8s | ✅ **refus** (aucune signature ; puis signature d'une autre clé) |
| **T4** | pipeline complet sur code sain | CI + Cosign + Kyverno | déploiement autorisé, SBOM généré, pod actif | ✅ pipeline **vert**, pod `1/1 Running`, SBOM de 2 765 composants |
| **T5** (en plus) | une branche tente de lire la clé de signature | environnement `release` | accès refusé | ✅ job **refusé** avant d'exécuter la moindre étape |

### 9.1 T1 — fausse clé d'accès cloud

Un fichier `app/cloud_config.py` contient un faux couple AWS (`AKIA…` + secret de 40 caractères, générés aléatoirement, **sans valeur** — jamais valides).

**a) Le hook pre-commit refuse le commit** ([`evidence/T1-secrets/01-pre-commit-rejet.txt`](evidence/T1-secrets/01-pre-commit-rejet.txt)) :

```
$ git commit -m "Ajout de la configuration cloud"
Gitleaks - detection de secrets (fichiers indexes).......................Failed
- hook id: gitleaks
- exit code: 1
WRN leaks found: 2
Finding:     AWS_SECRET_ACCESS_KEY = "REDACTED"   RuleID: generic-api-key   File: app/cloud_config.py  Line: 3
Finding:     REDACTED                             RuleID: aws-access-token  File: app/cloud_config.py  Line: 2
```

Aucun commit n'est créé (`git log` inchangé).

**b) Le hook est contourné** (`git commit --no-verify`, comme le ferait un développeur pressé ou un poste sans hook) puis la branche est poussée ([`02-contournement-du-hook-et-push.txt`](evidence/T1-secrets/02-contournement-du-hook-et-push.txt)). **La CI prend le relais** : [run 47083227466](https://github.com/YassineDHML/tp4-devsecops-supply-chain/actions/runs/47083227466) ([journal](evidence/T1-secrets/03-ci-secret-scan-echec.log), [résumé des jobs](evidence/T1-secrets/04-ci-jobs-resume.txt)) : `secret-scan` **échoue** (`leaks found: 2`), les 5 autres jobs sont **ignorés** (`skipped`), `Security gate` **échoue**.

C'est l'intérêt de la double barrière : le hook est une aide au développeur, la CI est le contrôle **qui ne peut pas être contourné**.

### 9.2 T2 — manifeste avec `privileged: true`

Une modification d'une ligne (`privileged: false` → `true`) sur la branche `test/t2-privileged`.

- **En local** ([`evidence/T2-iac/01-…`](evidence/T2-iac/01-scan-local-privileged-true.txt)) : Trivy `KSV-0017 (HIGH)` et Checkov `CKV_K8S_16` échouent, le script retourne « SCAN IaC : ECHEC ».
- **En CI** : [run 47083311626](https://github.com/YassineDHML/tp4-devsecops-supply-chain/actions/runs/47083311626) ([journal](evidence/T2-iac/02-ci-iac-scan-echec.log), [résumé](evidence/T2-iac/03-ci-jobs-resume.txt)) : `Scan IaC` **échoue**, `Build, scan d'image, SBOM et publication` est **ignoré** : **aucune image n'a été construite**, comme demandé. Les tests applicatifs (`app-checks`) sont passés : l'échec vient bien de l'infrastructure, pas du code.

### 9.3 T3 — image construite localement, poussée, `kubectl apply`

Script reproductible : [`scripts/lab-t3.sh`](scripts/lab-t3.sh) ; journal complet : [`evidence/T3-admission/01-lab-t3-image-locale-refusee.txt`](evidence/T3-admission/01-lab-t3-image-locale-refusee.txt). Le « développeur » construit l'image sur son poste, la pousse dans un registre local joint au réseau de kind, puis applique le manifeste.

**T3a — image non signée :**

```
$ kubectl apply -f rendered/deployment.yaml
Error from server: admission webhook "mutate.kyverno.svc-fail" denied the request:
resource Deployment/notes/notes-api was blocked due to the following policies
verify-image-signatures:
  autogen-require-cosign-signature: 'failed to verify image 172.21.0.3:5000/notes-api@sha256:824bb129…:
  .attestors[0].entries[0].keys: no signatures found'
```

**T3b — l'attaquant signe avec *sa propre* clé** (une paire Cosign qu'il a générée) :

```
verify-image-signatures:
  autogen-require-cosign-signature: '… .attestors[0].entries[0].keys:
  no matching signatures: invalid signature when validating ASN.1 encoded signature'
```

Dans les deux cas, le code de sortie de `kubectl` est `1` et **aucune ressource n'est créée** (`No resources found in notes namespace`). Le deuxième cas est le plus instructif : **une signature ne suffit pas, il faut la signature de *notre* clé**. Un attaquant qui contrôle le registre peut déposer une image et une signature, mais pas une signature valide pour `cosign.pub`.

Le refus d'un Pod **signé mais non conforme** est démontré dans la CI (contrôle négatif 2 du job `deploy`) et hors ligne (§6.3).

### 9.4 T4 — pipeline complet sur du code sain

[Run 47085652932](https://github.com/YassineDHML/tp4-devsecops-supply-chain/actions/runs/47085652932) (`main`, commit `76ceb07`) : **tous les jobs réussissent**, `Security gate` est vert ([`evidence/T4-pipeline/00-ci-jobs-resume.txt`](evidence/T4-pipeline/00-ci-jobs-resume.txt)).

| Attendu par l'énoncé | Preuve |
|---|---|
| contrôles passés | `secret-scan`, `iac-scan`, `app-checks` verts |
| **SBOM généré** | « SBOM CycloneDX 1.7 : 2765 composants » ([journal build](evidence/T4-pipeline/01-ci-job-build-scan-sbom-push.log), [fichier](evidence/T4-pipeline/04-sbom.cdx.json)) |
| image signée | `Signing artifact… Pushing signature to: ghcr.io/yassinedhml/tp4-notes-api` puis `cosign verify` OK ([journal signature](evidence/T4-pipeline/02-ci-job-signature-cosign.log)) |
| **déploiement autorisé** | `deployment.apps/notes-api created` puis `deployment "notes-api" successfully rolled out` ([journal déploiement](evidence/T4-pipeline/03-ci-job-deploiement-kyverno.log)) |
| **pod actif** | `notes-api-666c796c98-6qhrh   1/1   Running` ([état final](evidence/T4-pipeline/05-etat-final-du-deploiement.txt)) |
| l'image exécutée est celle qui a été signée | pod : `ghcr.io/yassinedhml/tp4-notes-api@sha256:b0429e39…` = digest signé par le job `sign` |
| l'application répond | `{"status":"ok"}` sur `/healthz` ; `/api/admin/stats` sans clé → **HTTP 401** |
| la barrière a joué | contrôle négatif 1 (`nginx` : `no signatures found`) et 2 (Pod privilégié refusé) |

Le dernier pipeline complet sur `main` (commit `b2c7731`, [run 47089163755](https://github.com/YassineDHML/tp4-devsecops-supply-chain/actions/runs/47089163755), [résumé](evidence/T4-pipeline/06-dernier-pipeline-sur-main.txt)) est également **entièrement vert**, avec Trivy à **0 non-conformité** (exception `KSV-0125` désormais effective) et Checkov à 92 réussis / 0 échec. Le run précédent (47088258942) avait échoué sur une course au démarrage de Kyverno, corrigée depuis (§11.7).

### 9.5 T5 (en plus) — une branche ne peut pas signer

Pour étayer la thèse « la clé de signature n'est utilisable que par la CI de `main` », un workflow minimal sur la branche `test/t5-sign-from-branch` déclare `environment: release` et tente de lire `COSIGN_PRIVATE_KEY`. Résultat ([`evidence/T5-…`](evidence/T5-branche-sans-acces-a-la-cle/01-job-refuse-par-l-environnement-release.txt)) :

```
X Branch "test/t5-sign-from-branch" is not allowed to deploy to release due to environment protection rules.
{"conclusion":"failure","name":"try-sign","nombre_etapes_executees":0}
```

Le job est refusé **avant** d'exécuter la moindre étape : le secret n'est jamais exposé au code de la branche.

---

## 10. Synthèse technique

### 10.1 Vulnérabilités corrigées dans les manifestes IaC

Détail au [§4.2](#42-manifestes-durcis--défauts-corrigés). En résumé, 12 défauts du dépôt de départ (19 alertes Trivy dont 3 HIGH, 20 échecs Checkov) sont éliminés : **conteneur privilégié, exécution en root, escalade de privilèges, système de fichiers inscriptible, capabilities Linux, absence de seccomp, absence de limites, tag mutable `:latest`, absence de cloisonnement réseau, secret en clair, jeton d'API Kubernetes monté, absence de sondes**. Résultat mesuré : Trivy 19 → **0**, Checkov 20 échecs → **0** (92 contrôles réussis).

Les corrections ne reposent pas sur la bonne volonté : chacune est vérifiée **trois fois** — à la CI (Trivy/Checkov), à l'admission (Kyverno `require-pod-hardening`), et à l'exécution (le pod tourne réellement sous ces contraintes, avec `/data` et `/tmp` comme seuls volumes inscriptibles).

### 10.2 Comment la chaîne cryptographique empêche de contourner la CI

**L'idée centrale** : le cluster ne fait pas confiance à *qui* déploie ni à *comment*, mais à une **preuve vérifiable** — une signature produite par une clé que seule la CI de `main` peut utiliser.

```
 code ──► CI (contrôles) ──► image@digest ──signature(clé privée CI)──► registre
                                                                          │
 kubectl apply ──► API Kubernetes ──► Kyverno : signature valide pour cosign.pub ? ──► oui : admis
                                                                                   └─► non : REFUSÉ
```

| Tentative de contournement | Pourquoi elle échoue | Preuve |
|---|---|---|
| Construire une image sur son poste et la déployer | pas de signature → refus (`no signatures found`) | T3a |
| Signer soi-même l'image avec une autre clé | la signature ne correspond pas à `cosign.pub` → refus (`no matching signatures`) | T3b |
| Lire la clé privée depuis une branche ou un workflow modifié | les secrets sont liés à l'environnement `release`, **restreint à `main`** : le job est refusé avant son premier pas | T5 |
| Déplacer un tag (`:1.0`, `:latest`) vers une autre image | on signe et on déploie un **digest** ; un tag n'est jamais déployé tel quel | §4.3, §6.2 |
| Passer par l'API Kubernetes sans la CI avec un Pod « pratique » (root, privilégié) | `require-pod-hardening` refuse, même si l'image est signée | §6.3, CI (contrôle négatif 2) |
| Faire passer une configuration non conforme dans le dépôt | `iac-scan` bloque avant la construction | T2 |
| Faire fuiter un secret dans Git | hook, puis CI avec historique | T1 |
| Désactiver Kyverno pour « faire passer » un déploiement | `failurePolicy: Fail` : webhook injoignable = requête refusée | §6.2 |
| Modifier le pipeline lui-même | protection de branche (statut `Security gate` requis) ; relecture du diff | §7 |

**Pourquoi la signature porte sur le digest.** Le digest est l'empreinte du contenu : si un seul octet de l'image change, le digest change et la signature n'est plus valide. La signature relie donc de façon infalsifiable *cette* image à *ce* pipeline. Et `mutateDigest` garantit que l'image que le kubelet télécharge est celle que Kyverno vient de vérifier, pas un tag qui aurait bougé entre-temps.

**Séparation des pouvoirs.** La clé *publique* (dans le dépôt et la politique) permet de vérifier ; la clé *privée* (dans l'environnement protégé) permet de signer. Un développeur peut modifier le code, le manifeste, même la politique dans une pull request relue, mais **personne ne peut produire une signature valide en dehors du job `sign` de `main`**.

**Limites honnêtes de cette garantie** (voir aussi §12) : elle protège contre le *contournement* de la CI, pas contre sa *compromission*. Un attaquant qui prendrait le contrôle de la branche `main` (ou volerait la clé privée et son mot de passe) pourrait faire signer une image malveillante ; un administrateur du cluster peut supprimer une politique. D'où l'importance de la protection de branche, de la relecture, des journaux d'audit, et de la rotation des clés.

---

## 11. Difficultés rencontrées et décisions

### 11.1 Kyverno 1.20 n'exécute plus les `ClusterPolicy`

L'énoncé demande des `ClusterPolicy`. La dernière version (1.20.0, novembre 2026) a **supprimé l'exécution** de l'API historique `kyverno.io/v1` : `kubectl apply` répond *« Kyverno v1.20 removed execution of legacy kyverno.io policy types and no longer accepts create or update requests »*. Décision : **épingler Kyverno 1.19.2** (dernière 1.19, qui exécute encore les `ClusterPolicy`) et respecter l'énoncé. La version est figée avec son empreinte dans `install-kyverno.sh`. Le cluster signale déjà la dépréciation : en production, la migration vers `ImageValidatingPolicy` et `ValidatingPolicy` (API `policies.kyverno.io`, règles en CEL) serait à planifier avant de monter de version.

### 11.2 Cosign 3 et Kyverno 1.19 : formats de signature

Avec Cosign 3.1.6, la première signature ne passait pas : Kyverno répondait `no signatures found` alors que la signature était bien dans le registre. Cause : Cosign 3 écrit par défaut un *bundle* (artefact OCI référent) que Kyverno 1.19 ne lit pas ; il lit le format historique `sha256-<digest>.sig`. Solution : `--new-bundle-format=false` (signature **et** attestation, ainsi qu'à la vérification d'attestation). Cosign annonce que ce drapeau sera supprimé : ce point est à revoir lors de la migration vers Kyverno 1.20+ (cf. §11.1). Autre détail de Cosign 3 : `--tlog-upload=false` n'est plus compatible avec la configuration de signature par défaut ; il faut ajouter `--use-signing-config=false`.

### 11.3 Registre local dans le laboratoire T3

Pour que Kyverno vérifie une image d'un registre local en HTTP sans affaiblir la politique (pas d'option `allowInsecureRegistry`), l'image est référencée par l'**adresse IP privée** du conteneur-registre sur le réseau de kind : la bibliothèque d'accès aux registres utilisée par Kyverno et Cosign traite automatiquement les adresses RFC 1918 en HTTP. La politique testée est donc **exactement** celle du dépôt.

### 11.4 GHCR : premier `docker push` refusé

Le tout premier `docker push` vers GHCR a été refusé (`error from registry: denied`) alors que la connexion réussissait et que le jeton avait `packages: write`. Un test minimal sur une branche jetable (quatre images vides) a montré que le compte, le jeton et le nom du paquet fonctionnent. Après ce test (qui a créé le paquet), la ré-exécution du job `build` a réussi. La cause exacte n'est pas établie avec certitude (probablement liée à la création initiale du paquet). **Conséquence pratique** : le premier déploiement sur un nouveau compte peut nécessiter une ré-exécution. Ce test a créé des paquets résiduels dans GHCR (`tp4-diag-a`, `tp4-diag-d`, `tp4-devsecops-supply-chain/notes-api`, ainsi que le tag `diag` du paquet `tp4-notes-api`), contenant uniquement des images vides : le jeton disponible ne permet pas de les supprimer, ils sont à supprimer depuis l'interface GitHub (Packages).

### 11.5 Visibilité du dépôt et du registre

Le dépôt a été **créé en privé** (la création directe en dépôt public n'a pas été autorisée par l'environnement d'exécution), puis **passé en public par l'étudiant** pour le rendu : le code, l'historique de départ (qui contient les fausses clés fictives), les pipelines et les branches de preuve sont donc consultables sans compte, ce qui a permis de produire les captures d'écran de l'interface GitHub du compte rendu. **Le paquet d'images GHCR est resté privé** (un jeton anonyme n'obtient aucun accès à `ghcr.io/yassinedhml/tp4-notes-api`) : Kyverno et le kubelet continuent de recevoir des identifiants de lecture éphémères (`imagePullSecrets` et `imageRegistryCredentials`). Rendre l'image publique est possible depuis les réglages du paquet, mais n'est pas nécessaire. Le passage en public n'a pas modifié les secrets, qui restent dans l'environnement protégé `release`.

### 11.6 Dependabot : effet de bord annulé

J'avais ajouté une configuration Dependabot. Elle a immédiatement ouvert 4 pull requests et déclenché une dizaine d'exécutions de CI inutiles sur un dépôt alors privé, aux minutes de CI comptées. Les exécutions ont été annulées, les 4 PR fermées (branches supprimées) et la configuration retirée du dépôt (commit `dc34f48`). Le déclenchement de la CI sur `push` est aussi restreint à `main` et `test/**`.

### 11.7 Autres points

- **Format des noms d'étapes YAML** : un nom d'étape contenant `: ` doit être entre guillemets (deux erreurs détectées par `actionlint`, que j'ai ajouté à mon flux de travail).
- **Chemin de l'exception Trivy** : `.trivyignore.yaml` doit désigner `deployment.yaml` (chemin relatif au dossier scanné), pas `k8s/deployment.yaml` ; la première version ne supprimait rien, détecté en important le rapport JSON dans DefectDojo (1 alerte MEDIUM subsistante).
- **Course au démarrage de Kyverno** : sur un des runs, `kubectl apply -f policies/` a échoué avec `connect: connection refused` sur le webhook de validation des politiques, alors que les pods Kyverno étaient déjà `Available`. Le job `deploy` ne réessayait pas. Solution : [`scripts/apply-policies.sh`](scripts/apply-policies.sh), qui réessaie (12 fois, 5 s) avant d'échouer franchement. Un pipeline de sécurité qui échoue de façon aléatoire est un pipeline que l'on finit par contourner : la fiabilité fait partie de la sécurité.
- **Artefacts d'une ré-exécution partielle** : après `gh run rerun --failed`, le téléchargement d'un artefact dont le nom existe déjà échoue (`digest-mismatch`). Un nouveau `push` règle le problème.

---

## 12. Limites et pistes d'amélioration

| Limite | Piste |
|---|---|
| **Pas de journal de transparence** (Rekor désactivé) : on ne peut pas prouver publiquement *quand* une signature a été produite | signature **sans clé** (Sigstore *keyless*, identité OIDC de GitHub Actions) avec Fulcio + Rekor ; Kyverno vérifierait alors l'**identité du workflow** (`subject` = ce dépôt, `main`) plutôt qu'une clé à protéger |
| La clé privée Cosign existe et peut être volée | rotation périodique, stockage dans un KMS / HSM (`cosign sign --key awskms://…`) ; ou keyless (aucune clé à voler) |
| Un administrateur du cluster peut supprimer une politique Kyverno | RBAC strict, politiques déployées par GitOps (Argo CD / Flux) avec réconciliation, alerte sur toute modification |
| La CI peut être compromise (ex. un workflow modifié sur `main`) | pull requests obligatoires avec relecture (`CODEOWNERS` sur `.github/`), actions épinglées par commit (déjà fait), protection de l'environnement par approbation |
| Cluster de démonstration **éphémère** (kind dans la CI) : le déploiement n'est pas persistant | cible réelle (cluster managé) : même chaîne, `kubectl apply` remplacé par un déploiement GitOps |
| **Enforcement de la `NetworkPolicy` non testé** (dépend du CNI du cluster) | test de connectivité dans la CI : un pod doit joindre le DNS et être bloqué vers Internet (nécessite un pod d'essai signé) |
| `ClusterPolicy` dépréciée (§11.1) | migration vers `ImageValidatingPolicy` / `ValidatingPolicy` |
| **DefectDojo local** : le job CI d'import ne peut pas joindre `localhost` | instance hébergée (ou tunnel), puis variable `DEFECTDOJO_URL` + secret `DEFECTDOJO_TOKEN` |
| Les valeurs de secrets de démonstration sont fictives | en production : rotation automatique, secret manager (Vault) à la place de SOPS si la rotation est fréquente |
| `apt-get upgrade` dans le `Dockerfile` rend la construction **non reproductible** (dépend de la date) | compromis assumé (correctifs de sécurité) ; build reproductible + mise à jour de la base par pull request |

---

## 13. Annexes

### 13.1 Reproduire le travail

```bash
git clone https://github.com/YassineDHML/tp4-devsecops-supply-chain && cd tp4-devsecops-supply-chain
pip install pre-commit && pre-commit install                # hook Gitleaks
bash scripts/iac-scan.sh k8s ci-reports                     # analyse IaC (Docker requis)
bash scripts/policy-test.sh                                 # politique de durcissement, hors ligne

kind create cluster --name tp4                              # laboratoire local
bash scripts/install-kyverno.sh
kubectl apply -f k8s/namespace.yaml && bash scripts/apply-policies.sh policies
kubectl -n kyverno create secret docker-registry ghcr-pull \
  --docker-server=ghcr.io --docker-username=<utilisateur> --docker-password=<jeton>
bash scripts/lab-t3.sh                                      # T3 : image locale refusée

# Déchiffrer le secret applicatif (clé Age privée requise)
SOPS_AGE_KEY_FILE=age.key sops decrypt secrets/notes-api-secret.enc.yaml | kubectl apply -f -
```

Configuration GitHub requise : environnement `release` (branche `main` uniquement) avec les secrets `COSIGN_PRIVATE_KEY`, `COSIGN_PASSWORD`, `SOPS_AGE_KEY` ; statut requis `Security gate` sur `main`.

### 13.2 Arborescence du dépôt

```
.github/workflows/ci.yml          pipeline complet
app/  tests/  Dockerfile  requirements*.txt     application Notes API
k8s/                               manifestes durcis (+ NetworkPolicy)
policies/                          2 ClusterPolicy Kyverno (Enforce)
secrets/notes-api-secret.enc.yaml  secret chiffré SOPS/Age
.sops.yaml  .gitleaks.toml  .gitleaksignore  .trivyignore.yaml  .pre-commit-config.yaml
cosign.pub                         clé publique de signature
scripts/                           iac-scan, gitleaks-staged, install-kyverno, apply-policies,
                                   render-manifests, lab-t3, policy-test, defectdojo-upload
evidence/                          preuves d'exécution (journaux, sorties de terminal)
```

### 13.3 Branches de preuve

| Branche | Rôle |
|---|---|
| `main` | code sain, pipeline complet (T4) |
| `test/t1-secret-leak` | T1 : fausse clé AWS, hook contourné |
| `test/t2-privileged` | T2 : `privileged: true` |
| `test/t5-sign-from-branch` | T5 : tentative d'accès à la clé de signature |

### 13.4 Gestion des clés (hors dépôt)

Les clés ont été générées sur le poste, copiées dans les secrets de l'environnement `release` (lisibles seulement par les jobs de `main`), puis conservées dans `C:\Users\Youssef\.tp4-keys\` (`age.key`, `cosign.key`, `cosign.password`, `cosign.pub`). **Dans un projet réel, `cosign.key` et son mot de passe seraient supprimés du poste après dépôt dans la CI** ; ils sont conservés ici pour permettre de rejouer le TP et seront à effacer après la remise. Les valeurs des secrets GitHub ne sont jamais relisibles (`gh secret list` n'affiche que les noms).

### 13.5 Index des preuves

| Dossier | Contenu |
|---|---|
| `evidence/00-depart/` | audit du dépôt de départ (Gitleaks, Trivy, Checkov) |
| `evidence/step1-secrets/` | chiffrement SOPS et déchiffrement avec/sans clé |
| `evidence/T1-secrets/` | rejet du commit, contournement, échec de la CI |
| `evidence/T2-iac/` | scan local et échec de la CI avant la construction |
| `evidence/T3-admission/` | refus Kyverno (image non signée, mauvaise clé), test hors ligne de la politique |
| `evidence/T4-pipeline/` | journaux build/signature/déploiement, SBOM, état final du déploiement |
| `evidence/T5-branche-sans-acces-a-la-cle/` | job refusé par l'environnement protégé |
| `evidence/step5-defectdojo/` | imports DefectDojo, déduplication, état final |
| `evidence/gouvernance/` | protection de branche, environnement `release` |
