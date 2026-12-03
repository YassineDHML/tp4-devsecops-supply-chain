# TP4 DevSecOps : Supply Chain logicielle et Policy-as-Code

Application **Notes API** (Flask : API REST + interface web) livrée par une chaîne **Zero-Trust** :
aucun artefact ne peut s'exécuter dans le cluster Kubernetes s'il n'a pas été **construit, analysé et
signé par le pipeline CI/CD**.

> Rapport complet (explications, preuves, résultats des tests T1 à T4) : **[RAPPORT.md](RAPPORT.md)**.
> Compte rendu au format PDF (avec captures) : **[Compte_Rendu_TP4_DevSecOps.pdf](Compte_Rendu_TP4_DevSecOps.pdf)** (sources LaTeX : `docs/compte-rendu/`).

## Ce que fait la chaîne

```
 commit ──► pre-commit (Gitleaks) ──► push ──► CI GitHub Actions
                                                │
   secret-scan (Gitleaks, historique) ──┬───────┤
   iac-scan (Trivy config + Checkov) ───┤       │  un échec ARRÊTE le pipeline
   tests + SAST + SCA ──────────────────┘       │  avant la construction de l'image
                                                ▼
   build ► scan d'image (Trivy) ► SBOM (Syft) ► push GHCR ► signature Cosign ► déploiement
                                                                     │
                                          cluster Kubernetes (kind) + Kyverno (Enforce) :
                                          ① image signée par la clé du pipeline ? ② Pod durci ?
```

| Étape | Contrôle | Fichiers |
|---|---|---|
| 1 | Secrets : Gitleaks (pre-commit + CI avec historique), SOPS/Age | `.pre-commit-config.yaml`, `scripts/gitleaks-staged.sh`, `.gitleaks.toml`, `.sops.yaml`, `secrets/` |
| 2 | IaC : Trivy config + Checkov bloquants, manifestes durcis, NetworkPolicy | `k8s/`, `scripts/iac-scan.sh`, `.trivyignore.yaml` |
| 3 | SBOM CycloneDX (Syft), signature Cosign, attestation du SBOM | `.github/workflows/ci.yml`, `cosign.pub`, `Dockerfile` |
| 4 | Kyverno en mode **Enforce** : `verifyImages` + durcissement des Pods | `policies/`, `scripts/install-kyverno.sh`, `scripts/apply-policies.sh` |
| 5 (bonus) | Agrégation DefectDojo (`/api/v2/import-scan/`) | `scripts/defectdojo-upload.sh` |

## Mise en route (poste de développement)

```bash
# 1. Hook pre-commit (une fois par clone) : refuse tout commit contenant un secret
pip install pre-commit && pre-commit install

# 2. Tests de l'application
python -m venv .venv && . .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install -r requirements-dev.txt && pytest

# 3. Analyse IaC en local (Docker requis), identique à la CI
bash scripts/iac-scan.sh k8s ci-reports

# 4. Laboratoire Kubernetes local : cluster kind + Kyverno + politiques
kind create cluster --name tp4
bash scripts/install-kyverno.sh
kubectl apply -f k8s/namespace.yaml && bash scripts/apply-policies.sh policies
bash scripts/lab-t3.sh                                # scénario T3 : image locale refusée
```

Variables de l'application : `API_KEY` (ou `API_KEY_FILE`, chemin d'un fichier), jamais dans le code
(voir `.env.example`).

## Gestion des clés

| Clé | Où | Usage |
|---|---|---|
| Cosign privée + mot de passe | secrets de l'environnement GitHub **`release`** (restreint à `main`) | signature des images (job `sign`) |
| Cosign publique | `cosign.pub` (dans le dépôt) et `policies/verify-image-signatures.yaml` | vérification par Kyverno |
| Age privée | secret `SOPS_AGE_KEY` de l'environnement `release` | déchiffrement du secret applicatif (job `deploy`) |
| Age publique | `.sops.yaml` | chiffrement de `secrets/notes-api-secret.enc.yaml` |

Aucune clé privée n'est dans le dépôt (`.gitignore` + Gitleaks).
