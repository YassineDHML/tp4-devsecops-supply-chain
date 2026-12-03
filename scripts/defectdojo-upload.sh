#!/usr/bin/env bash
# Etape 5 (bonus) : envoi des rapports JSON des outils vers DefectDojo (API REST
# /api/v2/import-scan/) pour centraliser le triage et dedupliquer les alertes.
#
# Variables d'environnement :
#   DEFECTDOJO_URL    ex. http://localhost:8080
#   DEFECTDOJO_TOKEN  jeton d'API (Authorization: Token ...) : secret CI, jamais dans le depot
#   DD_PRODUCT        produit DefectDojo       (defaut : "Notes API")
#   DD_ENGAGEMENT     engagement (un par run)  (defaut : "CI <run id>" ou "local")
#   DD_REPORTS        repertoire des rapports  (defaut : ci-reports)
#
# L'import utilise le contexte automatique (auto_create_context) : produit et engagement
# sont crees au premier envoi, puis reutilises. La deduplication est activee dans
# l'engagement : renvoyer le meme rapport ne cree pas de doublons.
set -euo pipefail

: "${DEFECTDOJO_URL:?DEFECTDOJO_URL est requis}"
: "${DEFECTDOJO_TOKEN:?DEFECTDOJO_TOKEN est requis}"
PRODUCT="${DD_PRODUCT:-Notes API}"
ENGAGEMENT="${DD_ENGAGEMENT:-CI ${GITHUB_RUN_ID:-local}}"
REPORTS="${DD_REPORTS:-ci-reports}"

ok=0
ko=0

# upload <type de scan DefectDojo> <fichier> [etiquette de test]
upload() {
  local scan_type="$1" file="$2" label="${3:-$1}"
  if [ ! -s "$file" ]; then
    echo "-- ignore (absent ou vide) : $file"
    return 0
  fi
  echo ">> $label  <-  $file"
  local out code
  out="$(mktemp)"
  code="$(curl -sS -o "$out" -w '%{http_code}' -X POST "${DEFECTDOJO_URL%/}/api/v2/import-scan/" \
    -H "Authorization: Token ${DEFECTDOJO_TOKEN}" \
    -F "scan_type=${scan_type}" \
    -F "file=@${file}" \
    -F "product_type_name=Supply Chain" \
    -F "product_name=${PRODUCT}" \
    -F "engagement_name=${ENGAGEMENT}" \
    -F "auto_create_context=true" \
    -F "deduplication_on_engagement=true" \
    -F "test_title=${label}" \
    -F "active=true" -F "verified=false" -F "close_old_findings=false")" || code=000
  if [ "$code" = "201" ]; then
    python3 - "$out" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(f"   OK : test #{d.get('test')}, {d.get('statistics', {}).get('after', {}).get('total', {}).get('total', '?')} alerte(s) dans le test")
PY
    ok=$((ok + 1))
  else
    echo "   ECHEC (HTTP ${code}) : $(head -c 300 "$out")"
    ko=$((ko + 1))
  fi
  rm -f "$out"
}

upload "Gitleaks Scan"      "${REPORTS}/gitleaks.json"          "Secrets (Gitleaks)"
upload "Trivy Scan"         "${REPORTS}/trivy-config.json"      "IaC (Trivy config)"
upload "Checkov Scan"       "${REPORTS}/checkov.json"   "IaC (Checkov)"
upload "Trivy Scan"         "${REPORTS}/trivy-image.json"       "Image (Trivy)"
upload "Bandit Scan"        "${REPORTS}/bandit.json"            "SAST (Bandit)"
upload "pip-audit Scan"     "${REPORTS}/pip-audit.json"         "SCA (pip-audit)"
upload "CycloneDX Scan"     "${REPORTS}/sbom.cdx.json"          "SBOM (Syft, CycloneDX)"

echo
echo "Import DefectDojo : ${ok} rapport(s) envoye(s), ${ko} echec(s)."
[ "$ko" -eq 0 ]
