#!/usr/bin/env bash
# Analyse statique (IaC) des manifestes Kubernetes : Trivy config + Checkov.
# Meme script en local et en CI. Code de sortie 1 si un controle bloquant echoue.
#
#   Trivy   : bloque si une misconfiguration de severite HIGH ou CRITICAL est trouvee
#             (les severites inferieures sont rapportees mais ne bloquent pas) ;
#   Checkov : bloque des qu'un controle echoue (aucun echec tolere, pas de
#             "soft-fail"). Les exceptions eventuelles sont ecrites dans le code
#             (annotations checkov.io/skip) et donc relues en revue.
#
# Usage : scripts/iac-scan.sh [repertoire-des-manifestes] [repertoire-des-rapports]
set -uo pipefail

TRIVY_IMAGE="aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
CHECKOV_IMAGE="bridgecrew/checkov:3.4.14@sha256:3f1d4443b31f76a125764803a786f1370a0fe84627d531e8890b7b5d35f73511"

TARGET="${1:-k8s}"
OUT="${2:-ci-reports}"
mkdir -p "$OUT"
repo_path="$(pwd -W 2>/dev/null || pwd)"
export MSYS_NO_PATHCONV=1
status=0

run() { docker run --rm -v "${repo_path}:/repo" -w /repo "$@"; }

echo "=============================================================="
echo " Trivy config : echec si severite HIGH ou CRITICAL  (cible : ${TARGET})"
echo "=============================================================="
# Rapport JSON complet (toutes severites, non bloquant) conserve comme artefact
run "$TRIVY_IMAGE" config "$TARGET" --ignorefile .trivyignore.yaml \
  --severity LOW,MEDIUM,HIGH,CRITICAL --format json --output "${OUT}/trivy-config.json" --quiet || true
# Passage bloquant, affiche dans le journal
run "$TRIVY_IMAGE" config "$TARGET" --ignorefile .trivyignore.yaml \
  --severity HIGH,CRITICAL --exit-code 1 --format table --quiet || status=1

echo
echo "=============================================================="
echo " Checkov : echec si un controle echoue  (cible : ${TARGET})"
echo "=============================================================="
run "$CHECKOV_IMAGE" -d "$TARGET" --framework kubernetes --compact --quiet \
  --output cli --output json --output-file-path "console,${OUT}/checkov.json" || status=1
# Checkov ecrit un repertoire quand on lui donne un chemin : on normalise
if [ -d "${OUT}/checkov.json" ]; then
  mv "${OUT}/checkov.json/results_json.json" "${OUT}/checkov-results.json" 2>/dev/null && rmdir "${OUT}/checkov.json"
fi

echo
if [ "$status" -ne 0 ]; then
  echo "SCAN IaC : ECHEC (manifestes non conformes) -> le pipeline doit s'arreter ici."
else
  echo "SCAN IaC : OK (aucune non-conformite bloquante)."
fi
exit "$status"
