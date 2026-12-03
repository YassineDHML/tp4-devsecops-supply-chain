#!/usr/bin/env bash
# Test HORS LIGNE de la politique de durcissement (Kyverno CLI, sans cluster) :
#   - le manifeste du depot de depart (commit 2234962) doit echouer sur les 7 regles ;
#   - le manifeste durci actuel doit reussir les 7 regles.
# Utile en CI ou en revue : on valide une politique avant de l'appliquer au cluster.
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(git rev-parse --show-toplevel)"
repo_path="$(pwd -W 2>/dev/null || pwd)"
KYVERNO_CLI="reg.kyverno.io/kyverno/kyverno-cli:v1.19.2"
work=".tools/tmp/policy-test"
mkdir -p "$work"

git show 2234962:k8s/deployment.yaml > "$work/deploy-depart.yaml"
bash scripts/render-manifests.sh "ghcr.io/yassinedhml/tp4-notes-api@sha256:$(printf '1%.0s' {1..64})" "$work/rendered" >/dev/null
cp "$work/rendered/deployment.yaml" "$work/deploy-durci.yaml"

apply() {
  docker run --rm -v "${repo_path}:/repo:ro" "$KYVERNO_CLI" apply \
    /repo/policies/require-pod-hardening.yaml --resource "/repo/$1" 2>&1 | grep -v -E "^Warning:|^$"
}

echo "===== Manifeste du depot de depart (vulnerable) ====="
apply "$work/deploy-depart.yaml"
echo
echo "===== Manifeste durci (etape 2) ====="
apply "$work/deploy-durci.yaml"
