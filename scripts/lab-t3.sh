#!/usr/bin/env bash
# Scenario de validation T3 : "un developpeur construit une image sur son poste, la pousse
# et tente de la deployer a la main avec kubectl apply". Kyverno doit bloquer.
#
# Pre-requis : cluster kind "tp4" avec Kyverno et les politiques de policies/ (voir RAPPORT.md).
#   - T3a : image construite localement, NON signee            -> refus (aucune signature)
#   - T3b : image signee avec une AUTRE cle (celle de l'attaquant) -> refus (signature invalide)
#
# Registre local : conteneur "kind-registry" sur le reseau Docker de kind. L'image est
# referencee par l'ADRESSE IP du registre : la bibliotheque de Kyverno traite les adresses
# privees (RFC 1918) en HTTP, sans qu'il faille affaiblir la politique (pas d'option
# "allowInsecureRegistry").
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(git rev-parse --show-toplevel)"
export KUBECONFIG="${KUBECONFIG:-$(pwd -W 2>/dev/null || pwd)/.tools/kubeconfig}"
COSIGN_IMAGE="ghcr.io/sigstore/cosign/cosign:v3.1.6"
repo_path="$(pwd -W 2>/dev/null || pwd)"
work=".tools/tmp/t3"
mkdir -p "$work" .tools/attacker

echo "### Registre local sur le reseau de kind"
docker inspect kind-registry >/dev/null 2>&1 || \
  docker run -d --restart=always --name kind-registry --network kind -p 127.0.0.1:5001:5000 registry:2 >/dev/null
REG_IP="$(docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' kind-registry)"
echo "registre : ${REG_IP}:5000 (hote : localhost:5001)"

echo; echo "### 1. Construction locale et push de l'image"
docker build -q -t localhost:5001/notes-api:dev . >/dev/null
docker push localhost:5001/notes-api:dev 2>&1 | tail -1
DIGEST="$(docker buildx imagetools inspect localhost:5001/notes-api:dev --format '{{.Manifest.Digest}}')"
IMAGE="${REG_IP}:5000/notes-api@${DIGEST}"
echo "image poussee : ${IMAGE}"
bash scripts/render-manifests.sh "$IMAGE" "$work/rendered" >/dev/null

echo; echo "### T3a : kubectl apply d'une image NON signee"
echo '$ kubectl apply -f rendered/deployment.yaml'
kubectl apply -f "$work/rendered/deployment.yaml" 2>&1 | grep -v "is deprecated"
echo "code de sortie kubectl : ${PIPESTATUS[0]}"

echo; echo "### T3b : image signee avec une AUTRE cle (attaquant)"
if [ ! -f .tools/attacker/cosign.key ]; then
  docker run --rm -v "${repo_path}/.tools/attacker:/k" -w /k -e COSIGN_PASSWORD=attaquant \
    "$COSIGN_IMAGE" generate-key-pair >/dev/null 2>&1
fi
docker run --rm --network kind -v "${repo_path}/.tools/attacker:/k:ro" -e COSIGN_PASSWORD=attaquant \
  "$COSIGN_IMAGE" sign --key /k/cosign.key --yes --use-signing-config=false --tlog-upload=false \
  --new-bundle-format=false "$IMAGE" 2>&1 | grep -E "Pushing signature|Error"
echo '$ kubectl apply -f rendered/deployment.yaml'
kubectl apply -f "$work/rendered/deployment.yaml" 2>&1 | grep -v "is deprecated"
echo "code de sortie kubectl : ${PIPESTATUS[0]}"

echo; echo "### Aucune ressource creee"
kubectl -n notes get deploy,pods 2>&1
