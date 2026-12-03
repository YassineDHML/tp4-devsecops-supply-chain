#!/usr/bin/env bash
# Produit les manifestes de deploiement avec l'image referencee par DIGEST.
#
# Le depot ne contient pas de tag mutable : le deploiement reference l'image exacte
# (digest SHA-256) construite, analysee et signee par le pipeline. Kyverno verifie
# ensuite la signature Cosign de CE digest.
#
# Usage : scripts/render-manifests.sh <registre/image@sha256:...> [repertoire-de-sortie]
set -euo pipefail

IMAGE="${1:?Usage: $0 <registre/image@sha256:digest> [repertoire-de-sortie]}"
OUT="${2:-rendered}"

if ! [[ "$IMAGE" =~ ^[a-z0-9._/:-]+@sha256:[0-9a-f]{64}$ ]]; then
  echo "ERREUR : la reference d'image doit etre de la forme <depot>@sha256:<64 hexadecimaux> : '$IMAGE'" >&2
  exit 2
fi

rm -rf "$OUT"
mkdir -p "$OUT"
cp k8s/*.yaml "$OUT"/
sed -i -E "s#^( *image: ).*#\1${IMAGE}#" "$OUT/deployment.yaml"
grep -n "image:" "$OUT/deployment.yaml"
