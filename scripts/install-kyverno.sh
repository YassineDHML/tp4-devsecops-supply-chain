#!/usr/bin/env bash
# Installe Kyverno (moteur de politiques, controle d'admission) dans le cluster courant.
# Version ET empreinte SHA-256 du manifeste d'installation sont figees : un manifeste
# modifie en amont (ou intercepte) serait refuse avant d'etre applique au cluster.
set -euo pipefail

KYVERNO_VERSION="v1.19.2"
KYVERNO_SHA256="4f785937dc7fe49a0731108b15def1538923c73d9236255bc69d94d498037969"
URL="https://github.com/kyverno/kyverno/releases/download/${KYVERNO_VERSION}/install.yaml"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo ">> Telechargement de Kyverno ${KYVERNO_VERSION}"
curl -fsSL "$URL" -o "${tmp}/install.yaml"
echo "${KYVERNO_SHA256}  ${tmp}/install.yaml" | sha256sum -c -

echo ">> Installation (server-side apply : les CRD depassent la limite des annotations)"
kubectl apply --server-side --force-conflicts -f "${tmp}/install.yaml" >/dev/null

echo ">> Attente de la disponibilite des controleurs Kyverno"
kubectl -n kyverno wait --for=condition=Available deployment --all --timeout=300s
kubectl -n kyverno get pods
