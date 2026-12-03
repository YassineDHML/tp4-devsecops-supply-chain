#!/usr/bin/env bash
# Hook pre-commit : analyse Gitleaks des fichiers INDEXES (git add) avant le commit.
# Un secret detecte => code de sortie 1 => le commit est refuse.
#
# Utilise le binaire `gitleaks` s'il est installe, sinon l'image Docker officielle
# (version figee par digest, identique a celle de la CI).
set -euo pipefail

GITLEAKS_IMAGE="ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f"

cd "$(git rev-parse --show-toplevel)"

if command -v gitleaks >/dev/null 2>&1; then
  exec gitleaks git --pre-commit --staged --redact --no-banner --no-color -v --config .gitleaks.toml .
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "ERREUR : ni gitleaks ni docker n'est disponible : impossible de scanner les secrets." >&2
  echo "Le commit est refuse par prudence (echec ferme)." >&2
  exit 1
fi

# MSYS_NO_PATHCONV : evite la conversion de chemins par Git Bash sous Windows
repo_path="$(pwd -W 2>/dev/null || pwd)"
MSYS_NO_PATHCONV=1 docker run --rm \
  -v "${repo_path}:/repo" -w /repo \
  "${GITLEAKS_IMAGE}" \
  git --pre-commit --staged --redact --no-banner --no-color -v --config /repo/.gitleaks.toml /repo
