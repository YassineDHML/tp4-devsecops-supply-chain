#!/usr/bin/env bash
# Applique les politiques Kyverno (policies/) avec nouvelles tentatives.
#
# Juste apres l'installation, les pods de Kyverno sont deja "Available" mais le service
# du webhook de validation des politiques peut refuser les connexions pendant quelques
# secondes ("connect: connection refused", propagation des regles reseau). Une simple
# nouvelle tentative suffit ; on echoue franchement si Kyverno ne repond pas au bout de 1 min.
#
# Usage : scripts/apply-policies.sh [repertoire-des-politiques]
set -uo pipefail

DIR="${1:-policies}"
tries=12

for i in $(seq 1 "$tries"); do
  if out="$(kubectl apply -f "$DIR" 2>&1)"; then
    echo "$out" | grep -v "is deprecated"
    kubectl wait --for=condition=Ready clusterpolicy --all --timeout=120s
    kubectl get clusterpolicy 2>/dev/null
    exit 0
  fi
  echo "tentative ${i}/${tries} : Kyverno pas encore pret ($(echo "$out" | grep -o 'connection refused\|no endpoints available[^"]*\|context deadline exceeded' | head -1))"
  sleep 5
done

echo "ECHEC : Kyverno ne repond pas." >&2
echo "$out" >&2
exit 1
