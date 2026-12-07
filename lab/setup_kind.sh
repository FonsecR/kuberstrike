#!/usr/bin/env bash
set -euo pipefail

echo "[*] Criando cluster Kind local 'kuberstrike-lab'..."
kind create cluster --config lab/kind-config.yaml --wait 90s || true

echo "[*] Aplicando manifestos multi-namespace de laboratório..."
kubectl apply -f lab/manifests/

echo "[+] Lab pronto! Execute:"
echo "    kuberstrike scan live --context kind-kuberstrike-lab --graph-html cluster-graph.html"
