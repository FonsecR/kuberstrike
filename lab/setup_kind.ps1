$ErrorActionPreference = "Stop"
Write-Host "[*] Criando cluster Kind local 'kuberstrike-lab'..." -ForegroundColor Cyan
kind create cluster --config lab/kind-config.yaml --wait 90s
Write-Host "[*] Aplicando manifestos multi-namespace de laboratório..." -ForegroundColor Cyan
kubectl apply -f lab/manifests/
Write-Host "[+] Lab pronto! Execute:" -ForegroundColor Green
Write-Host "    kuberstrike scan live --context kind-kuberstrike-lab --graph-html cluster-graph.html"
