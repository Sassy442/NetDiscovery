#!/usr/bin/env bash
set -e

echo "╔══════════════════════════════════════╗"
echo "║     NetDiscovery - Lancement Démo    ║"
echo "╚══════════════════════════════════════╝"
echo ""

DIR="$(cd "$(dirname "$0")" && pwd)"

# Tue les processus précédents sur nos ports
for port in 8000 9000 8021 8022; do
    pid=$(lsof -ti :$port 2>/dev/null || true)
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
    fi
done
sleep 1

echo "[1/2] Démarrage de la cible vulnérable (Flask + faux services)..."
python3 "$DIR/vuln_target.py" &
echo $! > /tmp/netdiscovery_vuln.pid
sleep 2

echo "[2/2] Démarrage de l'outil d'audit (FastAPI)..."
uvicorn main:app --host 0.0.0.0 --port 8000 &
echo $! > /tmp/netdiscovery_main.pid
sleep 2

echo ""
echo "╔══════════════════════════════════════╗"
echo "║  Prêt ! Ouvre http://localhost:8000  ║"
echo "╚══════════════════════════════════════╝"
echo ""
echo "  Scan :     127.0.0.1"
echo "  Rapport :  127.0.0.1"
echo "  SQLMap :   http://localhost:9000/artist?id=1"
echo ""

wait
