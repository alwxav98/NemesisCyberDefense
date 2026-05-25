#!/bin/bash
echo "================================================"
echo "  NEMESIS CYBER DEFENSE - Instalación Rápida"
echo "================================================"

echo "[1/3] Creando entorno virtual..."
python3 -m venv venv
source venv/bin/activate

echo "[2/3] Instalando dependencias..."
pip install -r requirements.txt

echo "[3/3] Entrenando el sistema (primera vez)..."
python entrenar_nemesis.py --samples 3000 --epochs 20

echo ""
echo "================================================"
echo "  ✅ Entrenamiento completado!"
echo "  Iniciando dashboard en http://127.0.0.1:8000"
echo "================================================"
python app.py
