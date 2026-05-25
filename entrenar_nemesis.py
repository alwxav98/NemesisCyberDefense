"""
entrenar_nemesis.py – Entrenamiento del Sistema Nemesis Cyber Defense
Ejecuta el pipeline completo: datos → MLP → RNN → evaluación → guardado
"""

import os
import sys
import json
import logging
import joblib

# Asegurar que podemos importar desde el directorio raíz
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from limpieza import preparar_datos_completo
from red_neuronal import (construir_mlp, construir_rnn,
                           crear_ventanas_temporales,
                           entrenar_modelo, evaluar_modelo)
from src.database_manager import init_db, guardar_metricas

os.makedirs("logs", exist_ok=True)
os.makedirs("models", exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [NEMESIS-TRAIN] %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("logs/entrenamiento.log", mode="w")
    ]
)
logger = logging.getLogger(__name__)



def entrenar_sistema_completo(n_samples=5000, epochs=30):
    logger.info("=" * 60)
    logger.info("  NEMESIS CYBER DEFENSE – ENTRENAMIENTO COMPLETO")
    logger.info("  Sistema Inteligente de Predicción de Ciberataques")
    logger.info("=" * 60)

    # ── 1. Preparar datos ──────────────────────────────────────────
    logger.info("\n[PASO 1/4] Preparando datos...")
    datos = preparar_datos_completo(n_samples=n_samples)

    X_train = datos["X_train"]
    y_train = datos["y_train"]
    X_val   = datos["X_val"]
    y_val   = datos["y_val"]
    X_test  = datos["X_test"]
    y_test  = datos["y_test"]
    clases  = datos["clases"]
    n_features = datos["n_features"]
    n_clases   = datos["n_clases"]

    # Guardar objetos de transformación
    joblib.dump(datos["scaler"],    "models/scaler.pkl")
    joblib.dump(datos["encoders"],  "models/encoders.pkl")
    joblib.dump(datos["le_target"], "models/le_target.pkl")
    with open("models/config.json", "w") as f:
        json.dump({"n_features": n_features, "n_clases": n_clases,
                   "clases": clases}, f, indent=2)
    logger.info(f"Objetos de transformación guardados en models/")

    # ── 2. Entrenar MLP ───────────────────────────────────────────
    logger.info("\n[PASO 2/4] Entrenando modelo MLP...")
    mlp = construir_mlp(n_features=n_features, n_clases=n_clases)
    mlp.summary(print_fn=logger.info)
    entrenar_modelo(mlp, X_train, y_train, X_val, y_val,
                    epochs=epochs, ruta_guardado="models")

    # ── 3. Entrenar RNN/LSTM ──────────────────────────────────────
    logger.info("\n[PASO 3/4] Entrenando modelo RNN/LSTM...")
    WINDOW_SIZE = 10
    X_seq_train, y_seq_train = crear_ventanas_temporales(X_train, y_train, WINDOW_SIZE)
    X_seq_val,   y_seq_val   = crear_ventanas_temporales(X_val,   y_val,   WINDOW_SIZE)
    X_seq_test,  y_seq_test  = crear_ventanas_temporales(X_test,  y_test,  WINDOW_SIZE)

    rnn = construir_rnn(n_features=n_features, n_clases=n_clases,
                         window_size=WINDOW_SIZE)
    entrenar_modelo(rnn, X_seq_train, y_seq_train, X_seq_val, y_seq_val,
                    epochs=epochs, ruta_guardado="models")

    # ── 4. Evaluar ambos modelos ──────────────────────────────────
    logger.info("\n[PASO 4/4] Evaluando modelos en conjunto de prueba...")
    init_db()

    metricas_mlp = evaluar_modelo(mlp, X_test, y_test, clases, "models")
    guardar_metricas("Nemesis_MLP",
                     metricas_mlp["recall"],
                     metricas_mlp["precision"],
                     metricas_mlp["f1_score"],
                     metricas_mlp)

    metricas_rnn = evaluar_modelo(rnn, X_seq_test, y_seq_test, clases, "models")
    guardar_metricas("Nemesis_RNN",
                     metricas_rnn["recall"],
                     metricas_rnn["precision"],
                     metricas_rnn["f1_score"],
                     metricas_rnn)

    # ── Resumen final ─────────────────────────────────────────────
    logger.info("\n" + "=" * 60)
    logger.info("  RESUMEN DE ENTRENAMIENTO")
    logger.info("=" * 60)
    logger.info(f"  MLP  → Recall: {metricas_mlp['recall']:.4f} | "
                f"Precisión: {metricas_mlp['precision']:.4f} | "
                f"F1: {metricas_mlp['f1_score']:.4f}")
    logger.info(f"  RNN  → Recall: {metricas_rnn['recall']:.4f} | "
                f"Precisión: {metricas_rnn['precision']:.4f} | "
                f"F1: {metricas_rnn['f1_score']:.4f}")
    logger.info("=" * 60)
    logger.info("\n✅ Entrenamiento completado. Modelos guardados en models/")
    logger.info("   Ejecuta: python app.py  para iniciar el dashboard web\n")

    return {"mlp": metricas_mlp, "rnn": metricas_rnn}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Nemesis Cyber Defense – Entrenamiento")
    parser.add_argument("--samples", type=int, default=5000,
                        help="Número de muestras sintéticas (default: 5000)")
    parser.add_argument("--epochs",  type=int, default=30,
                        help="Épocas máximas de entrenamiento (default: 30)")
    args = parser.parse_args()

    entrenar_sistema_completo(n_samples=args.samples, epochs=args.epochs)
