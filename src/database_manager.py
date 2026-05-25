"""
src/database_manager.py – Gestión de Base de Datos
Sistema Nemesis Cyber Defense
Adaptado de la arquitectura SQL Server + MongoDB de la tesis
(usa SQLite para el prototipo local, sin necesidad de servidor externo)
"""

import sqlite3
import json
import os
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "..", "data", "nemesis.db")


def init_db():
    """Inicializa las tablas de la base de datos del prototipo."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # Tabla de predicciones
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS predicciones (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   TEXT    NOT NULL,
        modelo      TEXT    NOT NULL,
        clase       TEXT    NOT NULL,
        severidad   TEXT    NOT NULL,
        confianza   REAL    NOT NULL,
        detalles    TEXT,
        feedback    TEXT    DEFAULT NULL
    )""")

    # Tabla de alertas
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS alertas (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp       TEXT NOT NULL,
        nivel           TEXT NOT NULL,
        tipo_ataque     TEXT NOT NULL,
        confianza       REAL NOT NULL,
        descripcion     TEXT,
        atendida        INTEGER DEFAULT 0,
        es_falso_positivo INTEGER DEFAULT 0
    )""")

    # Tabla de métricas de modelos
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS metricas_modelo (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   TEXT NOT NULL,
        modelo      TEXT NOT NULL,
        recall      REAL,
        precision   REAL,
        f1_score    REAL,
        datos_json  TEXT
    )""")

    # Tabla de eventos de tráfico (log)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS eventos_trafico (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp   TEXT NOT NULL,
        features_json TEXT,
        resultado   TEXT,
        severidad   TEXT
    )""")

    conn.commit()
    conn.close()
    logger.info(f"Base de datos inicializada: {DB_PATH}")


def guardar_prediccion(modelo: str, clase: str, severidad: str,
                        confianza: float, detalles: dict = None) -> int:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO predicciones (timestamp, modelo, clase, severidad, confianza, detalles)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (datetime.now().isoformat(), modelo, clase, severidad, confianza,
          json.dumps(detalles or {})))
    row_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return row_id


def guardar_alerta(nivel: str, tipo_ataque: str, confianza: float,
                    descripcion: str = "") -> int:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO alertas (timestamp, nivel, tipo_ataque, confianza, descripcion)
        VALUES (?, ?, ?, ?, ?)
    """, (datetime.now().isoformat(), nivel, tipo_ataque, confianza, descripcion))
    row_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return row_id


def guardar_metricas(modelo: str, recall: float, precision: float,
                      f1: float, datos: dict = None):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO metricas_modelo (timestamp, modelo, recall, precision, f1_score, datos_json)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (datetime.now().isoformat(), modelo, recall, precision, f1,
          json.dumps(datos or {})))
    conn.commit()
    conn.close()


def obtener_alertas_recientes(limite=50) -> list:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, timestamp, nivel, tipo_ataque, confianza, descripcion, atendida, es_falso_positivo
        FROM alertas ORDER BY id DESC LIMIT ?
    """, (limite,))
    rows = cursor.fetchall()
    conn.close()
    return [{"id": r[0], "timestamp": r[1], "nivel": r[2],
             "tipo_ataque": r[3], "confianza": r[4], "descripcion": r[5],
             "atendida": bool(r[6]), "es_falso_positivo": bool(r[7])} for r in rows]


def obtener_estadisticas() -> dict:
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM alertas")
    total_alertas = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM alertas WHERE atendida=0")
    pendientes = cursor.fetchone()[0]

    cursor.execute("SELECT nivel, COUNT(*) FROM alertas GROUP BY nivel")
    por_nivel = dict(cursor.fetchall())

    cursor.execute("SELECT tipo_ataque, COUNT(*) FROM alertas GROUP BY tipo_ataque ORDER BY 2 DESC LIMIT 5")
    top_ataques = dict(cursor.fetchall())

    cursor.execute("SELECT COUNT(*) FROM predicciones")
    total_preds = cursor.fetchone()[0]

    cursor.execute("""
        SELECT recall, precision, f1_score FROM metricas_modelo
        ORDER BY id DESC LIMIT 1
    """)
    row = cursor.fetchone()
    ultimas_metricas = {"recall": row[0], "precision": row[1], "f1": row[2]} if row else {}

    conn.close()
    return {
        "total_alertas": total_alertas,
        "alertas_pendientes": pendientes,
        "por_nivel": por_nivel,
        "top_ataques": top_ataques,
        "total_predicciones": total_preds,
        "ultimas_metricas": ultimas_metricas
    }


def marcar_feedback(alerta_id: int, es_falso_positivo: bool):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE alertas SET atendida=1, es_falso_positivo=?
        WHERE id=?
    """, (1 if es_falso_positivo else 0, alerta_id))
    conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print("✅ Base de datos Nemesis inicializada correctamente")
    print(f"   Ubicación: {os.path.abspath(DB_PATH)}")
