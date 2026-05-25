# 🛡️ Nemesis Cyber Defense
## Sistema Inteligente de Predicción y Prevención de Ciberataques con Deep Learning

**Universidad Central del Ecuador – Facultad de Ingeniería y Ciencias Aplicadas**
*Tesis: Tanya Alexandra Vaca Mena & Fernando Augusto Yaguana Zhuzhingo*

---

## 📁 Estructura del Proyecto

```
Nemesis_Cyber_Defense/
├── app.py                    # Dashboard Web (FastAPI) – Componente 7 (§3.1.2)
├── entrenar_nemesis.py       # Script principal de entrenamiento
├── limpieza.py               # Pipeline de datos §3.2.3 y §3.2.4
├── red_neuronal.py           # Modelos MLP + RNN/LSTM §2.1
├── procesador_nemesis.py     # Motor de inferencia + alertas §3.3
├── src/
│   └── database_manager.py  # Gestión BD SQLite (adaptado de §3.1.2)
├── models/                  # Modelos entrenados (generado automáticamente)
├── data/                    # Base de datos (generado automáticamente)
├── logs/                    # Logs de entrenamiento
└── requirements.txt
```

---

## 🚀 Instalación y Ejecución

### 1. Requisitos previos
- Python 3.9 o superior
- pip

### 2. Crear entorno virtual (recomendado)
```bash
python -m venv venv

# Windows:
venv\Scripts\activate

# Linux / macOS:
source venv/bin/activate
```

### 3. Instalar dependencias
```bash
pip install -r requirements.txt
```

### 4. Entrenar el sistema (PRIMER PASO obligatorio)
```bash
python entrenar_nemesis.py
```
> Esto genera el dataset sintético, entrena los modelos MLP y RNN/LSTM,
> evalúa las métricas (Recall, Precisión, F1) y guarda todo en `models/`.

**Opciones disponibles:**
```bash
python entrenar_nemesis.py --samples 10000 --epochs 50
```

### 5. Iniciar el Dashboard Web
```bash
python app.py
```

Abrir en el navegador: **http://127.0.0.1:8000**

---

## 🔬 Arquitectura del Sistema

### Modelos de Deep Learning

| Modelo | Tipo | Arquitectura | Referencia |
|--------|------|-------------|------------|
| Nemesis_MLP | Multicapa | 256→128→64 + BatchNorm + Dropout | §2.1, Berjawi et al. (2023) |
| Nemesis_RNN | LSTM | 128→64 unidades, ventana=10 | §2.1, Shen et al. (2018) |

### Pipeline de Datos (§3.2)
```
Dataset Sintético → Limpieza → Feature Engineering → Normalización → Train/Val/Test
```

### Sistema de Alertas (§3.3.1)
| Nivel | Umbral | Tiempo Respuesta |
|-------|--------|-----------------|
| 🔴 Crítico | > 90% | < 5 min |
| 🟡 Advertencia | 70-90% | < 30 min |
| 🔵 Información | 50-70% | < 2 horas |

### Tipos de Ataques Detectados
- **NORMAL** – Tráfico legítimo
- **DoS** – Denegación de servicio (§2.3)
- **Probe** – Reconocimiento/escaneo de red
- **R2L** – Acceso remoto no autorizado
- **U2R** – Escalada de privilegios

---

## 📊 Métricas de Evaluación (§2.6)

El sistema prioriza el **Recall** para minimizar Falsos Negativos:
> Un Falso Negativo en ciberseguridad = ataque exitoso no detectado

```
Recall     = VP / (VP + FN)   ← PRIORIDAD
Precisión  = VP / (VP + FP)
F1-Score   = 2 × (P × R) / (P + R)
```

---

## 🌐 API REST (§3.1.2)

Documentación automática disponible en: **http://127.0.0.1:8000/docs**

| Endpoint | Método | Descripción |
|----------|--------|-------------|
| `/` | GET | Dashboard web |
| `/api/estado` | GET | Estado del sistema y métricas |
| `/api/analizar/{tipo}` | POST | Analizar tráfico (normal/dos/probe/r2l/u2r) |
| `/api/analizar/custom` | POST | Analizar muestra personalizada |
| `/api/alertas` | GET | Listar alertas recientes |
| `/api/estadisticas` | GET | Estadísticas del sistema |
| `/api/metricas/{modelo}` | GET | Métricas detalladas del modelo |

---

## 🔧 Solución de Problemas

**"Modelos no cargados"** → Ejecuta primero `python entrenar_nemesis.py`

**Error de importación TensorFlow** → `pip install tensorflow`

**Puerto 8000 ocupado** → `python app.py --port 8080`
