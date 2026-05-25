"""
app.py – Dashboard Web Nemesis Cyber Defense (FastAPI)
Sección 3.1.2 – Componente 7: Dashboard de Visualización
"""

import os
import sys
import json
import logging
import numpy as np
from datetime import datetime
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import uvicorn

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [NEMESIS-APP] %(message)s")
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Nemesis Cyber Defense",
    description="Sistema Inteligente de Predicción y Prevención de Ciberataques",
    version="1.0.0"
)

# ── HTML del Dashboard ────────────────────────────────────────────────────────
DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Nemesis Cyber Defense – Dashboard</title>
    <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family:'Segoe UI',sans-serif; background:#0a0e1a; color:#e0e6f0; }

        .header {
            background: linear-gradient(135deg,#0d1b2a,#1a2a4a);
            border-bottom: 2px solid #00d4ff;
            padding:16px 32px;
            display:flex; align-items:center; justify-content:space-between;
        }
        .logo { display:flex; align-items:center; gap:12px; }
        .logo-icon { font-size:2rem; }
        .logo h1 { font-size:1.4rem; color:#00d4ff; font-weight:700; }
        .logo p  { font-size:.75rem; color:#7a9ab5; }
        .status-badge {
            background:#0a2e0a; border:1px solid #00ff88; color:#00ff88;
            padding:6px 16px; border-radius:20px; font-size:.8rem; font-weight:600;
        }
        .status-badge.offline { background:#2e0a0a; border-color:#ff4444; color:#ff4444; }

        .main { padding:24px 32px; }

        /* Tarjetas de estadísticas */
        .stats-grid {
            display:grid; grid-template-columns:repeat(4,1fr); gap:16px; margin-bottom:24px;
        }
        .stat-card {
            background:#111827; border:1px solid #1e3a5f; border-radius:12px;
            padding:20px; text-align:center;
            transition: transform .2s, border-color .2s;
        }
        .stat-card:hover { transform:translateY(-2px); border-color:#00d4ff; }
        .stat-value { font-size:2rem; font-weight:700; color:#00d4ff; }
        .stat-label { font-size:.8rem; color:#7a9ab5; margin-top:4px; }
        .stat-card.critical .stat-value { color:#ff4444; }
        .stat-card.warning  .stat-value { color:#ffaa00; }
        .stat-card.ok       .stat-value { color:#00ff88; }

        /* Grid principal */
        .content-grid {
            display:grid; grid-template-columns:1fr 380px; gap:20px;
        }

        .panel {
            background:#111827; border:1px solid #1e3a5f; border-radius:12px;
            padding:20px; margin-bottom:16px;
        }
        .panel h3 {
            color:#00d4ff; font-size:.95rem; font-weight:600;
            border-bottom:1px solid #1e3a5f; padding-bottom:10px; margin-bottom:16px;
        }

        /* Analizador de tráfico */
        .traffic-controls { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:16px; }
        .btn {
            padding:9px 18px; border:none; border-radius:8px; cursor:pointer;
            font-size:.85rem; font-weight:600; transition:all .2s;
        }
        .btn-primary { background:#0062cc; color:#fff; }
        .btn-primary:hover { background:#0078ff; }
        .btn-dos     { background:#8b1a1a; color:#fff; }
        .btn-dos:hover { background:#cc2222; }
        .btn-probe   { background:#1a4a8b; color:#fff; }
        .btn-probe:hover { background:#2266cc; }
        .btn-r2l     { background:#7a4a00; color:#fff; }
        .btn-r2l:hover { background:#b36800; }
        .btn-u2r     { background:#4a008b; color:#fff; }
        .btn-u2r:hover { background:#6600cc; }
        .btn:disabled { opacity:.5; cursor:not-allowed; }

        /* Resultado de análisis */
        #resultado {
            border-radius:10px; padding:16px;
            border:1px solid #1e3a5f; background:#0d1521;
            min-height:120px; font-size:.88rem; line-height:1.6;
        }
        .result-normal   { border-color:#00ff88!important; }
        .result-critico  { border-color:#ff4444!important; animation:pulse 1s infinite; }
        .result-advert   { border-color:#ffaa00!important; }
        .result-info     { border-color:#00aaff!important; }

        @keyframes pulse {
            0%,100% { box-shadow:0 0 0 0 rgba(255,68,68,.4); }
            50%      { box-shadow:0 0 0 8px rgba(255,68,68,0); }
        }

        .badge {
            display:inline-block; padding:3px 10px; border-radius:12px;
            font-size:.75rem; font-weight:700;
        }
        .badge-critico  { background:#8b1a1a; color:#ff4444; }
        .badge-advert   { background:#5a3800; color:#ffaa00; }
        .badge-info     { background:#003a5a; color:#00aaff; }
        .badge-normal   { background:#0a3020; color:#00ff88; }

        /* Tabla de alertas */
        .alert-list { max-height:340px; overflow-y:auto; }
        .alert-item {
            display:flex; align-items:flex-start; gap:12px;
            padding:10px; border-radius:8px; margin-bottom:8px;
            background:#0d1521; border:1px solid #1e3a5f;
            transition: background .2s;
        }
        .alert-item:hover { background:#111f35; }
        .alert-icon { font-size:1.3rem; flex-shrink:0; margin-top:2px; }
        .alert-body { flex:1; }
        .alert-title { font-size:.85rem; font-weight:600; color:#e0e6f0; }
        .alert-meta  { font-size:.75rem; color:#7a9ab5; margin-top:2px; }
        .alert-conf  { font-size:.8rem; color:#00d4ff; font-weight:600; }
        .feedback-btn {
            padding:3px 8px; border:none; border-radius:6px;
            font-size:.7rem; cursor:pointer; margin-left:4px;
        }
        .fp-btn { background:#3a1a1a; color:#ff8888; }
        .fp-btn:hover { background:#5a2a2a; }

        /* Métricas del modelo */
        .metric-bar { margin-bottom:12px; }
        .metric-label { display:flex; justify-content:space-between; font-size:.82rem; margin-bottom:4px; }
        .bar-bg { background:#1e3a5f; border-radius:6px; height:8px; }
        .bar-fill { height:8px; border-radius:6px; transition:width 1s ease; }
        .bar-recall    { background: linear-gradient(90deg,#00ff88,#00cc66); }
        .bar-precision { background: linear-gradient(90deg,#00d4ff,#0099cc); }
        .bar-f1        { background: linear-gradient(90deg,#aa88ff,#7744cc); }

        /* Log en vivo */
        #live-log {
            background:#050c14; border:1px solid #0d2035; border-radius:8px;
            padding:12px; font-family:monospace; font-size:.75rem;
            height:160px; overflow-y:auto; color:#7aff7a;
        }

        /* Indicador de carga */
        .spinner {
            display:inline-block; width:14px; height:14px;
            border:2px solid #1e3a5f; border-top-color:#00d4ff;
            border-radius:50%; animation:spin .8s linear infinite;
        }
        @keyframes spin { to { transform:rotate(360deg); } }

        /* Scrollbar */
        ::-webkit-scrollbar { width:5px; }
        ::-webkit-scrollbar-track { background:#0d1521; }
        ::-webkit-scrollbar-thumb { background:#1e3a5f; border-radius:3px; }
    </style>
</head>
<body>

<div class="header">
    <div class="logo">
        <span class="logo-icon">🛡️</span>
        <div>
            <h1>NEMESIS CYBER DEFENSE</h1>
            <p>Sistema Inteligente de Predicción y Prevención de Ciberataques · Deep Learning</p>
        </div>
    </div>
    <div>
        <span id="estado-badge" class="status-badge offline">● Cargando...</span>
    </div>
</div>

<div class="main">

    <!-- Estadísticas -->
    <div class="stats-grid">
        <div class="stat-card critical">
            <div class="stat-value" id="stat-criticas">—</div>
            <div class="stat-label">🔴 Alertas Críticas</div>
        </div>
        <div class="stat-card warning">
            <div class="stat-value" id="stat-advertencias">—</div>
            <div class="stat-label">🟡 Advertencias</div>
        </div>
        <div class="stat-card ok">
            <div class="stat-value" id="stat-total">—</div>
            <div class="stat-label">📊 Total Eventos</div>
        </div>
        <div class="stat-card">
            <div class="stat-value" id="stat-recall">—</div>
            <div class="stat-label">📈 Recall del Modelo</div>
        </div>
    </div>

    <div class="content-grid">

        <!-- Columna izquierda -->
        <div>
            <!-- Analizador -->
            <div class="panel">
                <h3>🔍 Analizador de Tráfico en Tiempo Real</h3>
                <div class="traffic-controls">
                    <button class="btn btn-primary" onclick="analizar('normal')">
                        ✅ Tráfico Normal
                    </button>
                    <button class="btn btn-dos" onclick="analizar('dos')">
                        ⚡ Simular DoS
                    </button>
                    <button class="btn btn-probe" onclick="analizar('probe')">
                        🔭 Simular Probe
                    </button>
                    <button class="btn btn-r2l" onclick="analizar('r2l')">
                        🔑 Simular R2L
                    </button>
                    <button class="btn btn-u2r" onclick="analizar('u2r')">
                        ☠️ Simular U2R
                    </button>
                    <button class="btn btn-primary" onclick="iniciarMonitoreo()"
                            id="btn-monitor" style="background:#1a4a2a">
                        ▶ Monitoreo Auto
                    </button>
                </div>
                <div id="resultado">
                    <span style="color:#4a6a8a">
                        ← Selecciona un tipo de tráfico para analizar
                    </span>
                </div>
            </div>

            <!-- Log en vivo -->
            <div class="panel">
                <h3>📋 Log de Eventos en Tiempo Real</h3>
                <div id="live-log">[NEMESIS] Sistema inicializado. Esperando análisis...</div>
            </div>

            <!-- Métricas del modelo -->
            <div class="panel">
                <h3>📊 Métricas del Modelo (Test Set)</h3>
                <div id="metricas-panel">
                    <div class="metric-bar">
                        <div class="metric-label">
                            <span>Recall (Sensibilidad) – PRIORIDAD</span>
                            <span id="val-recall">—</span>
                        </div>
                        <div class="bar-bg"><div class="bar-fill bar-recall" id="bar-recall" style="width:0%"></div></div>
                    </div>
                    <div class="metric-bar">
                        <div class="metric-label">
                            <span>Precisión</span>
                            <span id="val-precision">—</span>
                        </div>
                        <div class="bar-bg"><div class="bar-fill bar-precision" id="bar-precision" style="width:0%"></div></div>
                    </div>
                    <div class="metric-bar">
                        <div class="metric-label">
                            <span>F1-Score</span>
                            <span id="val-f1">—</span>
                        </div>
                        <div class="bar-bg"><div class="bar-fill bar-f1" id="bar-f1" style="width:0%"></div></div>
                    </div>
                    <p style="font-size:.75rem;color:#4a6a8a;margin-top:8px">
                        * Recall prioritario: detectar todos los ataques reales (minimizar Falsos Negativos)
                    </p>
                </div>
            </div>
        </div>

        <!-- Columna derecha: Alertas -->
        <div>
            <div class="panel" style="height:calc(100% - 0px)">
                <h3>🚨 Centro de Alertas Predictivas</h3>
                <div class="alert-list" id="alertas-lista">
                    <div style="color:#4a6a8a;font-size:.85rem;text-align:center;padding:20px">
                        No hay alertas registradas aún
                    </div>
                </div>
            </div>
        </div>

    </div>
</div>

<script>
const API = '';
let monitoreoActivo = false;
let monitoreoTimer  = null;
let contadorAlertas = { criticas:0, advertencias:0, total:0 };

// ── Verificar estado del sistema ──────────────────────────────────────────
async function verificarEstado() {
    try {
        const r = await fetch(`${API}/api/estado`);
        const d = await r.json();
        const badge = document.getElementById('estado-badge');
        if (d.modelos_cargados) {
            badge.textContent = '● Sistema Activo';
            badge.className   = 'status-badge';
        } else {
            badge.textContent = '● Modelos no cargados';
            badge.className   = 'status-badge offline';
        }
        if (d.metricas) actualizarMetricas(d.metricas);
        return d.modelos_cargados;
    } catch { return false; }
}

// ── Analizar tráfico ──────────────────────────────────────────────────────
async function analizar(tipo) {
    const div = document.getElementById('resultado');
    div.className = '';
    div.innerHTML = '<span class="spinner"></span> Analizando tráfico...';

    try {
        const r = await fetch(`${API}/api/analizar/${tipo}`, { method:'POST' });
        const d = await r.json();
        if (d.error) { div.innerHTML = `❌ ${d.error}`; return; }
        mostrarResultado(d);
        agregarLog(d);
        if (d.alerta_generada) agregarAlerta(d);
        actualizarEstadisticas(d);
    } catch (e) {
        div.innerHTML = `❌ Error de conexión: ${e.message}`;
    }
}

function mostrarResultado(d) {
    const div = document.getElementById('resultado');
    const sev = d.severidad;
    const clases = {
        'CRÍTICO':'result-critico','ADVERTENCIA':'result-advert',
        'INFORMACIÓN':'result-info','NORMAL':'result-normal'
    };
    div.className = clases[sev] || '';

    const badgeClass = {
        'CRÍTICO':'badge-critico','ADVERTENCIA':'badge-advert',
        'INFORMACIÓN':'badge-info','NORMAL':'badge-normal'
    }[sev] || 'badge-normal';

    const iconos = { NORMAL:'✅', CRÍTICO:'🔴', ADVERTENCIA:'🟡', INFORMACIÓN:'🔵' };

    let probsHtml = Object.entries(d.probabilidades || {})
        .map(([k,v]) => `<span style="color:#7a9ab5">${k}</span>: <b style="color:#00d4ff">${v}%</b>`)
        .join(' &nbsp;|&nbsp; ');

    let featHtml = '';
    if (d.features_influyentes && d.features_influyentes.length) {
        featHtml = `<div style="margin-top:12px;padding:10px;background:#0a1520;border-radius:8px;font-size:.8rem">
            <b style="color:#ffaa00">⚡ Indicadores detectados:</b><br>
            ${d.features_influyentes.map(f =>
                `• ${f.feature}: <b style="color:#ff8844">${f.valor}</b> (normal: ${f.normal}) <span style="color:#ff6644">${f.impacto}</span>`
            ).join('<br>')}
        </div>`;
    }

    div.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
            <div>
                <span style="font-size:1.5rem">${iconos[sev]||'🔵'}</span>
                <b style="font-size:1.1rem;margin-left:8px">${d.clase}</b>
                <span class="badge ${badgeClass}" style="margin-left:8px">${sev}</span>
            </div>
            <div style="text-align:right">
                <div style="font-size:1.4rem;font-weight:700;color:#00d4ff">${d.confianza}%</div>
                <div style="font-size:.7rem;color:#7a9ab5">Confianza</div>
            </div>
        </div>
        <div style="font-size:.8rem;color:#7a9ab5;margin-bottom:8px">${probsHtml}</div>
        <div style="font-size:.78rem;color:#4a6a8a">
            MLP: ${d.mlp?.clase} (${d.mlp?.confianza}%) &nbsp;|&nbsp;
            RNN: ${d.rnn?.clase || 'n/a'} (${d.rnn?.confianza || 0}%)
        </div>
        ${featHtml}
        ${d.alerta ? `<div style="margin-top:10px;padding:10px;background:#1a0a0a;border-radius:8px;border-left:3px solid #ff4444;font-size:.82rem">
            <b style="color:#ff4444">🚨 ${d.alerta.nivel}</b> – ${d.alerta.descripcion}<br>
            <span style="color:#7a9ab5">Acciones: ${(d.alerta.acciones_recomendadas||[]).join(' • ')}</span>
        </div>` : ''}
    `;
}

function agregarLog(d) {
    const log = document.getElementById('live-log');
    const ts  = new Date().toLocaleTimeString();
    const color = { NORMAL:'#00ff88', CRÍTICO:'#ff4444', ADVERTENCIA:'#ffaa00', INFORMACIÓN:'#00aaff' }[d.severidad] || '#7aff7a';
    log.innerHTML += `\n<span style="color:#4a6a8a">[${ts}]</span> <span style="color:${color}">${d.severidad.padEnd(12)}</span> ${d.clase.padEnd(12)} Confianza:${d.confianza}%`;
    log.scrollTop = log.scrollHeight;
}

function agregarAlerta(d) {
    const lista = document.getElementById('alertas-lista');
    if (lista.children.length === 1 && lista.children[0].style.color) lista.innerHTML = '';

    const iconos = { CRÍTICO:'🔴', ADVERTENCIA:'🟡', INFORMACIÓN:'🔵' };
    const id = Date.now();
    const ts = new Date().toLocaleTimeString();
    const div = document.createElement('div');
    div.className = 'alert-item';
    div.id = `alerta-${id}`;
    div.innerHTML = `
        <span class="alert-icon">${iconos[d.severidad]||'🔵'}</span>
        <div class="alert-body">
            <div class="alert-title">${d.clase} – ${d.severidad}</div>
            <div class="alert-meta">${ts} · ${d.alerta?.descripcion?.substring(0,80)||''}</div>
            <div class="alert-conf">Confianza: ${d.confianza}%
                <button class="feedback-btn fp-btn" onclick="marcarFP(${id})">FP</button>
            </div>
        </div>
    `;
    lista.insertBefore(div, lista.firstChild);
    if (lista.children.length > 20) lista.removeChild(lista.lastChild);
}

function marcarFP(id) {
    const el = document.getElementById(`alerta-${id}`);
    if (el) {
        el.style.opacity = '0.4';
        el.querySelector('.alert-title').textContent += ' [Falso Positivo ✓]';
    }
}

function actualizarEstadisticas(d) {
    contadorAlertas.total++;
    if (d.severidad === 'CRÍTICO')     contadorAlertas.criticas++;
    if (d.severidad === 'ADVERTENCIA') contadorAlertas.advertencias++;
    document.getElementById('stat-criticas').textContent    = contadorAlertas.criticas;
    document.getElementById('stat-advertencias').textContent = contadorAlertas.advertencias;
    document.getElementById('stat-total').textContent        = contadorAlertas.total;
}

function actualizarMetricas(m) {
    if (!m) return;
    const recall = (m.recall*100).toFixed(1);
    const prec   = (m.precision*100).toFixed(1);
    const f1     = (m.f1_score*100).toFixed(1);
    document.getElementById('val-recall').textContent    = `${recall}%`;
    document.getElementById('val-precision').textContent = `${prec}%`;
    document.getElementById('val-f1').textContent        = `${f1}%`;
    document.getElementById('bar-recall').style.width    = `${recall}%`;
    document.getElementById('bar-precision').style.width = `${prec}%`;
    document.getElementById('bar-f1').style.width        = `${f1}%`;
    document.getElementById('stat-recall').textContent   = `${recall}%`;
}

// ── Monitoreo automático ──────────────────────────────────────────────────
const TIPOS = ['normal','normal','normal','dos','probe','r2l','u2r','normal','normal','dos'];
let tiIdx = 0;
function iniciarMonitoreo() {
    const btn = document.getElementById('btn-monitor');
    if (monitoreoActivo) {
        clearInterval(monitoreoTimer);
        monitoreoActivo = false;
        btn.textContent = '▶ Monitoreo Auto';
        btn.style.background = '#1a4a2a';
    } else {
        monitoreoActivo = true;
        btn.textContent = '⏹ Detener';
        btn.style.background = '#4a1a1a';
        monitoreoTimer = setInterval(() => {
            analizar(TIPOS[tiIdx % TIPOS.length]);
            tiIdx++;
        }, 2500);
    }
}

// ── Cargar alertas del servidor ───────────────────────────────────────────
async function cargarAlertasServidor() {
    try {
        const r = await fetch(`${API}/api/alertas`);
        const alertas = await r.json();
        const stats = await (await fetch(`${API}/api/estadisticas`)).json();
        if (stats.ultimas_metricas && Object.keys(stats.ultimas_metricas).length) {
            actualizarMetricas(stats.ultimas_metricas);
        }
    } catch {}
}

// ── Inicialización ────────────────────────────────────────────────────────
window.onload = async () => {
    const listo = await verificarEstado();
    await cargarAlertasServidor();
    const log = document.getElementById('live-log');
    log.innerHTML = listo
        ? '[NEMESIS] Modelos MLP + RNN/LSTM cargados. Sistema listo ✓'
        : '[NEMESIS] ⚠ Modelos no encontrados. Ejecuta entrenar_nemesis.py primero.';
};
</script>
</body>
</html>"""


# ══════════════════════════════════════════════════════════════════
#  API ENDPOINTS
# ══════════════════════════════════════════════════════════════════

@app.get("/", response_class=HTMLResponse)
async def dashboard():
    return DASHBOARD_HTML


@app.get("/api/estado")
async def estado():
    from procesador_nemesis import obtener_procesador
    proc = obtener_procesador()

    metricas = None
    try:
        ruta = "models/Nemesis_MLP_metricas.json"
        if os.path.exists(ruta):
            with open(ruta) as f:
                datos = json.load(f)
                metricas = {
                    "recall":    datos.get("recall", 0),
                    "precision": datos.get("precision", 0),
                    "f1_score":  datos.get("f1_score", 0),
                }
    except Exception:
        pass

    return {
        "sistema": "Nemesis Cyber Defense",
        "version": "1.0.0",
        "modelos_cargados": proc._cargado,
        "timestamp": datetime.now().isoformat(),
        "metricas": metricas
    }


@app.post("/api/analizar/{tipo_trafico}")
async def analizar_trafico(tipo_trafico: str):
    from procesador_nemesis import obtener_procesador
    proc = obtener_procesador()

    if not proc._cargado:
        return JSONResponse(
            {"error": "Modelos no cargados. Ejecuta: python entrenar_nemesis.py"},
            status_code=503
        )

    tipo = tipo_trafico.lower()
    if tipo not in ("normal", "dos", "probe", "r2l", "u2r", "aleatorio"):
        raise HTTPException(400, "Tipo inválido. Usa: normal, dos, probe, r2l, u2r")

    muestra = proc.generar_trafico_demo(tipo)
    resultado = proc.analizar_trafico(muestra)
    return resultado


@app.post("/api/analizar/custom")
async def analizar_custom(request: Request):
    from procesador_nemesis import obtener_procesador
    proc = obtener_procesador()
    if not proc._cargado:
        return JSONResponse({"error": "Modelos no cargados"}, status_code=503)
    muestra = await request.json()
    return proc.analizar_trafico(muestra)


@app.get("/api/alertas")
async def listar_alertas(limite: int = 50):
    try:
        from src.database_manager import obtener_alertas_recientes
        return obtener_alertas_recientes(limite)
    except Exception:
        return []


@app.get("/api/estadisticas")
async def estadisticas():
    try:
        from src.database_manager import obtener_estadisticas
        return obtener_estadisticas()
    except Exception:
        return {"error": "BD no disponible. Ejecuta entrenar_nemesis.py primero."}


@app.put("/api/alertas/{alerta_id}/feedback")
async def feedback_alerta(alerta_id: int, es_falso_positivo: bool = False):
    try:
        from src.database_manager import marcar_feedback
        marcar_feedback(alerta_id, es_falso_positivo)
        return {"ok": True, "alerta_id": alerta_id}
    except Exception as e:
        raise HTTPException(500, str(e))


@app.get("/api/metricas/{modelo}")
async def metricas_modelo(modelo: str):
    ruta = f"models/{modelo}_metricas.json"
    if not os.path.exists(ruta):
        raise HTTPException(404, f"Métricas de {modelo} no encontradas")
    with open(ruta) as f:
        return json.load(f)


# ══════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Nemesis Cyber Defense – Dashboard Web")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args()

    print("\n" + "="*55)
    print("  🛡️  NEMESIS CYBER DEFENSE")
    print("  Sistema Inteligente de Predicción de Ciberataques")
    print("="*55)
    print(f"  Dashboard: http://{args.host}:{args.port}")
    print(f"  API Docs:  http://{args.host}:{args.port}/docs")
    print("="*55 + "\n")

    uvicorn.run(
        "app:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level="warning"
    )
