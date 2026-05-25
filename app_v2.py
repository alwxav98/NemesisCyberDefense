"""
app_v2.py – Nemesis Cyber Defense v2.0
Ejecutar con: python app_v2.py
- Login corporativo + Microsoft SSO simulado
- MFA de 6 dígitos (Microsoft Authenticator)
- Dashboard rediseñado con sidebar, gráficas en canvas
- Motor de IA para recomendaciones de respuesta
- API protegida con sesiones
"""

import os, sys, json, logging, secrets
from datetime import datetime, timedelta
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi import FastAPI, Request, HTTPException, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
import uvicorn

logging.basicConfig(level=logging.INFO, format="%(asctime)s [NEMESIS] %(message)s")
logger = logging.getLogger(__name__)

app = FastAPI(title="Nemesis Cyber Defense v2.0")

# ─── Auth ────────────────────────────────────────────────────────────────────
SESIONES = {}
USUARIOS_DEMO = {
    "admin@nemesis.ec":    {"nombre": "Admin Nemesis", "rol": "Administrador", "mfa_code": "123456"},
    "tanya@nemesis.ec":    {"nombre": "Tanya Vaca",    "rol": "Analista SOC",  "mfa_code": "654321"},
    "fernando@nemesis.ec": {"nombre": "Fernando Y.",   "rol": "Analista SOC",  "mfa_code": "112233"},
}

def crear_sesion(email: str) -> str:
    token = secrets.token_urlsafe(32)
    SESIONES[token] = {"email": email, "usuario": USUARIOS_DEMO[email],
                       "expira": (datetime.now() + timedelta(hours=8)).isoformat()}
    return token

def validar_sesion(token: str) -> Optional[dict]:
    if not token or token not in SESIONES: return None
    s = SESIONES[token]
    if datetime.now() > datetime.fromisoformat(s["expira"]):
        del SESIONES[token]; return None
    return s

def requiere_auth(request: Request):
    s = validar_sesion(request.cookies.get("nemesis_session"))
    if not s: raise HTTPException(401, "No autorizado")
    return s

# ─── Recomendaciones IA ───────────────────────────────────────────────────────
PLANES_IA = {
    "DoS": {
        "pasos": [
            {"titulo": "Activar Rate Limiting inmediato",
             "detalle": "Limitar a 100 req/seg por IP en el firewall. iptables: `-A INPUT -p tcp --dport 80 -m limit --limit 100/min -j ACCEPT`"},
            {"titulo": "Identificar y bloquear IPs de origen",
             "detalle": "Revisar logs de acceso, bloquear las IPs con mayor tráfico en el WAF por 24-48 horas."},
            {"titulo": "Activar CDN / Scrubbing Center",
             "detalle": "Redirigir tráfico por Cloudflare o AWS Shield para filtrar el ataque antes de llegar al servidor."},
            {"titulo": "Notificar al ISP y equipo SOC",
             "detalle": "Contactar al proveedor de internet para filtros upstream. Escalar según el protocolo de gestión de incidentes."},
            {"titulo": "Documentar el incidente",
             "detalle": "Registrar timestamps, IPs involucradas y volumen para el análisis post-incidente y reporte de cumplimiento."},
        ],
        "tiempo_respuesta": "< 5 minutos", "prioridad": "CRÍTICA",
        "color_prioridad": "#ff4444",
        "referencia_nist": "NIST SP 800-61r2 §3.3 – Containment"
    },
    "Probe": {
        "pasos": [
            {"titulo": "Bloquear IP sospechosa en el firewall",
             "detalle": "Agregar la IP a la lista de bloqueo perimetral. Monitorear cambios de IP (posible uso de proxies/Tor)."},
            {"titulo": "Revisar logs del IDS/IPS",
             "detalle": "Verificar en Suricata o Snort los patrones detectados. Identificar qué puertos y servicios fueron sondeados."},
            {"titulo": "Auditar servicios expuestos",
             "detalle": "Ejecutar `nmap -sV [tu-ip]` desde red externa. Cerrar o filtrar puertos no necesarios."},
            {"titulo": "Actualizar reglas de firewall",
             "detalle": "Aplicar principio de mínimo privilegio: solo puertos estrictamente necesarios. Bloquear rangos de VPN/proxy conocidos."},
            {"titulo": "Incrementar nivel de monitoreo 24h",
             "detalle": "El reconocimiento es el preludio de un ataque más sofisticado. Aumentar verbosidad de logs por 24 horas."},
        ],
        "tiempo_respuesta": "< 30 minutos", "prioridad": "ALTA",
        "color_prioridad": "#ffaa00",
        "referencia_nist": "NIST SP 800-61r2 §3.2 – Detection & Analysis"
    },
    "R2L": {
        "pasos": [
            {"titulo": "Bloquear acceso desde la IP atacante",
             "detalle": "Deshabilitar SSH/FTP/Telnet desde la IP origen. Revisar si hay sesión activa no autorizada en ese momento."},
            {"titulo": "Forzar cambio de credenciales",
             "detalle": "Identificar cuentas que recibieron intentos de login. Forzar reset y revocar tokens de sesión activos."},
            {"titulo": "Habilitar autenticación por clave pública SSH",
             "detalle": "Deshabilitar auth por contraseña (`PasswordAuthentication no` en sshd_config). Usar únicamente llaves RSA/ED25519."},
            {"titulo": "Revisar cuentas con acceso privilegiado",
             "detalle": "Auditar /etc/passwd y /etc/sudoers. Verificar que no existan cuentas no autorizadas con privilegios elevados."},
            {"titulo": "Implementar fail2ban",
             "detalle": "Bloquear IPs con más de 3 intentos fallidos en 10 minutos. Reduce drásticamente el riesgo de fuerza bruta."},
        ],
        "tiempo_respuesta": "< 15 minutos", "prioridad": "CRÍTICA",
        "color_prioridad": "#ff4444",
        "referencia_nist": "NIST SP 800-61r2 §3.3 – Eradication"
    },
    "U2R": {
        "pasos": [
            {"titulo": "⚠️ AISLAR EL SISTEMA AFECTADO AHORA",
             "detalle": "Desconectar el equipo de la red corporativa. Con acceso root, el atacante puede instalar backdoors permanentes."},
            {"titulo": "Revocar todos los privilegios elevados",
             "detalle": "Ejecutar `sudo -K`. Revisar cron jobs, binarios SUID y capabilities (`getcap -r /`)."},
            {"titulo": "Análisis forense del sistema",
             "detalle": "Imagen forense del disco antes de intervenir. Analizar procesos en memoria con Volatility. Revisar /var/log/auth.log."},
            {"titulo": "Identificar el vector de escalada",
             "detalle": "Revisar vulnerabilidades del kernel (`uname -r` + searchsploit). Verificar si se explotó SUID, cron o software vulnerable."},
            {"titulo": "Reconstruir desde imagen limpia",
             "detalle": "Sistema comprometido = no confiable. Restaurar desde backup verificado. Aplicar todos los parches antes de reconectar."},
        ],
        "tiempo_respuesta": "INMEDIATO", "prioridad": "MÁXIMA",
        "color_prioridad": "#ff0000",
        "referencia_nist": "NIST SP 800-61r2 §3.4 – Recovery"
    },
    "NORMAL": {
        "pasos": [
            {"titulo": "Tráfico verificado como legítimo",
             "detalle": "El modelo clasificó este evento como normal. No se requiere acción inmediata."},
            {"titulo": "Mantener monitoreo continuo",
             "detalle": "Un baseline normal sostenido permite detectar futuras anomalías con mayor precisión."},
        ],
        "tiempo_respuesta": "Sin urgencia", "prioridad": "BAJA",
        "color_prioridad": "#00ff88",
        "referencia_nist": "NIST SP 800-137 – Monitoreo Continuo"
    }
}

def generar_recomendaciones_ia(clase, severidad, confianza, features):
    plan = dict(PLANES_IA.get(clase, PLANES_IA["NORMAL"]))
    plan["pasos"] = list(plan["pasos"])
    if features and clase != "NORMAL":
        plan["pasos"].insert(0, {
            "titulo": "Indicadores detectados por el modelo",
            "detalle": " | ".join([f"{f['feature']}: {f['valor']} (normal: {f['normal']})"
                                   for f in features[:3]])
        })
    return plan

# ─── Páginas HTML (se sirven desde strings) ───────────────────────────────────

def get_login_html():
    return open(os.path.join(os.path.dirname(__file__), "login.html")).read() \
        if os.path.exists(os.path.join(os.path.dirname(__file__), "login.html")) \
        else LOGIN_INLINE

def get_dashboard_html(sesion):
    n = sesion["usuario"]["nombre"]
    r = sesion["usuario"]["rol"]
    i = n[0].upper()
    # Inject user data into template
    html = DASHBOARD_INLINE
    html = html.replace("{{NOMBRE}}", n).replace("{{ROL}}", r).replace("{{INICIAL}}", i)
    return html

# ─── Rutas ────────────────────────────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse)
async def login_page():
    return LOGIN_INLINE

@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    sesion = validar_sesion(request.cookies.get("nemesis_session"))
    if not sesion: return RedirectResponse("/")
    return get_dashboard_html(sesion)

@app.post("/api/auth/check-email")
async def check_email(request: Request):
    body  = await request.json()
    email = body.get("email","").lower().strip()
    if email not in USUARIOS_DEMO: return {"ok": False}
    u = USUARIOS_DEMO[email]
    return {"ok": True, "usuario": {"nombre": u["nombre"], "rol": u["rol"],
                                     "mfa_code": u["mfa_code"]}}

@app.post("/api/auth/verify-mfa")
async def verify_mfa(request: Request, response: Response):
    body  = await request.json()
    email = body.get("email","").lower().strip()
    code  = body.get("code","")
    if email not in USUARIOS_DEMO or USUARIOS_DEMO[email]["mfa_code"] != code:
        return {"ok": False}
    token = crear_sesion(email)
    response.set_cookie("nemesis_session", token, httponly=True, max_age=28800, samesite="lax")
    logger.info(f"Login OK: {email}")
    return {"ok": True}

@app.post("/api/auth/logout")
async def logout(response: Response):
    response.delete_cookie("nemesis_session")
    return {"ok": True}

@app.get("/api/estado")
async def estado(request: Request):
    requiere_auth(request)
    from procesador_nemesis import obtener_procesador
    proc = obtener_procesador()
    metricas = None
    try:
        ruta = "models/Nemesis_MLP_metricas.json"
        if os.path.exists(ruta):
            with open(ruta) as f:
                d = json.load(f)
                metricas = {"recall": d.get("recall",0), "precision": d.get("precision",0),
                            "f1_score": d.get("f1_score",0)}
    except: pass
    return {"modelos_cargados": proc._cargado, "metricas": metricas}

@app.post("/api/analizar/{tipo_trafico}")
async def analizar_trafico(tipo_trafico: str, request: Request):
    requiere_auth(request)
    from procesador_nemesis import obtener_procesador
    proc = obtener_procesador()
    if not proc._cargado:
        return JSONResponse({"error": "Modelos no cargados. Ejecuta: python entrenar_nemesis.py"},
                            status_code=503)
    tipo = tipo_trafico.lower()
    if tipo not in ("normal","dos","probe","r2l","u2r","aleatorio"):
        raise HTTPException(400, "Tipo inválido")
    muestra = proc.generar_trafico_demo(tipo)
    return proc.analizar_trafico(muestra)

@app.post("/api/ia/recomendaciones")
async def ia_rec(request: Request):
    requiere_auth(request)
    body = await request.json()
    return generar_recomendaciones_ia(
        body.get("clase","NORMAL"), body.get("severidad","NORMAL"),
        body.get("confianza",0),   body.get("features",[]))

@app.get("/api/metricas/{modelo}")
async def metricas_modelo(modelo: str, request: Request):
    requiere_auth(request)
    ruta = f"models/{modelo}_metricas.json"
    if not os.path.exists(ruta): raise HTTPException(404, "No encontrado")
    with open(ruta) as f: return json.load(f)

@app.get("/api/experimentos")
async def experimentos(request: Request):
    requiere_auth(request)
    ruta = "resultados/resultados_experimentos.json"
    if not os.path.exists(ruta): raise HTTPException(404, "Ejecuta python experimentos.py")
    with open(ruta) as f: return json.load(f)

@app.get("/api/alertas")
async def alertas(request: Request):
    requiere_auth(request)
    try:
        from src.database_manager import obtener_alertas_recientes
        return obtener_alertas_recientes(50)
    except: return []

# ─── HTML inline (login + dashboard) ─────────────────────────────────────────

LOGIN_INLINE = """<!DOCTYPE html>
<html lang="es"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nemesis – Acceso Seguro</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Rajdhani:wght@400;600;700&family=Share+Tech+Mono&display=swap');
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Rajdhani',sans-serif;background:#050c14;min-height:100vh;
  display:flex;align-items:center;justify-content:center;overflow:hidden}
.bg{position:fixed;inset:0;
  background-image:linear-gradient(rgba(0,212,255,.03) 1px,transparent 1px),
    linear-gradient(90deg,rgba(0,212,255,.03) 1px,transparent 1px);
  background-size:40px 40px;animation:g 20s linear infinite}
@keyframes g{to{background-position:40px 40px}}
.scan{position:fixed;top:0;left:0;right:0;height:2px;
  background:linear-gradient(90deg,transparent,#00d4ff44,transparent);
  animation:scan 4s linear infinite}
@keyframes scan{to{top:100vh}}
.card{position:relative;z-index:10;background:rgba(13,21,33,.95);
  border:1px solid #1e3a5f;border-radius:16px;padding:44px 40px;width:420px;
  backdrop-filter:blur(20px);box-shadow:0 0 60px rgba(0,212,255,.08)}
.logo{text-align:center;margin-bottom:28px}
.logo-icon{width:60px;height:60px;background:linear-gradient(135deg,#0062cc,#00d4ff);
  border-radius:14px;margin:0 auto 10px;display:flex;align-items:center;
  justify-content:center;font-size:26px;box-shadow:0 0 28px rgba(0,212,255,.3)}
h1{font-size:1.5rem;color:#00d4ff;font-weight:700;letter-spacing:2px}
.sub{font-size:.72rem;color:#4a7a9b;font-family:'Share Tech Mono',monospace;margin-top:3px}
.dots{display:flex;gap:8px;justify-content:center;margin-bottom:24px}
.dot{width:8px;height:8px;border-radius:50%;background:#1e3a5f;transition:all .3s}
.dot.a{background:#00d4ff;box-shadow:0 0 8px #00d4ff}
.dot.d{background:#00cc88}
.step{display:none}.step.on{display:block}
label{display:block;font-size:.78rem;color:#7a9ab5;margin-bottom:5px;
  font-weight:600;letter-spacing:.5px}
input[type=email],input[type=text]{width:100%;padding:11px 14px;
  background:#0a1825;border:1px solid #1e3a5f;border-radius:9px;
  color:#e0e6f0;font-size:.93rem;font-family:'Rajdhani',sans-serif;
  outline:none;transition:border-color .2s,box-shadow .2s}
input:focus{border-color:#00d4ff;box-shadow:0 0 0 3px rgba(0,212,255,.1)}
.ig{margin-bottom:18px}
.btn-ms{width:100%;padding:12px;background:linear-gradient(135deg,#0062cc,#0078d4);
  border:none;border-radius:9px;color:#fff;font-size:.95rem;font-weight:700;
  font-family:'Rajdhani',sans-serif;cursor:pointer;display:flex;
  align-items:center;justify-content:center;gap:10px;transition:all .2s;
  box-shadow:0 4px 18px rgba(0,98,204,.3);letter-spacing:.5px}
.btn-ms:hover{transform:translateY(-1px);box-shadow:0 6px 24px rgba(0,98,204,.5)}
.btn-ms svg{width:20px;height:20px;flex-shrink:0}
.btn-p{width:100%;padding:12px;background:linear-gradient(135deg,#00d4ff,#0099cc);
  border:none;border-radius:9px;color:#050c14;font-size:.95rem;font-weight:700;
  font-family:'Rajdhani',sans-serif;cursor:pointer;letter-spacing:.5px;
  transition:all .2s;box-shadow:0 4px 18px rgba(0,212,255,.2)}
.btn-p:hover{transform:translateY(-1px);box-shadow:0 6px 24px rgba(0,212,255,.35)}
.div{display:flex;align-items:center;gap:10px;margin:16px 0;
  color:#2a4a6a;font-size:.75rem}
.div::before,.div::after{content:'';flex:1;height:1px;background:#1e3a5f}
.err{background:#1a0505;border:1px solid #ff444433;border-radius:7px;
  padding:9px 13px;color:#ff8888;font-size:.8rem;margin-bottom:14px;display:none}
.uprv{display:flex;align-items:center;gap:10px;background:#0a1825;
  border:1px solid #1e3a5f;border-radius:9px;padding:11px 14px;margin-bottom:18px}
.av{width:38px;height:38px;border-radius:50%;
  background:linear-gradient(135deg,#0062cc,#00d4ff);
  display:flex;align-items:center;justify-content:center;
  font-weight:700;color:#fff;font-size:.95rem;flex-shrink:0}
.ui p{font-size:.88rem;color:#e0e6f0;font-weight:600}
.ui span{font-size:.72rem;color:#7a9ab5;font-family:'Share Tech Mono',monospace}
.mfa-info{background:#0a1825;border:1px solid #00d4ff22;border-radius:10px;
  padding:16px;text-align:center;margin-bottom:20px}
.mfa-info p{font-size:.8rem;color:#7a9ab5;margin-bottom:6px}
.code-hint{font-family:'Share Tech Mono',monospace;font-size:.85rem;color:#00d4ff;
  background:#003a5533;padding:6px 14px;border-radius:6px;
  display:inline-block;margin-top:4px;letter-spacing:2px}
.mfa-row{display:flex;gap:8px;justify-content:center;margin-bottom:18px}
.md{width:46px;height:54px;text-align:center;font-size:1.3rem;
  font-family:'Share Tech Mono',monospace;font-weight:700;
  background:#0a1825;border:2px solid #1e3a5f;border-radius:9px;
  color:#00d4ff;transition:border-color .2s;outline:none}
.md:focus{border-color:#00d4ff;box-shadow:0 0 0 3px rgba(0,212,255,.1)}
.demo{margin-top:18px;padding-top:14px;border-top:1px solid #1e3a5f}
.demo-lbl{font-size:.68rem;color:#2a4a6a;text-align:center;margin-bottom:7px;
  font-family:'Share Tech Mono',monospace}
.pills{display:flex;flex-wrap:wrap;gap:5px;justify-content:center}
.pill{padding:4px 10px;border:1px solid #1e3a5f;border-radius:18px;
  font-size:.7rem;color:#4a7a9b;cursor:pointer;transition:all .2s;background:#0a1825}
.pill:hover{border-color:#00d4ff44;color:#00d4ff;background:#003a5522}
.sec{display:flex;align-items:center;gap:6px;justify-content:center;
  margin-top:20px;font-size:.68rem;color:#2a4a6a;
  font-family:'Share Tech Mono',monospace}
.spin{display:none;text-align:center;padding:24px}
.spinner{width:34px;height:34px;border:3px solid #1e3a5f;border-top-color:#00d4ff;
  border-radius:50%;animation:sp .8s linear infinite;margin:0 auto 10px}
@keyframes sp{to{transform:rotate(360deg)}}
.ld-msg{color:#7a9ab5;font-size:.82rem;font-family:'Share Tech Mono',monospace}
</style></head><body>
<div class="bg"></div><div class="scan"></div>
<div class="card">
  <div class="logo">
    <div class="logo-icon">🛡️</div>
    <h1>NEMESIS</h1>
    <div class="sub">CYBER DEFENSE PLATFORM v2.0</div>
  </div>
  <div class="dots">
    <div class="dot a" id="d1"></div>
    <div class="dot" id="d2"></div>
    <div class="dot" id="d3"></div>
  </div>

  <!-- Step 1 -->
  <div class="step on" id="s1">
    <div class="err" id="e1">Correo no registrado en el sistema.</div>
    <div class="ig">
      <label>CORREO CORPORATIVO</label>
      <input type="email" id="email" placeholder="usuario@empresa.ec"
        onkeydown="if(event.key==='Enter')cont1()">
    </div>
    <button class="btn-ms" onclick="loginMS()">
      <svg viewBox="0 0 21 21" fill="none">
        <rect x="1" y="1" width="9" height="9" fill="#f25022"/>
        <rect x="11" y="1" width="9" height="9" fill="#7fba00"/>
        <rect x="1" y="11" width="9" height="9" fill="#00a4ef"/>
        <rect x="11" y="11" width="9" height="9" fill="#ffb900"/>
      </svg>
      Continuar con Microsoft
    </button>
    <div class="div">o ingresa tu correo</div>
    <button class="btn-p" onclick="cont1()">CONTINUAR →</button>
    <div class="demo">
      <div class="demo-lbl">// USUARIOS DEMO //</div>
      <div class="pills">
        <div class="pill" onclick="sd('admin@nemesis.ec')">admin@nemesis.ec</div>
        <div class="pill" onclick="sd('tanya@nemesis.ec')">tanya@nemesis.ec</div>
        <div class="pill" onclick="sd('fernando@nemesis.ec')">fernando@nemesis.ec</div>
      </div>
    </div>
  </div>

  <!-- Step 2: MFA -->
  <div class="step" id="s2">
    <div class="uprv"><div class="av" id="uav">?</div>
      <div class="ui"><p id="unombre">Usuario</p><span id="uemail">email</span></div></div>
    <div class="mfa-info">
      <p>📱 Código de verificación enviado a tu dispositivo</p>
      <div class="code-hint" id="mfa-hint"></div>
      <p style="font-size:.68rem;color:#2a4a6a;margin-top:6px;font-family:'Share Tech Mono',monospace">
        Microsoft Authenticator · MFA requerido</p>
    </div>
    <div class="err" id="e2">Código incorrecto. Intenta nuevamente.</div>
    <div class="mfa-row" id="mfa-row"></div>
    <button class="btn-p" onclick="verMFA()">VERIFICAR IDENTIDAD</button>
    <div style="text-align:center;margin-top:12px">
      <span style="font-size:.75rem;color:#2a4a6a;cursor:pointer" onclick="goS(1)">
        ← Cambiar cuenta</span>
    </div>
  </div>

  <!-- Step 3: Loading -->
  <div class="step" id="s3">
    <div class="spin" style="display:block">
      <div class="spinner"></div>
      <div class="ld-msg" id="ld-msg">Verificando...</div>
    </div>
  </div>

  <div class="sec">🔒 Conexión TLS 1.3 · Zero Trust · MFA</div>
</div>
<script>
let em='',usr=null;
// MFA inputs
const row=document.getElementById('mfa-row');
for(let i=0;i<6;i++){
  const inp=document.createElement('input');
  inp.className='md';inp.maxLength=1;inp.id='m'+i;inp.type='text';
  inp.oninput=e=>{if(e.target.value&&i<5)document.getElementById('m'+(i+1)).focus()};
  inp.onkeydown=e=>{
    if(e.key==='Backspace'&&!e.target.value&&i>0)document.getElementById('m'+(i-1)).focus();
    if(e.key==='Enter')verMFA();
  };
  row.appendChild(inp);
}
function sd(e){document.getElementById('email').value=e}
function goS(n){
  document.querySelectorAll('.step').forEach(s=>s.classList.remove('on'));
  document.getElementById('s'+n).classList.add('on');
  for(let i=1;i<=3;i++){
    const d=document.getElementById('d'+i);
    d.className='dot'+(i===n?' a':i<n?' d':'');
  }
}
function loginMS(){
  const e=document.getElementById('email').value.trim()||'admin@nemesis.ec';
  document.getElementById('email').value=e;
  cont1(true);
}
async function cont1(ms=false){
  const email=document.getElementById('email').value.trim();
  document.getElementById('e1').style.display='none';
  if(!email){document.getElementById('e1').textContent='Ingresa tu correo.';
    document.getElementById('e1').style.display='block';return}
  goS(3);document.getElementById('ld-msg').textContent=ms
    ?'Conectando con Microsoft Entra ID...':'Verificando cuenta...';
  await sleep(ms?2000:1200);
  const r=await fetch('/api/auth/check-email',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({email})});
  const d=await r.json();
  if(!d.ok){goS(1);document.getElementById('e1').textContent='Correo no registrado. Usa un usuario demo.';
    document.getElementById('e1').style.display='block';return}
  em=email;usr=d.usuario;
  document.getElementById('unombre').textContent=d.usuario.nombre;
  document.getElementById('uemail').textContent=email;
  document.getElementById('uav').textContent=d.usuario.nombre[0].toUpperCase();
  document.getElementById('mfa-hint').textContent='Código demo: '+d.usuario.mfa_code;
  goS(2);setTimeout(()=>document.getElementById('m0').focus(),300);
}
async function verMFA(){
  const code=[0,1,2,3,4,5].map(i=>document.getElementById('m'+i).value).join('');
  document.getElementById('e2').style.display='none';
  if(code.length<6){document.getElementById('e2').textContent='Ingresa los 6 dígitos.';
    document.getElementById('e2').style.display='block';return}
  goS(3);document.getElementById('ld-msg').textContent='Validando MFA · Accediendo...';
  await sleep(1500);
  const r=await fetch('/api/auth/verify-mfa',{method:'POST',
    headers:{'Content-Type':'application/json'},body:JSON.stringify({email:em,code})});
  const d=await r.json();
  if(d.ok){window.location.href='/dashboard'}
  else{goS(2);document.getElementById('e2').textContent='Código incorrecto.';
    document.getElementById('e2').style.display='block';
    [0,1,2,3,4,5].forEach(i=>document.getElementById('m'+i).value='');
    document.getElementById('m0').focus()}
}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
</script></body></html>"""


DASHBOARD_INLINE = """<!DOCTYPE html>
<html lang="es"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nemesis – Dashboard</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Rajdhani:wght@400;500;600;700&family=Share+Tech+Mono&display=swap');
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#050c14;--s:#0d1521;--s2:#111f35;--b:#1e3a5f;--a:#00d4ff;
  --g:#00ff88;--r:#ff4444;--y:#ffaa00;--p:#aa66ff;--t:#c8d8e8;--m:#4a6a8a}
body{font-family:'Rajdhani',sans-serif;background:var(--bg);color:var(--t);
  min-height:100vh;display:flex}
.sb{width:210px;flex-shrink:0;background:var(--s);border-right:1px solid var(--b);
  display:flex;flex-direction:column;height:100vh;position:sticky;top:0}
.sb-logo{padding:18px;border-bottom:1px solid var(--b);
  display:flex;align-items:center;gap:9px}
.sb-icon{width:34px;height:34px;background:linear-gradient(135deg,#0062cc,#00d4ff);
  border-radius:8px;display:flex;align-items:center;justify-content:center;
  font-size:15px;flex-shrink:0;box-shadow:0 0 14px rgba(0,212,255,.3)}
.sb-logo h2{font-size:.82rem;color:var(--a);font-weight:700;letter-spacing:1.5px}
.sb-logo p{font-size:.6rem;color:var(--m);font-family:'Share Tech Mono',monospace}
.nav{flex:1;padding:12px 0}
.ns{font-size:.6rem;color:var(--m);font-family:'Share Tech Mono',monospace;
  padding:8px 18px 3px;letter-spacing:1px}
.ni{display:flex;align-items:center;gap:9px;padding:9px 18px;cursor:pointer;
  font-size:.86rem;font-weight:600;color:var(--m);transition:all .2s;
  border-left:3px solid transparent;letter-spacing:.3px}
.ni:hover{color:var(--t);background:var(--s2)}
.ni.on{color:var(--a);background:rgba(0,212,255,.05);border-left-color:var(--a)}
.ni .ic{font-size:.95rem;width:18px;text-align:center}
.up{padding:14px;border-top:1px solid var(--b)}
.uc{display:flex;align-items:center;gap:9px;background:var(--s2);
  border-radius:9px;padding:9px;margin-bottom:9px}
.av{width:34px;height:34px;border-radius:50%;
  background:linear-gradient(135deg,#0062cc,#00d4ff);
  display:flex;align-items:center;justify-content:center;
  font-weight:700;color:#fff;font-size:.9rem;flex-shrink:0}
.un{font-size:.8rem;font-weight:600;color:var(--t)}
.ur{font-size:.65rem;color:var(--m);font-family:'Share Tech Mono',monospace}
.btn-lo{width:100%;padding:7px;border:1px solid var(--b);background:transparent;
  border-radius:7px;color:var(--m);font-family:'Rajdhani',sans-serif;
  font-size:.78rem;cursor:pointer;transition:all .2s;letter-spacing:.5px}
.btn-lo:hover{border-color:#ff444433;color:#ff8888;background:#1a050533}
.main{flex:1;display:flex;flex-direction:column;overflow:hidden}
.tb{height:54px;background:var(--s);border-bottom:1px solid var(--b);
  display:flex;align-items:center;justify-content:space-between;
  padding:0 24px;flex-shrink:0}
.tb h1{font-size:.95rem;font-weight:700;color:var(--t);letter-spacing:.8px}
.tbr{display:flex;align-items:center;gap:14px}
.live{display:flex;align-items:center;gap:5px;font-size:.7rem;color:var(--g);
  font-family:'Share Tech Mono',monospace}
.ld{width:6px;height:6px;border-radius:50%;background:var(--g);
  animation:bl 1.5s ease infinite}
@keyframes bl{0%,100%{opacity:1}50%{opacity:.2}}
.clk{font-family:'Share Tech Mono',monospace;font-size:.75rem;color:var(--m)}
.btn-an{padding:6px 14px;background:linear-gradient(135deg,#0062cc,#00d4ff);
  border:none;border-radius:7px;color:#fff;font-family:'Rajdhani',sans-serif;
  font-size:.8rem;font-weight:700;cursor:pointer;letter-spacing:.5px;transition:all .2s}
.btn-an:hover{transform:translateY(-1px);box-shadow:0 4px 14px rgba(0,212,255,.3)}
.cnt{flex:1;overflow-y:auto;padding:20px 24px}
.kpi-g{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:20px}
.kpi{background:var(--s);border:1px solid var(--b);border-radius:11px;
  padding:18px;position:relative;overflow:hidden;transition:transform .2s}
.kpi:hover{transform:translateY(-2px)}
.kpi::after{content:'';position:absolute;top:0;left:0;right:0;height:2px}
.kpi.r::after{background:linear-gradient(90deg,#ff4444,#ff888844)}
.kpi.y::after{background:linear-gradient(90deg,#ffaa00,#ffcc4444)}
.kpi.g::after{background:linear-gradient(90deg,#00ff88,#00cc6644)}
.kpi.b::after{background:linear-gradient(90deg,#00d4ff,#0088cc44)}
.kpi-lbl{font-size:.68rem;color:var(--m);font-weight:600;letter-spacing:.5px;margin-bottom:7px}
.kpi-v{font-size:2rem;font-weight:700;line-height:1}
.kpi.r .kpi-v{color:#ff4444}.kpi.y .kpi-v{color:#ffaa00}
.kpi.g .kpi-v{color:#00ff88}.kpi.b .kpi-v{color:#00d4ff}
.kpi-s{font-size:.68rem;color:var(--m);margin-top:5px;font-family:'Share Tech Mono',monospace}
.kpi-ico{position:absolute;right:14px;top:14px;font-size:1.4rem;opacity:.18}
.g2{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:14px}
.g3{display:grid;grid-template-columns:1.4fr 1fr;gap:14px;margin-bottom:14px}
.panel{background:var(--s);border:1px solid var(--b);border-radius:11px;padding:18px}
.ph{display:flex;justify-content:space-between;align-items:center;
  margin-bottom:14px;padding-bottom:10px;border-bottom:1px solid var(--b)}
.pt{font-size:.84rem;font-weight:700;color:var(--a);letter-spacing:.5px}
.pb{font-size:.62rem;font-family:'Share Tech Mono',monospace;
  padding:3px 7px;border-radius:10px}
.bl{background:#00ff8822;color:#00ff88;border:1px solid #00ff8844}
.bai{background:#aa66ff22;color:#aa66ff;border:1px solid #aa66ff44}
canvas{width:100%!important}
.tbtns{display:flex;flex-wrap:wrap;gap:7px;margin-bottom:12px}
.tbtn{padding:7px 13px;border:1px solid var(--b);border-radius:7px;
  background:var(--s2);color:var(--m);font-family:'Rajdhani',sans-serif;
  font-size:.8rem;font-weight:600;cursor:pointer;transition:all .2s}
.tbtn:hover{color:var(--t)}
.t-n:hover,.t-n.on{background:#00ff8811;color:#00ff88;border-color:#00ff8844}
.t-d:hover,.t-d.on{background:#ff444411;color:#ff4444;border-color:#ff444444}
.t-pr:hover,.t-pr.on{background:#4488ff11;color:#4488ff;border-color:#4488ff44}
.t-r:hover,.t-r.on{background:#ffaa0011;color:#ffaa00;border-color:#ffaa0044}
.t-u:hover,.t-u.on{background:#aa66ff11;color:#aa66ff;border-color:#aa66ff44}
.t-a:hover,.t-a.on{background:#00d4ff11;color:#00d4ff;border-color:#00d4ff44}
.rb{border-radius:9px;padding:14px;background:var(--s2);border:1px solid var(--b);
  min-height:90px;transition:border-color .3s;font-size:.83rem}
.rb.rn{border-color:#00ff8855}
.rb.rc{border-color:#ff444455;animation:pr 1.5s infinite}
.rb.ra{border-color:#ffaa0055}
@keyframes pr{0%,100%{box-shadow:0 0 0 0 rgba(255,68,68,.15)}
  50%{box-shadow:0 0 0 5px rgba(255,68,68,0)}}
.al-list{max-height:300px;overflow-y:auto}
.al-item{display:flex;gap:10px;padding:9px;border-radius:7px;
  background:var(--s2);border:1px solid var(--b);margin-bottom:7px;transition:background .2s}
.al-item:hover{background:#152030}
.al-sev{width:3px;border-radius:2px;flex-shrink:0}
.al-body{flex:1;min-width:0}
.al-title{font-size:.8rem;font-weight:700;color:var(--t)}
.al-desc{font-size:.7rem;color:var(--m);margin-top:2px;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.al-meta{font-size:.63rem;color:var(--m);margin-top:3px;
  font-family:'Share Tech Mono',monospace;display:flex;gap:8px}
.cb{padding:2px 6px;border-radius:7px;font-size:.63rem;
  font-family:'Share Tech Mono',monospace;font-weight:700}
.sC{background:#ff4444}.sA{background:#ffaa00}.sN{background:#00ff88}.sI{background:#00aaff}
.cC{background:#ff444422;color:#ff4444;border:1px solid #ff444433}
.cA{background:#ffaa0022;color:#ffaa00;border:1px solid #ffaa0033}
.cN{background:#00ff8822;color:#00ff88;border:1px solid #00ff8833}
.ia-box{background:linear-gradient(135deg,rgba(170,102,255,.05),rgba(0,212,255,.02));
  border:1px solid rgba(170,102,255,.18);border-radius:9px;
  padding:14px;font-size:.8rem;line-height:1.6}
.ia-th{display:flex;align-items:center;gap:7px;color:var(--p);
  font-size:.75rem;font-family:'Share Tech Mono',monospace}
.ia-dots span{display:inline-block;width:5px;height:5px;border-radius:50%;
  background:var(--p);margin:0 2px;animation:db .8s ease infinite}
.ia-dots span:nth-child(2){animation-delay:.15s}
.ia-dots span:nth-child(3){animation-delay:.3s}
@keyframes db{0%,100%{transform:translateY(0)}50%{transform:translateY(-4px)}}
.ia-step{display:flex;gap:9px;margin-bottom:7px;padding:8px;
  border-radius:7px;background:rgba(0,0,0,.18)}
.ia-num{width:20px;height:20px;border-radius:50%;background:var(--p);
  color:#fff;display:flex;align-items:center;justify-content:center;
  font-size:.68rem;font-weight:700;flex-shrink:0}
.ia-txt{font-size:.78rem}
#log{background:#020a12;border:1px solid #0d2035;border-radius:7px;
  padding:10px;font-family:'Share Tech Mono',monospace;font-size:.7rem;
  height:130px;overflow-y:auto;color:#00aa44;line-height:1.6}
.tmap{background:#020a12;border-radius:7px;height:140px;position:relative;overflow:hidden}
.mdot{position:absolute;width:7px;height:7px;border-radius:50%;
  animation:mp 2s ease infinite}
@keyframes mp{0%,100%{transform:scale(1);opacity:.8}50%{transform:scale(2.5);opacity:.15}}
::-webkit-scrollbar{width:4px}
::-webkit-scrollbar-track{background:var(--s)}
::-webkit-scrollbar-thumb{background:#1e3a5f;border-radius:2px}
</style></head><body>

<aside class="sb">
  <div class="sb-logo">
    <div class="sb-icon">🛡️</div>
    <div><h2>NEMESIS</h2><p>CYBER DEFENSE v2.0</p></div>
  </div>
  <nav class="nav">
    <div class="ns">PRINCIPAL</div>
    <div class="ni on" id="ni-dashboard" onclick="pg('dashboard',this)">
      <span class="ic">📊</span>Dashboard</div>
    <div class="ni" id="ni-analizador" onclick="pg('analizador',this)">
      <span class="ic">🔍</span>Analizador</div>
    <div class="ni" id="ni-alertas" onclick="pg('alertas',this)">
      <span class="ic">🚨</span>Alertas
      <span id="badge" style="margin-left:auto;background:#ff444422;color:#ff4444;
        border-radius:8px;padding:1px 6px;font-size:.62rem;font-family:'Share Tech Mono',monospace">0</span>
    </div>
    <div class="ns" style="margin-top:6px">ANÁLISIS</div>
    <div class="ni" id="ni-modelos" onclick="pg('modelos',this)">
      <span class="ic">🧠</span>Modelos IA</div>
    <div class="ni" id="ni-recomendaciones" onclick="pg('recomendaciones',this)">
      <span class="ic">✨</span>Recomendaciones</div>
    <div class="ns" style="margin-top:6px">SISTEMA</div>
    <div class="ni" id="ni-experimentos" onclick="pg('experimentos',this)">
      <span class="ic">🔬</span>Experimentos</div>
  </nav>
  <div class="up">
    <div class="uc">
      <div class="av">{{INICIAL}}</div>
      <div><div class="un">{{NOMBRE}}</div><div class="ur">{{ROL}}</div></div>
    </div>
    <button class="btn-lo" onclick="logout()">⟵ CERRAR SESIÓN</button>
  </div>
</aside>

<main class="main">
  <div class="tb">
    <h1 id="ptitle">PANEL DE CONTROL</h1>
    <div class="tbr">
      <div class="live"><div class="ld"></div>Sistema Activo</div>
      <div class="clk" id="clk">--:--:--</div>
      <button class="btn-an" onclick="analizar('aleatorio')">⚡ Analizar</button>
    </div>
  </div>
  <div class="cnt" id="cnt"></div>
</main>

<script>
// ── Estado global ──────────────────────────────────────────────────────────
const C={criticas:0,advertencias:0,normales:0,total:0};
let alertas=[], monitoreo=false, mTimer=null, pg_act='dashboard';
const TIPOS=['normal','normal','normal','dos','probe','r2l','u2r','normal','dos'];
let tIdx=0;
const COL={NORMAL:'#00ff88',DoS:'#ff4444',Probe:'#4488ff',R2L:'#ffaa00',U2R:'#aa66ff'};
const TITULOS={dashboard:'PANEL DE CONTROL',analizador:'ANALIZADOR DE TRÁFICO',
  alertas:'CENTRO DE ALERTAS',modelos:'MODELOS DEEP LEARNING',
  recomendaciones:'RECOMENDACIONES IA',experimentos:'RESULTADOS – CAP. 4'};

setInterval(()=>document.getElementById('clk').textContent=
  new Date().toLocaleTimeString('es-EC'),1000);

// ── Navegación ─────────────────────────────────────────────────────────────
function pg(p,el){
  pg_act=p;
  document.getElementById('ptitle').textContent=TITULOS[p]||p;
  document.querySelectorAll('.ni').forEach(n=>n.classList.remove('on'));
  if(el)el.classList.add('on');
  render(p);
}

function render(p){
  const c=document.getElementById('cnt');
  if(p==='dashboard'){c.innerHTML=tDash();initC();}
  else if(p==='analizador')c.innerHTML=tAnaliz();
  else if(p==='alertas')c.innerHTML=tAlertas();
  else if(p==='modelos'){c.innerHTML=tModelos();loadMetrics();}
  else if(p==='recomendaciones')c.innerHTML=tRec();
  else if(p==='experimentos'){c.innerHTML=tExp();loadExp();}
}

// ── Templates ──────────────────────────────────────────────────────────────
function tDash(){return`
<div class="kpi-g">
  <div class="kpi r"><div class="kpi-ico">🔴</div>
    <div class="kpi-lbl">ALERTAS CRÍTICAS</div>
    <div class="kpi-v" id="kc">${C.criticas}</div>
    <div class="kpi-s">Atención inmediata</div></div>
  <div class="kpi y"><div class="kpi-ico">🟡</div>
    <div class="kpi-lbl">ADVERTENCIAS</div>
    <div class="kpi-v" id="ka">${C.advertencias}</div>
    <div class="kpi-s">Revisar &lt; 30 min</div></div>
  <div class="kpi g"><div class="kpi-ico">✅</div>
    <div class="kpi-lbl">TRÁFICO NORMAL</div>
    <div class="kpi-v" id="kn">${C.normales}</div>
    <div class="kpi-s">Verificado</div></div>
  <div class="kpi b"><div class="kpi-ico">📊</div>
    <div class="kpi-lbl">TOTAL ANALIZADOS</div>
    <div class="kpi-v" id="kt">${C.total}</div>
    <div class="kpi-s">Eventos procesados</div></div>
</div>
<div class="g2">
  <div class="panel">
    <div class="ph"><span class="pt">📈 DETECCIONES EN TIEMPO REAL</span>
      <span class="pb bl">● EN VIVO</span></div>
    <canvas id="cLine" height="150"></canvas>
  </div>
  <div class="panel">
    <div class="ph"><span class="pt">🎯 DISTRIBUCIÓN DE ATAQUES</span>
      <span class="pb bl">● EN VIVO</span></div>
    <canvas id="cDonut" height="150"></canvas>
  </div>
</div>
<div class="g3">
  <div class="panel">
    <div class="ph"><span class="pt">🚨 ÚLTIMAS ALERTAS</span>
      <span class="pb bl">● TIEMPO REAL</span></div>
    <div class="al-list" id="dash-al">
      <div style="color:var(--m);font-size:.8rem;padding:16px;text-align:center">
        Usa <b style="color:var(--a)">⚡ Analizar</b> para comenzar</div>
    </div>
  </div>
  <div class="panel">
    <div class="ph"><span class="pt">🗺️ MAPA DE AMENAZAS</span></div>
    <div class="tmap" id="tmap">
      <svg width="100%" height="100%" viewBox="0 0 300 140" style="opacity:.2">
        <text x="150" y="75" text-anchor="middle" fill="#00d4ff" font-size="10"
          font-family="Share Tech Mono">MONITOREO ACTIVO</text></svg>
    </div>
    <div style="margin-top:10px"><div id="log">[NEMESIS] Sistema listo ✓</div></div>
  </div>
</div>`;}

function tAnaliz(){return`
<div class="panel" style="margin-bottom:14px">
  <div class="ph"><span class="pt">🔍 ANALIZADOR DE TRÁFICO</span>
    <span class="pb bl">● MLP + RNN/LSTM</span></div>
  <div class="tbtns">
    <button class="tbtn t-n" onclick="analizar('normal')">✅ Normal</button>
    <button class="tbtn t-d" onclick="analizar('dos')">⚡ Simular DoS</button>
    <button class="tbtn t-pr" onclick="analizar('probe')">🔭 Simular Probe</button>
    <button class="tbtn t-r" onclick="analizar('r2l')">🔑 Simular R2L</button>
    <button class="tbtn t-u" onclick="analizar('u2r')">☠️ Simular U2R</button>
    <button class="tbtn t-a" id="btn-auto" onclick="togAuto()">▶ Auto</button>
  </div>
  <div class="rb" id="rb">
    <span style="color:var(--m)">← Selecciona un tipo de tráfico para analizar</span>
  </div>
</div>
<div class="g2">
  <div class="panel">
    <div class="ph"><span class="pt">✨ RECOMENDACIONES IA</span>
      <span class="pb bai">🤖 IA</span></div>
    <div id="ia-p">
      <div style="color:var(--m);font-size:.8rem;text-align:center;padding:16px">
        Analiza un evento para ver las recomendaciones</div>
    </div>
  </div>
  <div class="panel">
    <div class="ph"><span class="pt">📋 LOG DE EVENTOS</span></div>
    <div id="log" style="background:#020a12;border:1px solid #0d2035;border-radius:7px;
      padding:10px;font-family:'Share Tech Mono',monospace;font-size:.7rem;
      height:200px;overflow-y:auto;color:#00aa44;line-height:1.6">
      [NEMESIS] Analizador listo...</div>
  </div>
</div>`;}

function tAlertas(){
  const html=alertas.length===0
    ?'<div style="color:var(--m);text-align:center;padding:40px;font-size:.85rem">Sin alertas registradas</div>'
    :alertas.map((a,i)=>alHTML(a,i)).join('');
  return`<div class="panel">
    <div class="ph"><span class="pt">🚨 CENTRO DE ALERTAS PREDICTIVAS</span>
      <span class="pb bl">Total: ${alertas.length}</span></div>
    <div class="tbtns">
      <button class="tbtn" onclick="filtrar('todas')">Todas</button>
      <button class="tbtn t-d" onclick="filtrar('CRÍTICO')">Críticas</button>
      <button class="tbtn t-r" onclick="filtrar('ADVERTENCIA')">Advertencias</button>
    </div>
    <div id="lista-al">${html}</div>
  </div>`;}

function tModelos(){return`
<div class="kpi-g">
  <div class="kpi b"><div class="kpi-ico">🧠</div>
    <div class="kpi-lbl">MLP RECALL</div>
    <div class="kpi-v" id="m-r">—</div><div class="kpi-s">Métrica prioritaria</div></div>
  <div class="kpi g"><div class="kpi-ico">🎯</div>
    <div class="kpi-lbl">PRECISIÓN</div>
    <div class="kpi-v" id="m-p">—</div><div class="kpi-s">Calidad de alertas</div></div>
  <div class="kpi b"><div class="kpi-ico">⚖️</div>
    <div class="kpi-lbl">F1-SCORE</div>
    <div class="kpi-v" id="m-f">—</div><div class="kpi-s">Balance P/R</div></div>
  <div class="kpi g"><div class="kpi-ico">✅</div>
    <div class="kpi-lbl">ACCURACY</div>
    <div class="kpi-v" id="m-a">—</div><div class="kpi-s">Exactitud global</div></div>
</div>
<div class="g2">
  <div class="panel">
    <div class="ph"><span class="pt">🏗️ ARQUITECTURA MLP</span></div>
    ${arcMLP()}
  </div>
  <div class="panel">
    <div class="ph"><span class="pt">🔄 ARQUITECTURA RNN/LSTM</span></div>
    ${arcRNN()}
  </div>
</div>`;}

function tRec(){return`
<div class="panel">
  <div class="ph"><span class="pt">✨ PLANES DE RESPUESTA CON IA</span>
    <span class="pb bai">🤖 Claude AI</span></div>
  <p style="font-size:.82rem;color:var(--m);margin-bottom:14px">
    Selecciona un tipo de ataque y la IA genera un plan de respuesta detallado basado en NIST SP 800-61r2.</p>
  <div class="tbtns">
    <button class="tbtn t-d" onclick="genRec('DoS')">⚡ Plan Anti-DoS</button>
    <button class="tbtn t-pr" onclick="genRec('Probe')">🔭 Plan Anti-Probe</button>
    <button class="tbtn t-r" onclick="genRec('R2L')">🔑 Plan Anti-R2L</button>
    <button class="tbtn t-u" onclick="genRec('U2R')">☠️ Plan Anti-U2R</button>
  </div>
  <div id="rec-p" style="margin-top:14px">
    <div style="color:var(--m);font-size:.82rem;text-align:center;padding:20px">
      Selecciona un tipo de ataque para generar el plan</div>
  </div>
</div>`;}

function tExp(){return`
<div class="panel" style="margin-bottom:14px">
  <div class="ph"><span class="pt">🔬 RESULTADOS EXPERIMENTALES – CAPÍTULO 4</span></div>
  <p style="font-size:.8rem;color:var(--m);margin-bottom:14px">
    Comparación MLP/RNN (Deep Learning) vs. Random Forest, SVM, KNN (Métodos Tradicionales) · Dataset NSL-KDD</p>
  <div id="tbl-exp" style="overflow-x:auto"></div>
</div>
<div class="g2">
  <div class="panel">
    <div class="ph"><span class="pt">📊 RECALL POR MODELO</span></div>
    <canvas id="cRecall" height="220"></canvas>
  </div>
  <div class="panel">
    <div class="ph"><span class="pt">⏱️ TIEMPO DE ENTRENAMIENTO</span></div>
    <canvas id="cTiempo" height="220"></canvas>
  </div>
</div>`;}

// ── Análisis ───────────────────────────────────────────────────────────────
async function analizar(tipo){
  const rb=document.getElementById('rb');
  if(rb){rb.className='rb';rb.innerHTML='<span style="color:var(--m)">⏳ Analizando...</span>'}
  try{
    const r=await fetch('/api/analizar/'+tipo,{method:'POST'});
    const d=await r.json();
    if(d.error){if(rb)rb.innerHTML='❌ '+d.error;return}
    updCnt(d);if(d.alerta_generada)addAlerta(d);addLog(d);addDot(d);
    if(rb)mostrarRes(rb,d);updDashAl();updCharts(d);
    if(d.clase!=='NORMAL'){const p=document.getElementById('ia-p');if(p)showIA(p,d);}
  }catch(e){if(rb)rb.innerHTML='❌ Error: '+e.message}
}

function mostrarRes(rb,d){
  const ico={NORMAL:'✅',CRÍTICO:'🔴',ADVERTENCIA:'🟡',INFORMACIÓN:'🔵'};
  const css={CRÍTICO:'rc',ADVERTENCIA:'ra',NORMAL:'rn',INFORMACIÓN:'rn'};
  rb.className='rb '+(css[d.severidad]||'');
  const probs=Object.entries(d.probabilidades||{}).sort((a,b)=>b[1]-a[1])
    .map(([k,v])=>{const c=COL[k]||'#888',p=Math.round(v);
      return`<div style="margin-bottom:3px">
        <div style="display:flex;justify-content:space-between;font-size:.7rem;margin-bottom:2px">
          <span style="color:${c}">${k}</span><span style="color:var(--m)">${p}%</span></div>
        <div style="background:#0a1825;border-radius:3px;height:4px">
          <div style="width:${p}%;height:4px;border-radius:3px;background:${c};transition:width .5s"></div>
        </div></div>`}).join('');
  const feats=(d.features_influyentes||[]).map(f=>
    `<div style="display:flex;gap:7px;padding:5px;border-radius:5px;
      background:rgba(0,0,0,.2);margin-bottom:3px">
      <span style="color:var(--y);font-size:.78rem">⚠</span>
      <div style="font-size:.75rem"><b style="color:var(--t)">${f.feature}</b>:
        <span style="color:#ff8844">${f.valor}</span>
        <span style="color:var(--m)">(normal:${f.normal})</span></div>
    </div>`).join('');
  rb.innerHTML=`
    <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:12px">
      <div><span style="font-size:1.3rem">${ico[d.severidad]||'🔵'}</span>
        <span style="font-size:1.05rem;font-weight:700;margin-left:7px">${d.clase}</span>
        <span class="cb c${d.severidad[0]}" style="margin-left:7px;padding:3px 9px;
          border-radius:10px;font-size:.68rem">${d.severidad}</span></div>
      <div style="text-align:right">
        <div style="font-size:1.5rem;font-weight:700;color:var(--a)">${d.confianza}%</div>
        <div style="font-size:.62rem;color:var(--m);font-family:'Share Tech Mono',monospace">CONFIANZA</div>
      </div>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:10px">
      <div>${probs}</div>
      <div>${feats||'<div style="color:var(--m);font-size:.75rem;text-align:center;padding:8px">Sin anomalías</div>'}
        <div style="margin-top:7px;font-size:.65rem;color:var(--m);font-family:\'Share Tech Mono\',monospace">
          MLP: ${d.mlp?.clase} (${d.mlp?.confianza}%)<br>
          RNN: ${d.rnn?.clase||'n/a'} (${d.rnn?.confianza||0}%)</div>
      </div>
    </div>
    ${d.alerta?`<div style="padding:9px;background:rgba(255,68,68,.05);
      border:1px solid #ff444422;border-radius:7px;font-size:.75rem">
      <b style="color:#ff4444">🚨</b> ${d.alerta.descripcion}<br>
      <span style="color:var(--m)">→ ${(d.alerta.acciones_recomendadas||[]).slice(0,2).join(' · ')}</span>
    </div>`:''}`;
}

// ── IA Recomendaciones ─────────────────────────────────────────────────────
async function showIA(panel,d){
  panel.innerHTML=`<div class="ia-box"><div class="ia-th">🤖 IA analizando...
    <div class="ia-dots"><span></span><span></span><span></span></div></div></div>`;
  const r=await fetch('/api/ia/recomendaciones',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({clase:d.clase,severidad:d.severidad,
      confianza:d.confianza,features:d.features_influyentes||[]})});
  const rec=await r.json();
  panel.innerHTML=renderRec(d.clase,rec);
}

async function genRec(tipo){
  const p=document.getElementById('rec-p');
  p.innerHTML=`<div class="ia-box"><div class="ia-th">🤖 Generando plan para ${tipo}...
    <div class="ia-dots"><span></span><span></span><span></span></div></div></div>`;
  const r=await fetch('/api/ia/recomendaciones',{method:'POST',
    headers:{'Content-Type':'application/json'},
    body:JSON.stringify({clase:tipo,severidad:'CRÍTICO',confianza:95,features:[]})});
  const rec=await r.json();
  p.innerHTML=renderRec(tipo,rec);
}

function renderRec(clase,rec){
  return`<div class="ia-box">
    <div style="display:flex;align-items:center;gap:7px;margin-bottom:12px">
      <span>🤖</span>
      <b style="color:var(--p);font-size:.85rem">PLAN DE RESPUESTA – ${clase}</b>
      <span style="margin-left:auto;font-family:'Share Tech Mono',monospace;
        font-size:.62rem;color:var(--m)">${rec.referencia_nist||''}</span>
    </div>
    ${rec.pasos.map((p,i)=>`<div class="ia-step">
      <div class="ia-num">${i+1}</div>
      <div class="ia-txt"><b style="color:var(--t)">${p.titulo}</b><br>
        <span style="color:var(--m);font-size:.75rem">${p.detalle}</span></div>
    </div>`).join('')}
    <div style="margin-top:9px;padding:7px;border-radius:6px;
      background:rgba(0,0,0,.25);font-size:.72rem;color:var(--m)">
      ⏱️ <b style="color:var(--a)">${rec.tiempo_respuesta}</b> &nbsp;·&nbsp;
      Prioridad: <b style="color:${rec.color_prioridad}">${rec.prioridad}</b>
    </div>
  </div>`;}

// ── Gráficas Canvas ────────────────────────────────────────────────────────
let dLine={DoS:[],Probe:[],R2L:[],U2R:[],NORMAL:[]};
let dDon={DoS:0,Probe:0,R2L:0,U2R:0,NORMAL:0};
const MAX=20;

function initC(){setTimeout(()=>{drawLine();drawDon();},100)}

function updCharts(d){
  if(dLine[d.clase]!==undefined){
    dLine[d.clase].push(d.confianza);
    if(dLine[d.clase].length>MAX)dLine[d.clase].shift();
  }
  dDon[d.clase]=(dDon[d.clase]||0)+1;
  if(pg_act==='dashboard'){drawLine();drawDon();}
}

function drawLine(){
  const cv=document.getElementById('cLine');if(!cv)return;
  const ctx=cv.getContext('2d');
  cv.width=cv.offsetWidth||400;cv.height=150;
  const W=cv.width,H=cv.height;
  ctx.fillStyle='#111827';ctx.fillRect(0,0,W,H);
  ctx.strokeStyle='#1e3a5f';ctx.lineWidth=1;
  for(let y=H*.1;y<H;y+=H/5){ctx.beginPath();ctx.moveTo(0,y);ctx.lineTo(W,y);ctx.stroke();}
  Object.entries(dLine).forEach(([k,v])=>{
    if(v.length<2)return;
    ctx.beginPath();ctx.strokeStyle=COL[k]||'#888';ctx.lineWidth=2;
    v.forEach((val,i)=>{
      const x=(i/(MAX-1))*W,y=H-(val/100)*(H*.82)-H*.06;
      i===0?ctx.moveTo(x,y):ctx.lineTo(x,y);
    });ctx.stroke();
    if(v.length>0){
      const x=((v.length-1)/(MAX-1))*W,y=H-(v[v.length-1]/100)*(H*.82)-H*.06;
      ctx.beginPath();ctx.arc(x,y,3,0,Math.PI*2);
      ctx.fillStyle=COL[k];ctx.fill();
    }
  });
  let lx=6;
  Object.entries(COL).forEach(([k,c])=>{
    ctx.fillStyle=c;ctx.fillRect(lx,H-12,8,3);
    ctx.fillStyle='#7a9ab5';ctx.font='8px Share Tech Mono,monospace';
    ctx.fillText(k,lx+11,H-9);lx+=ctx.measureText(k).width+22;
  });
}

function drawDon(){
  const cv=document.getElementById('cDonut');if(!cv)return;
  const ctx=cv.getContext('2d');
  cv.width=cv.offsetWidth||300;cv.height=150;
  const W=cv.width,H=cv.height;
  ctx.fillStyle='#111827';ctx.fillRect(0,0,W,H);
  const tot=Object.values(dDon).reduce((a,b)=>a+b,0);
  if(!tot){
    ctx.fillStyle='#1e3a5f';ctx.font='11px Rajdhani,sans-serif';
    ctx.textAlign='center';ctx.fillText('Sin datos',W*.4,H/2);return;
  }
  const cx=W*.4,cy=H/2,r=H*.38,ri=H*.2;
  let ang=-Math.PI/2;
  Object.entries(dDon).forEach(([k,v])=>{
    if(!v)return;const s=(v/tot)*Math.PI*2;
    ctx.beginPath();ctx.moveTo(cx,cy);ctx.arc(cx,cy,r,ang,ang+s);
    ctx.closePath();ctx.fillStyle=COL[k]||'#888';ctx.fill();
    ctx.strokeStyle='#111827';ctx.lineWidth=2;ctx.stroke();ang+=s;
  });
  ctx.beginPath();ctx.arc(cx,cy,ri,0,Math.PI*2);
  ctx.fillStyle='#111827';ctx.fill();
  ctx.fillStyle='#00d4ff';ctx.font='bold 15px Rajdhani,sans-serif';
  ctx.textAlign='center';ctx.fillText(tot,cx,cy+2);
  ctx.fillStyle='#4a6a8a';ctx.font='7px Share Tech Mono,monospace';
  ctx.fillText('TOTAL',cx,cy+12);
  let ly=12;ctx.textAlign='left';
  Object.entries(dDon).forEach(([k,v])=>{
    if(!v)return;
    ctx.fillStyle=COL[k];ctx.fillRect(cx+r+10,ly,8,8);
    ctx.fillStyle='#c8d8e8';ctx.font='9px Rajdhani,sans-serif';
    ctx.fillText(k+' ('+v+')',cx+r+22,ly+7);ly+=16;
  });
}

// ── Alertas ────────────────────────────────────────────────────────────────
function alHTML(a,i){
  const ico={CRÍTICO:'🔴',ADVERTENCIA:'🟡',INFORMACIÓN:'🔵',NORMAL:'✅'};
  const ts=a.timestamp?new Date(a.timestamp).toLocaleTimeString('es-EC'):'';
  const sc='s'+(a.severidad==='CRÍTICO'?'C':a.severidad==='ADVERTENCIA'?'A':
    a.severidad==='NORMAL'?'N':'I');
  const cc='c'+(a.severidad==='CRÍTICO'?'C':a.severidad==='ADVERTENCIA'?'A':'N');
  return`<div class="al-item" id="al-${i}">
    <div class="al-sev ${sc}"></div>
    <div class="al-body">
      <div class="al-title">${ico[a.severidad]||'🔵'} ${a.clase} – ${a.severidad}</div>
      <div class="al-desc">${a.alerta?.descripcion||'Amenaza detectada'}</div>
      <div class="al-meta"><span>${ts}</span>
        <span class="cb ${cc}">${a.confianza}%</span>
        <span style="cursor:pointer;color:#ff8888" onclick="marcarFP(${i})">FP ×</span>
      </div>
    </div>
  </div>`;}

function addAlerta(d){
  alertas.unshift(d);if(alertas.length>50)alertas.pop();
  document.getElementById('badge').textContent=alertas.length;
  updDashAl();
}

function updDashAl(){
  const el=document.getElementById('dash-al');if(!el)return;
  el.innerHTML=alertas.length===0
    ?'<div style="color:var(--m);text-align:center;padding:16px;font-size:.8rem">Sin alertas</div>'
    :alertas.slice(0,5).map((a,i)=>alHTML(a,i)).join('');
}

function filtrar(niv){
  const el=document.getElementById('lista-al');if(!el)return;
  const f=niv==='todas'?alertas:alertas.filter(a=>a.severidad===niv);
  el.innerHTML=f.length===0
    ?'<div style="color:var(--m);text-align:center;padding:30px">Sin alertas de ese nivel</div>'
    :f.map((a,i)=>alHTML(a,i)).join('');
}

function marcarFP(i){
  const el=document.getElementById('al-'+i);
  if(el){el.style.opacity='.4';el.querySelector('.al-title').textContent+=' [FP ✓]'}
}

// ── Contadores y log ───────────────────────────────────────────────────────
function updCnt(d){
  C.total++;
  if(d.severidad==='CRÍTICO')C.criticas++;
  if(d.severidad==='ADVERTENCIA')C.advertencias++;
  if(d.clase==='NORMAL')C.normales++;
  const ids=['kc','ka','kn','kt'],vals=[C.criticas,C.advertencias,C.normales,C.total];
  ids.forEach((id,i)=>{const el=document.getElementById(id);if(el)el.textContent=vals[i]});
}

function addLog(d){
  const log=document.getElementById('log');if(!log)return;
  const ts=new Date().toLocaleTimeString('es-EC');
  const col={NORMAL:'#00ff88',CRÍTICO:'#ff4444',ADVERTENCIA:'#ffaa00',INFORMACIÓN:'#00aaff'}[d.severidad]||'#7aff7a';
  log.innerHTML+=`\n<span style="color:#2a4a6a">[${ts}]</span> <span style="color:${col}">${d.severidad.padEnd(12)}</span> ${d.clase} ${d.confianza}%`;
  log.scrollTop=log.scrollHeight;
}

function addDot(d){
  const m=document.getElementById('tmap');if(!m||d.clase==='NORMAL')return;
  const dot=document.createElement('div');dot.className='mdot';
  dot.style.left=Math.random()*88+'%';dot.style.top=Math.random()*78+'%';
  dot.style.background={DoS:'#ff4444',Probe:'#4488ff',R2L:'#ffaa00',U2R:'#aa66ff'}[d.clase]||'#888';
  dot.style.animationDuration=(1+Math.random()*2)+'s';
  m.appendChild(dot);setTimeout(()=>dot.remove(),4000);
}

// ── Auto monitoreo ─────────────────────────────────────────────────────────
function togAuto(){
  const btn=document.getElementById('btn-auto');
  if(monitoreo){clearInterval(mTimer);monitoreo=false;
    if(btn){btn.textContent='▶ Auto';btn.classList.remove('on')}
  }else{monitoreo=true;
    if(btn){btn.textContent='⏹ Detener';btn.classList.add('on')}
    mTimer=setInterval(()=>{analizar(TIPOS[tIdx%TIPOS.length]);tIdx++;},2500);
  }
}

// ── Modelos ────────────────────────────────────────────────────────────────
async function loadMetrics(){
  try{const r=await fetch('/api/metricas/Nemesis_MLP');const d=await r.json();
    if(d.recall){
      document.getElementById('m-r').textContent=(d.recall*100).toFixed(1)+'%';
      document.getElementById('m-p').textContent=(d.precision*100).toFixed(1)+'%';
      document.getElementById('m-f').textContent=(d.f1_score*100).toFixed(1)+'%';
      document.getElementById('m-a').textContent=((d.reporte?.accuracy||0)*100).toFixed(1)+'%';
    }
  }catch{}
}

function arcMLP(){
  const L=[
    {n:'Entrada',d:'46 features NSL-KDD',c:'#1e3a5f'},
    {n:'Densa 1',d:'256 n · ReLU · BatchNorm · Dropout 30%',c:'#0062cc'},
    {n:'Densa 2',d:'128 n · ReLU · BatchNorm · Dropout 30%',c:'#0076dd'},
    {n:'Densa 3',d:'64 n · ReLU · BatchNorm · Dropout 30%',c:'#008aee'},
    {n:'Salida',d:'5 clases · Softmax',c:'#00d4ff'},
  ];
  return L.map(l=>`<div style="display:flex;align-items:center;gap:9px;margin-bottom:7px">
    <div style="width:90px;padding:6px;border-radius:5px;background:${l.c}22;
      border:1px solid ${l.c}44;text-align:center;font-size:.68rem;
      font-weight:700;color:${l.c};flex-shrink:0">${l.n}</div>
    <div style="font-size:.7rem;color:var(--m);font-family:'Share Tech Mono',monospace">${l.d}</div>
  </div>`).join('<div style="width:2px;height:7px;background:var(--b);margin-left:44px"></div>');
}

function arcRNN(){
  const L=[
    {n:'Entrada',d:'Ventana 10×46 features',c:'#1e3a5f'},
    {n:'LSTM 1',d:'128 u · return_sequences · Dropout',c:'#6622aa'},
    {n:'LSTM 2',d:'64 u · Dropout 30%',c:'#7733bb'},
    {n:'Densa',d:'64 neuronas · ReLU',c:'#8844cc'},
    {n:'Salida',d:'5 clases · Softmax',c:'#aa66ff'},
  ];
  return L.map(l=>`<div style="display:flex;align-items:center;gap:9px;margin-bottom:7px">
    <div style="width:90px;padding:6px;border-radius:5px;background:${l.c}22;
      border:1px solid ${l.c}44;text-align:center;font-size:.68rem;
      font-weight:700;color:${l.c};flex-shrink:0">${l.n}</div>
    <div style="font-size:.7rem;color:var(--m);font-family:'Share Tech Mono',monospace">${l.d}</div>
  </div>`).join('<div style="width:2px;height:7px;background:var(--b);margin-left:44px"></div>');
}

// ── Experimentos ───────────────────────────────────────────────────────────
async function loadExp(){
  try{
    const r=await fetch('/api/experimentos');const d=await r.json();
    if(!d.modelos)return;
    const mods=Object.entries(d.modelos);
    const tbl=document.getElementById('tbl-exp');
    if(tbl){
      tbl.innerHTML=`<table style="width:100%;border-collapse:collapse;font-size:.8rem">
        <thead><tr>${['Modelo','Recall ↑','Precisión','F1','Acc','T.Train'].map(h=>
          `<th style="padding:7px 11px;text-align:left;border-bottom:1px solid var(--b);
            color:var(--a);font-size:.68rem;letter-spacing:.5px">${h}</th>`).join('')}</tr></thead>
        <tbody>${mods.map(([n,m],i)=>{const best=i===0;return`
          <tr style="border-bottom:1px solid var(--b);${best?'background:rgba(0,212,255,.04)':''}">
            <td style="padding:7px 11px;font-weight:${best?700:400};
              color:${best?'var(--a)':'var(--t)'}">${n}${best?' ★':''}</td>
            <td style="padding:7px 11px;color:${best?'var(--g)':'var(--t)'};font-weight:700">
              ${(m.recall*100).toFixed(2)}%</td>
            <td style="padding:7px 11px">${(m.precision*100).toFixed(2)}%</td>
            <td style="padding:7px 11px">${(m.f1_score*100).toFixed(2)}%</td>
            <td style="padding:7px 11px">${(m.accuracy*100).toFixed(2)}%</td>
            <td style="padding:7px 11px;font-family:'Share Tech Mono',monospace;
              color:var(--m)">${m.tiempo_train_s}s</td>
          </tr>`}).join('')}</tbody></table>`;
    }
    // Gráfica Recall
    setTimeout(()=>{
      const cv=document.getElementById('cRecall');if(!cv)return;
      const ctx=cv.getContext('2d');
      cv.width=cv.offsetWidth||380;cv.height=220;
      const W=cv.width,H=cv.height;
      ctx.fillStyle='#111827';ctx.fillRect(0,0,W,H);
      const cols=['#00d4ff','#aa66ff','#00ff88','#ff8800','#ff4444','#ffcc00'];
      const bw=28,gap=14,sx=36;
      mods.forEach(([n,m],i)=>{
        const x=sx+i*(bw+gap),h=(m.recall)*(H-55);
        const c=cols[i%cols.length];
        ctx.fillStyle=c+'44';ctx.fillRect(x,H-40-h,bw,h);
        ctx.fillStyle=c;ctx.fillRect(x,H-40-3,bw,3);
        ctx.fillStyle='#c8d8e8';ctx.font='8px Share Tech Mono,monospace';
        ctx.textAlign='center';
        ctx.fillText((m.recall*100).toFixed(1)+'%',x+bw/2,H-40-h-4);
        ctx.save();ctx.translate(x+bw/2,H-25);ctx.rotate(-Math.PI/4);
        ctx.fillText(n.split(' ')[0],0,0);ctx.restore();
      });
      const y85=H-40-(0.85)*(H-55);
      ctx.strokeStyle='#ffaa0066';ctx.setLineDash([4,4]);
      ctx.beginPath();ctx.moveTo(sx,y85);ctx.lineTo(W-10,y85);ctx.stroke();
      ctx.fillStyle='#ffaa00';ctx.font='8px Share Tech Mono,monospace';
      ctx.textAlign='left';ctx.fillText('85%',W-26,y85-3);

      // Tiempo
      const cv2=document.getElementById('cTiempo');if(!cv2)return;
      const ctx2=cv2.getContext('2d');
      cv2.width=cv2.offsetWidth||380;cv2.height=220;
      ctx2.fillStyle='#111827';ctx2.fillRect(0,0,cv2.width,cv2.height);
      const maxT=Math.max(...mods.map(([,m])=>m.tiempo_train_s));
      mods.forEach(([n,m],i)=>{
        const x=sx+i*(bw+gap),h=(m.tiempo_train_s/maxT)*(H-55);
        const c=cols[i%cols.length];
        ctx2.fillStyle=c+'44';ctx2.fillRect(x,H-40-h,bw,h);
        ctx2.fillStyle=c;ctx2.fillRect(x,H-40-3,bw,3);
        ctx2.fillStyle='#c8d8e8';ctx2.font='8px Share Tech Mono,monospace';
        ctx2.textAlign='center';
        ctx2.fillText(m.tiempo_train_s+'s',x+bw/2,H-40-h-4);
        ctx2.save();ctx2.translate(x+bw/2,H-25);ctx2.rotate(-Math.PI/4);
        ctx2.fillText(n.split(' ')[0],0,0);ctx2.restore();
      });
    },150);
  }catch(e){console.error(e)}
}

// ── Logout ─────────────────────────────────────────────────────────────────
async function logout(){
  await fetch('/api/auth/logout',{method:'POST'});
  window.location.href='/';
}

// ── Init ───────────────────────────────────────────────────────────────────
window.onload=()=>render('dashboard');
</script></body></html>"""


if __name__ == "__main__":
    print("\n" + "="*55)
    print("  🛡️  NEMESIS CYBER DEFENSE v2.0")
    print("  Login: http://127.0.0.1:8000")
    print("="*55 + "\n")
    uvicorn.run("app_v2:app", host="127.0.0.1", port=8000,
                reload=False, log_level="warning")
