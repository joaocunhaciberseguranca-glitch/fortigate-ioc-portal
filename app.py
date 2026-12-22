#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Portal de Gestão de Bloqueios FortiGate — versão endurecida (v3.2)
==================================================================

Aplicação Flask para inserir listas de IoCs (IPs/domínios — texto ou ficheiro)
e sincronizá-las com uma FortiGate. Revista com foco em segurança aplicacional
(OWASP Top 10:2021).
"""

import base64
import hashlib
import hmac
import io
import ipaddress
import logging
import os
import re
import secrets
import socket
import sqlite3
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import wraps
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import quote as urlquote, urlparse

import pyotp
import qrcode
import qrcode.image.svg
import requests
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import (
    Flask, Response, abort, flash, g, redirect, render_template, request,
    session, url_for,
)
from jinja2 import DictLoader
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash


# =============================================================================
# 1. CONFIGURAÇÃO
# =============================================================================

def _env_bool(nome: str, padrao: bool) -> bool:
    valor = os.getenv(nome)
    if valor is None:
        return padrao
    return valor.strip().lower() in ("1", "true", "yes", "sim")


def _env_int(nome: str, padrao: int, minimo: int = 0) -> int:
    try:
        return max(minimo, int(os.getenv(nome, str(padrao))))
    except ValueError:
        return padrao


DB_FILE = os.getenv("DB_FILE", "portal_seguro.db")
SECRET_KEY_FILE = os.getenv("SECRET_KEY_FILE", ".flask_secret_key")
AUDIT_LOG_FILE = os.getenv("AUDIT_LOG_FILE", "audit.log")

COOKIE_SECURE = _env_bool("FLASK_COOKIE_SECURE", True)
MFA_OBRIGATORIO = _env_bool("MFA_OBRIGATORIO", True)
DEMO_MODE = _env_bool("DEMO_MODE", True)
ENABLE_LIVE_SYNC = _env_bool("ENABLE_LIVE_SYNC", False)
AUDIT_ANCHOR_FILE = os.getenv("AUDIT_ANCHOR_FILE", "")
ALLOW_INSECURE_TLS = _env_bool("ALLOW_INSECURE_TLS", False)
TRUSTED_PROXIES = _env_int("TRUSTED_PROXIES", 0)
DATA_RETENTION_DAYS = _env_int("DATA_RETENTION_DAYS", 365, 1)
FORTIGATE_CA_BUNDLE = os.getenv("FORTIGATE_CA_BUNDLE") or None
FORTIGATE_ALLOWED_HOSTS = {
    h.strip().lower()
    for h in os.getenv("FORTIGATE_ALLOWED_HOSTS", "").split(",") if h.strip()
}

SESSION_IDLE_MIN = 10
SESSION_ABSOLUTE_SECONDS = 8 * 3600
MAX_RAW_CHARS = 200_000
MAX_UPLOAD_BYTES = 512 * 1024
ALLOWED_UPLOAD_EXTENSIONS = {".txt", ".csv", ".ioc", ".lst"}
MAX_IOCS_POR_PEDIDO = 2000
PAGE_SIZE = 100
SYNC_MAX_SEGUNDOS = 120

ROLES = ("admin", "operador", "leitor")
PERM_LEITURA = ("admin", "operador", "leitor")
PERM_OPERACAO = ("admin", "operador")
PERM_ADMIN = ("admin",)

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("FortiGate_Manager")


# =============================================================================
# 2. CHAVES (uma chave por finalidade, derivadas da chave mestra com HKDF)
# =============================================================================

def obter_chave_mestra() -> str:
    env_key = os.getenv("FLASK_SECRET_KEY")
    if env_key:
        if len(env_key) < 32:
            raise RuntimeError("FLASK_SECRET_KEY tem de ter pelo menos 32 caracteres.")
        return env_key
    if os.path.exists(SECRET_KEY_FILE):
        with open(SECRET_KEY_FILE, "r", encoding="utf-8") as f:
            chave = f.read().strip()
        if len(chave) >= 32:
            return chave
    nova = secrets.token_hex(32)
    fd = os.open(SECRET_KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(nova)
    logger.warning("FLASK_SECRET_KEY não definida: gerada chave persistente em %s.",
                   SECRET_KEY_FILE)
    return nova


def _derivar(chave_mestra: str, contexto: bytes, tamanho: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=tamanho, salt=None,
                info=contexto).derive(chave_mestra.encode("utf-8"))


_MASTER = obter_chave_mestra()
_KEY_SESSION = _derivar(_MASTER, b"flask-session").hex()
_KEY_AUDIT = _derivar(_MASTER, b"audit-hmac")
_FERNET = Fernet(base64.urlsafe_b64encode(_derivar(_MASTER, b"totp-fernet")))


def cifrar(valor: str) -> str:
    return _FERNET.encrypt(valor.encode("utf-8")).decode("ascii")


def decifrar(valor_cifrado: str) -> str:
    """Devolve '' se o valor for inválido (ex.: chave mestra alterada)."""
    if not valor_cifrado:
        return ""
    try:
        return _FERNET.decrypt(valor_cifrado.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return ""


def gerar_qr_data_uri(conteudo: str) -> str:
    """Gera um QR Code SVG local em data:image/svg+xml;base64 (sem rede externa)."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    qr.add_data(conteudo)
    qr.make(fit=True)
    img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


# =============================================================================
# 3. APLICAÇÃO FLASK
# =============================================================================

app = Flask(__name__, static_folder=None)
app.secret_key = _KEY_SESSION
app.config.update(
    SESSION_PERMANENT=True,
    PERMANENT_SESSION_LIFETIME=SESSION_IDLE_MIN * 60,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=COOKIE_SECURE,
    SESSION_COOKIE_NAME="__Host-session" if COOKIE_SECURE else "session",
    MAX_CONTENT_LENGTH=1 * 1024 * 1024,
)

if TRUSTED_PROXIES > 0:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=TRUSTED_PROXIES,
                            x_proto=TRUSTED_PROXIES, x_host=TRUSTED_PROXIES)

logger.info("Cookie Secure=%s | MFA obrigatório=%s | Demo=%s | Proxies=%d",
            COOKIE_SECURE, MFA_OBRIGATORIO, DEMO_MODE, TRUSTED_PROXIES)


# =============================================================================
# 4. LOGS E AUDITORIA (cadeia de HMAC — tamper-evident)
# =============================================================================

_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def limpar_log(valor, max_len: int = 200) -> str:
    """Neutraliza quebras de linha/controlo (log injection) e limita o tamanho."""
    return _CTRL.sub("?", str(valor))[:max_len]


audit_logger = logging.getLogger("FortiGate_Audit")
audit_logger.setLevel(logging.INFO)


def _configurar_audit_logger() -> None:
    if not audit_logger.handlers:
        handler = RotatingFileHandler(AUDIT_LOG_FILE, maxBytes=5 * 1024 * 1024,
                                      backupCount=10, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s | %(message)s"))
        audit_logger.addHandler(handler)
        audit_logger.propagate = False


_configurar_audit_logger()
_AUDIT_LOCK = threading.Lock()


def _assinar(prev: str, ts: str, user: str, ip: str, acao: str, det: str) -> str:
    msg = "|".join((prev, ts, user, ip, acao, det)).encode("utf-8")
    return hmac.new(_KEY_AUDIT, msg, hashlib.sha256).hexdigest()


def _escrever_auditoria(utilizador: str, ip: str, acao: str, detalhes: str = "") -> None:
    utilizador = limpar_log(utilizador, 64)
    ip = limpar_log(ip, 64)
    acao = limpar_log(acao, 64)
    detalhes = limpar_log(detalhes, 500)
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    sig = "-"
    with _AUDIT_LOCK:
        try:
            with db() as conn:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT sig FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
                prev = row["sig"] if row else "GENESIS"
                sig = _assinar(prev, ts, utilizador, ip, acao, detalhes)
                conn.execute(
                    "INSERT INTO audit_events (ts, user, ip, action, details, prev_sig, sig) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (ts, utilizador, ip, acao, detalhes, prev, sig))
        except Exception:
            logger.exception("Falha a gravar o evento de auditoria na BD")
    audit_logger.info("ts=%s user=%s ip=%s acao=%s %s sig=%s",
                      ts, utilizador, ip, acao, detalhes, sig)


def registar_auditoria(acao: str, detalhes: str = "", utilizador: str = None) -> None:
    if utilizador is None:
        utilizador = g.user["username"] if g.get("user") else "anonimo"
    ip = request.remote_addr or "desconhecido" if request else "sistema"
    _escrever_auditoria(utilizador, ip, acao, detalhes)


def verificar_cadeia_auditoria():
    """Devolve (ok, n_eventos, id_do_primeiro_evento_inválido)."""
    prev, n = "GENESIS", 0
    with db() as conn:
        for r in conn.execute("SELECT * FROM audit_events ORDER BY id"):
            esperado = _assinar(prev, r["ts"], r["user"], r["ip"], r["action"],
                                r["details"] or "")
            if r["prev_sig"] != prev or not hmac.compare_digest(esperado, r["sig"]):
                return False, n, r["id"]
            prev, n = r["sig"], n + 1
    if AUDIT_ANCHOR_FILE:
        try:
            anchor = Path(AUDIT_ANCHOR_FILE).read_text(encoding="ascii").strip().split()
            if len(anchor) != 2 or int(anchor[0]) > n:
                return False, n, "anchor"
            with db() as conn:
                row = conn.execute(
                    "SELECT sig FROM audit_events ORDER BY id LIMIT 1 OFFSET ?",
                    (int(anchor[0]) - 1,)).fetchone()
            if not row or not hmac.compare_digest(row["sig"], anchor[1]):
                return False, n, "anchor"
        except (OSError, ValueError, IndexError):
            return False, n, "anchor"
    return True, n, None


def exportar_ancora_auditoria() -> str:
    """Exportar manualmente para armazenamento externo imutável (não no mesmo host)."""
    with db() as conn:
        r = conn.execute("SELECT COUNT(*) AS n FROM audit_events").fetchone()
        last = conn.execute("SELECT sig FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
    return f"{r['n']} {last['sig'] if last else 'GENESIS'}\n"


# =============================================================================
# 5. BASE DE DADOS
# =============================================================================

def get_db_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db():
    """Liga, faz commit no fim (ou rollback em erro) e fecha a ligação."""
    conn = get_db_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


DEFAULT_SETTINGS = {
    "dns_format": "Bloq DNS - CNCS_1-.{value}",
    "ip_format": "Bloq IPv4 - CNCS_2-{value}",
    "next_index": "1",
}


def get_settings(conn) -> dict:
    s = dict(DEFAULT_SETTINGS)
    for r in conn.execute("SELECT key, value FROM settings"):
        s[r["key"]] = r["value"]
    return s


def guardar_setting(conn, chave: str, valor: str) -> None:
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (chave, valor))


def init_db() -> None:
    novo = not os.path.exists(DB_FILE)
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'leitor'
                     CHECK (role IN ('admin', 'operador', 'leitor')),
                active INTEGER NOT NULL DEFAULT 1,
                must_change_password INTEGER NOT NULL DEFAULT 0,
                totp_secret TEXT DEFAULT NULL,
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                totp_last_step INTEGER NOT NULL DEFAULT 0,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0,
                token_version INTEGER NOT NULL DEFAULT 1,
                last_login TEXT DEFAULT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                value TEXT UNIQUE NOT NULL,
                type TEXT NOT NULL CHECK (type IN ('IP', 'DOMAIN')),
                source TEXT DEFAULT 'CNCS',
                obj_name TEXT NOT NULL UNIQUE,
                created_by TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY, value TEXT NOT NULL
            )""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL, user TEXT NOT NULL, ip TEXT,
                action TEXT NOT NULL, details TEXT,
                prev_sig TEXT NOT NULL, sig TEXT NOT NULL
            )""")
        conn.execute("CREATE TABLE IF NOT EXISTS rate_events (bucket TEXT NOT NULL, ts REAL NOT NULL)")
        conn.execute("CREATE INDEX IF NOT EXISTS ix_rate_events ON rate_events(bucket, ts)")
        conn.execute("""CREATE TABLE IF NOT EXISTS mfa_pending (
            uid INTEGER PRIMARY KEY, secret_enc TEXT NOT NULL, expires REAL NOT NULL,
            FOREIGN KEY(uid) REFERENCES users(id) ON DELETE CASCADE)""")

        for k, v in DEFAULT_SETTINGS.items():
            conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v))

        conn.execute("DELETE FROM iocs WHERE created_at < datetime('now', ?)",
                     (f"-{DATA_RETENTION_DAYS} days",))

        if conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"] == 0:
            admin_user = os.getenv("ADMIN_USERNAME", "admin")
            senha_env = os.getenv("ADMIN_PASSWORD")
            if senha_env:
                erro = validar_password(senha_env, admin_user)
                if erro:
                    raise RuntimeError(f"ADMIN_PASSWORD inválida: {erro}")
                senha, trocar = senha_env, 0
            else:
                senha, trocar = secrets.token_urlsafe(18), 1
                sys.stderr.write(
                    "\n" + "=" * 66 +
                    f"\n ADMIN CRIADO  utilizador: {admin_user}\n"
                    f"               palavra-passe temporária: {senha}\n"
                    " Não volta a ser mostrada. Será pedida a troca no 1.º login.\n" +
                    "=" * 66 + "\n\n")
            conn.execute(
                "INSERT INTO users (username, password_hash, role, must_change_password) "
                "VALUES (?, ?, 'admin', ?)",
                (admin_user, generate_password_hash(senha), trocar))

    if novo:
        try:
            os.chmod(DB_FILE, 0o600)
        except OSError:
            pass


# =============================================================================
# 6. PASSWORDS, TOTP E LIMITAÇÃO DE TENTATIVAS
# =============================================================================

_SENHAS_COMUNS = {
    "password1234", "123456789012", "qwertyuiop12", "palavra-passe",
    "passw0rd1234", "administrator", "fortigate2026", "letmein123456",
    "welcome12345", "changeme1234",
}


def validar_password(nova: str, username: str = "", atual: str = None):
    """Devolve uma mensagem de erro, ou None se a palavra-passe é aceitável."""
    if len(nova) < 12:
        return "A palavra-passe deve ter pelo menos 12 carateres."
    if len(nova) > 128:
        return "A palavra-passe não pode exceder 128 carateres."
    if len(set(nova)) < 5:
        return "A palavra-passe é demasiado repetitiva."
    if nova.lower() in _SENHAS_COMUNS:
        return "A palavra-passe é demasiado comum."
    if username and username.lower() in nova.lower():
        return "A palavra-passe não pode conter o nome de utilizador."
    if atual is not None and nova == atual:
        return "A nova palavra-passe deve ser diferente da atual."
    return None


_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


def verificar_totp(segredo: str, codigo: str, ultimo_passo: int):
    """Valida o código TOTP e impede a reutilização (replay)."""
    if not segredo or not re.fullmatch(r"\d{6}", codigo or ""):
        return None
    totp = pyotp.TOTP(segredo)
    passo_atual = int(time.time() // totp.interval)
    aceite = None
    for passo in (passo_atual - 1, passo_atual, passo_atual + 1):
        if passo > ultimo_passo and hmac.compare_digest(totp.generate_otp(passo), codigo):
            aceite = passo
    return aceite


class LimitadorTentativas:
    """Janela persistente em SQLite, partilhada entre workers na mesma BD."""

    def __init__(self, maximo: int, janela_s: int):
        self.maximo, self.janela = maximo, janela_s

    def bloqueado(self, chave: str) -> bool:
        with db() as conn:
            n = conn.execute(
                "SELECT COUNT(*) FROM rate_events WHERE bucket=? AND ts>?",
                (chave, time.time() - self.janela)).fetchone()[0]
        return n >= self.maximo

    def falha(self, chave: str) -> None:
        agora = time.time()
        with db() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM rate_events WHERE ts<?", (agora - 3600,))
            conn.execute("INSERT INTO rate_events(bucket, ts) VALUES (?, ?)", (chave, agora))

    def limpar(self, chave: str) -> None:
        with db() as conn:
            conn.execute("DELETE FROM rate_events WHERE bucket=?", (chave,))


LIMITE_LOGIN_IP = LimitadorTentativas(maximo=10, janela_s=300)
LIMITE_OPERACOES_SENSIVEIS = LimitadorTentativas(maximo=5, janela_s=300)
MAX_FALHAS_CONTA = 5
BLOQUEIO_CONTA_SEGUNDOS = 900


# =============================================================================
# 7. HOOKS: CSRF, SESSÃO, REQUISITOS PRÉVIOS E CABEÇALHOS
# =============================================================================

def _nonce() -> str:
    if "nonce" not in g:
        g.nonce = secrets.token_urlsafe(18)
    return g.nonce


def gerar_csrf_token() -> str:
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


def _rejeitar_pedido(motivo: str):
    logger.warning("Pedido rejeitado (%s): endpoint=%s ip=%s",
                   motivo, request.endpoint, limpar_log(request.remote_addr))
    registar_auditoria("pedido_rejeitado", f"motivo={motivo} endpoint={request.endpoint}")
    abort(400)


def _verificar_origem_e_csrf() -> None:
    origin = request.headers.get("Origin")
    if origin is not None:
        parsed = urlparse(origin)
        if origin == "null" or not parsed.netloc or parsed.netloc.lower() != request.host.lower():
            _rejeitar_pedido("origin")
    fetch_site = request.headers.get("Sec-Fetch-Site")
    if fetch_site and fetch_site not in ("same-origin", "same-site", "none"):
        _rejeitar_pedido("sec-fetch-site")
    token_form = request.form.get("csrf_token", "")
    token_sessao = session.get("csrf_token", "")
    if not token_sessao or not token_form or not hmac.compare_digest(
            token_form.encode("utf-8"), token_sessao.encode("utf-8")):
        _rejeitar_pedido("csrf")


def _carregar_utilizador_da_sessao():
    uid, versao, t0 = session.get("uid"), session.get("tv"), session.get("login_ts")
    if not isinstance(uid, int) or not isinstance(versao, int) \
            or not isinstance(t0, (int, float)):
        return None
    if time.time() - t0 > SESSION_ABSOLUTE_SECONDS:
        return None
    with db() as conn:
        u = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
    if not u or not u["active"] or u["token_version"] != versao:
        return None
    return u


def pendencias(u) -> list:
    """Passos obrigatórios antes de o utilizador poder usar a aplicação."""
    p = []
    if u["must_change_password"]:
        p.append("password")
    if MFA_OBRIGATORIO and not u["totp_enabled"]:
        p.append("mfa")
    return p


ENDPOINTS_COM_PENDENCIAS = {"index", "change_password", "mfa_setup", "logout"}


@app.before_request
def _antes_do_pedido():
    g.user = None
    _nonce()
    session.permanent = True

    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        _verificar_origem_e_csrf()

    if session.get("logged_in"):
        u = _carregar_utilizador_da_sessao()
        if u is None:
            session.clear()
            if request.endpoint not in (None, "login"):
                flash("Sessão expirada ou revogada. Inicie sessão novamente.", "warning")
                return redirect(url_for("login"))
            return None
        g.user = u
        if request.endpoint not in ENDPOINTS_COM_PENDENCIAS and pendencias(u):
            flash("Conclua primeiro os passos de segurança obrigatórios.", "warning")
            return redirect(url_for("index"))
    return None


@app.after_request
def _cabecalhos_seguranca(resp):
    n = _nonce()
    resp.headers["Content-Security-Policy"] = (
        "default-src 'none'; "
        f"script-src 'self' 'nonce-{n}'; "
        f"style-src 'self' 'nonce-{n}'; "
        "img-src 'self' data:; connect-src 'self'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'"
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    resp.headers["Pragma"] = "no-cache"
    if COOKIE_SECURE or request.is_secure:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return resp


def requer(*roles):
    """Exige sessão válida e, se indicado, um dos perfis (verificado no servidor)."""
    def decorador(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if g.get("user") is None:
                flash("Inicie sessão para continuar.", "warning")
                return redirect(url_for("login"))
            if roles and g.user["role"] not in roles:
                registar_auditoria("acesso_negado", f"endpoint={request.endpoint}")
                abort(403)
            return f(*args, **kwargs)
        return wrapper
    return decorador


# =============================================================================
# 8. VALIDAÇÃO E NORMALIZAÇÃO DE IoCs (TEXTO E FICHEIRO)
# =============================================================================

_PLACEHOLDERS = re.compile(r"\{(value_us|value|index)\}")
_LABEL_DNS = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_IPV4 = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
_IGNORAR = {"bloquear", "acao", "recomendada", "dominios", "ips", "maliciosos",
            "fonte", "origem", "ioc", "iocs", "indicator", "type", "value"}


def formato_valido(fmt: str) -> bool:
    """O formato só pode conter {value}, {value_us} e {index} (sem str.format)."""
    if not (1 <= len(fmt) <= 79) or _CTRL.search(fmt):
        return False
    resto = _PLACEHOLDERS.sub("", fmt)
    if "{" in resto or "}" in resto:
        return False
    return "{value}" in fmt or "{value_us}" in fmt


def truncar_obj_name(nome: str, limite: int = 79) -> str:
    if len(nome) <= limite:
        return nome
    sufixo = hashlib.sha256(nome.encode("utf-8")).hexdigest()[:6]
    return f"{nome[:limite - len(sufixo) - 1]}_{sufixo}"


def aplicar_formato(template: str, valor: str, indice: int) -> str:
    valor_us = valor.replace(".", "_").replace("-", "_")
    bruto = (template.replace("{value_us}", valor_us)
             .replace("{value}", valor)
             .replace("{index}", str(indice)))
    return truncar_obj_name(bruto)


def dominio_valido(d: str) -> bool:
    if len(d) > 253 or "." not in d:
        return False
    labels = d.split(".")
    if not all(_LABEL_DNS.match(label) for label in labels):
        return False
    return not labels[-1].isdigit()


def ler_ficheiro_iocs(file_storage):
    """Lê e valida um ficheiro enviado pelo utilizador em memória (sem gravar em disco).

    Devolve (conteudo_texto, nome_ficheiro_limpo, None) ou ('', '', mensagem_erro)."""
    if not file_storage or not file_storage.filename:
        return "", "", None

    nome_orig = Path(file_storage.filename).name
    ext = Path(nome_orig).suffix.lower()
    if ext not in ALLOWED_UPLOAD_EXTENSIONS:
        permitidas = ", ".join(sorted(ALLOWED_UPLOAD_EXTENSIONS))
        return "", "", f"Tipo de ficheiro não permitido ({ext or 'sem extensão'}). Use: {permitidas}."

    dados = file_storage.read(MAX_UPLOAD_BYTES + 1)
    if len(dados) > MAX_UPLOAD_BYTES:
        return "", "", f"O ficheiro excede o limite máximo de {MAX_UPLOAD_BYTES // 1024} KB."
    if not dados or not dados.strip():
        return "", "", "O ficheiro enviado está vazio."
    if b"\x00" in dados:
        return "", "", "O ficheiro parece ser binário e não texto simples."

    try:
        texto = dados.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            texto = dados.decode("latin-1")
        except UnicodeDecodeError:
            return "", "", "Não foi possível descodificar o ficheiro como texto."

    return texto, limpar_log(nome_orig, 80), None


def normalizar_e_extrair(raw_text: str, dns_format: str, ip_format: str, start_idx: int = 1):
    """Extrai IPv4 públicos e domínios válidos (aceita defang: [.] (.) hxxp)."""
    limpo = (raw_text.replace("[.]", ".").replace("(.)", ".")
             .replace("hxxps", "https").replace("hxxp", "http"))
    iocs, rejeitados, vistos, idx = [], [], set(), start_idx

    for linha in limpo.splitlines():
        linha_limpa = linha.strip()
        if not linha_limpa or linha_limpa.startswith("#") or linha_limpa.startswith("//"):
            continue
        linha_limpa = re.sub(r"^-\.", "", linha_limpa)
        for item in re.split(r"[,;\s]+", linha_limpa):
            item = item.strip().strip("\"'")
            if not item or item.lower() in _IGNORAR:
                continue
            item = re.sub(r"^[a-zA-Z]+://", "", item)
            item = item.split("/")[0].split("?")[0].split("#")[0].strip().lower()
            if not item or item in vistos:
                continue
            if len(iocs) >= MAX_IOCS_POR_PEDIDO:
                rejeitados.append((item[:60], "limite de IoCs por pedido excedido"))
                continue

            if _IPV4.match(item):
                try:
                    ip = ipaddress.IPv4Address(item)
                except ValueError:
                    rejeitados.append((item, "IPv4 inválido"))
                    continue
                if not ip.is_global:
                    rejeitados.append((item, "IP não público"))
                    continue
                vistos.add(item)
                iocs.append((item, "IP", aplicar_formato(ip_format, item, idx)))
                idx += 1
            elif dominio_valido(item):
                vistos.add(item)
                iocs.append((item, "DOMAIN", aplicar_formato(dns_format, item, idx)))
                idx += 1
            else:
                rejeitados.append((item[:60], "formato inválido"))
    return iocs, idx, rejeitados


# =============================================================================
# 9. FORTIGATE: VALIDAÇÃO DO DESTINO (SSRF) E CLIENTE
# =============================================================================

_HOSTNAME = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
_NOME_VDOM = re.compile(r"^[A-Za-z0-9_.-]{1,31}$")
_NOME_OBJ = re.compile(r"^[A-Za-z0-9_. -]{1,79}$")


def validar_destino_fortigate(host_raw: str):
    """Valida o destino da sincronização. Devolve (url_base, None) ou (None, erro)."""
    h = (host_raw or "").strip().lower()
    if not h or len(h) > 260 or _CTRL.search(h):
        return None, "Destino inválido."
    porta = 443
    if ":" in h:
        h, _, p = h.rpartition(":")
        if not p.isdigit() or not (1 <= int(p) <= 65535):
            return None, "Porta inválida."
        porta = int(p)
    eh_ip = bool(_IPV4.match(h))
    if eh_ip:
        try:
            ipaddress.IPv4Address(h)
        except ValueError:
            return None, "Endereço IP inválido."
    elif not _HOSTNAME.match(h):
        return None, "Nome de host inválido."

    na_allowlist = h in FORTIGATE_ALLOWED_HOSTS or f"{h}:{porta}" in FORTIGATE_ALLOWED_HOSTS
    if FORTIGATE_ALLOWED_HOSTS and not na_allowlist:
        return None, "Destino não autorizado (FORTIGATE_ALLOWED_HOSTS)."

    if eh_ip:
        enderecos = {h}
    elif DEMO_MODE:
        enderecos = {"127.0.0.1"} if (h == "localhost" or h.endswith(".localhost")) else set()
    else:
        try:
            enderecos = {ai[4][0] for ai in socket.getaddrinfo(h, porta, type=socket.SOCK_STREAM)}
        except socket.gaierror:
            return None, "Não foi possível resolver o destino."
    for endereco in enderecos:
        ip = ipaddress.ip_address(endereco)
        if not na_allowlist and (ip.is_loopback or ip.is_link_local or ip.is_multicast
                                 or ip.is_unspecified or ip.is_reserved):
            return None, "Destino não permitido (endereço loopback/link-local/reservado)."
    return f"https://{h}:{porta}", None


class FortiGateClient:
    def __init__(self, base_url: str, vdom: str, verify):
        self.base, self.vdom, self.verify = base_url, vdom, verify
        self.s = requests.Session()
        self.s.trust_env = False
        self.s.headers["User-Agent"] = "FortiGate-Manager/3.2"

    def _req(self, metodo: str, caminho: str, params: dict = None, **kw):
        return self.s.request(metodo, self.base + caminho,
                              params={"vdom": self.vdom, **(params or {})},
                              verify=self.verify, timeout=8, allow_redirects=False, **kw)

    def login(self, username: str, password: str):
        try:
            self.s.post(self.base + "/logincheck",
                        data={"username": username, "secretkey": password, "ajax": "1"},
                        verify=self.verify, timeout=8, allow_redirects=False)
            token = next((v.strip('"') for k, v in self.s.cookies.items()
                          if k.startswith("ccsrftoken")), None)
            if not token:
                return False, "Autenticação falhou (credenciais, permissões ou Trusted Hosts)."
            self.s.headers["X-CSRFTOKEN"] = token
            return True, "Sessão autenticada na FortiGate."
        except requests.exceptions.SSLError as e:
            logger.warning("Erro TLS na FortiGate: %s", limpar_log(e))
            return False, "Falha na validação do certificado TLS da FortiGate."
        except requests.exceptions.Timeout:
            return False, "Tempo esgotado ao contactar a FortiGate."
        except requests.exceptions.RequestException as e:
            logger.warning("Erro de rede na FortiGate: %s", limpar_log(e))
            return False, "Sem ligação à FortiGate."

    def logout(self):
        try:
            self.s.post(self.base + "/logout", verify=self.verify, timeout=5,
                        allow_redirects=False)
        except requests.exceptions.RequestException:
            pass
        finally:
            self.s.close()


def _obter_iocs():
    with db() as conn:
        return conn.execute("SELECT value, type, obj_name FROM iocs ORDER BY id").fetchall()


def sincronizar_simulado(host: str):
    """Modo de demonstração: não faz qualquer ligação de rede."""
    registos = _obter_iocs()
    if not registos:
        return False, ["Sem IoCs na base de dados."]
    logs = [f"[SIMULADO] DEMO_MODE ativo: nenhuma ligação foi feita a {host}."]
    for r in registos[:200]:
        logs.append(f"[SIMULADO] Criaria {r['type']}: {r['obj_name']} ({r['value']})")
    logs.append(f"[SIMULADO] Grupo e política atualizados ({len(registos)} membros).")
    return True, logs


def sincronizar_fortigate(base_url, user, password, vdom, group_name, policy_name, verify):
    """Sincroniza IoCs -> objetos de endereço -> grupo -> política deny."""
    registos = _obter_iocs()
    if not registos:
        return False, ["Sem IoCs na base de dados."]

    fg = FortiGateClient(base_url, vdom, verify)
    logs, objetos, falhas = [], [], 0
    inicio = time.monotonic()
    try:
        ok, motivo = fg.login(user, password)
        if not ok:
            return False, [f"[X] {motivo}"]
        logs.append(f"[OK] {motivo}")

        for r in registos:
            if time.monotonic() - inicio > SYNC_MAX_SEGUNDOS:
                logs.append("[!] Tempo limite da sincronização atingido; execute novamente.")
                falhas += 1
                break
            valor, tipo, nome = r["value"], r["type"], r["obj_name"]
            if not _NOME_OBJ.match(nome):
                logs.append(f"[X] Nome de objeto ignorado por conter carateres inválidos ({valor}).")
                falhas += 1
                continue
            payload = ({"name": nome, "type": "ipmask", "subnet": f"{valor} 255.255.255.255",
                        "comment": "Portal FortiGate"} if tipo == "IP" else
                       {"name": nome, "type": "fqdn", "fqdn": valor, "comment": "Portal FortiGate"})
            try:
                existe = fg._req("GET", f"/api/v2/cmdb/firewall/address/{urlquote(nome, safe='')}")
                if existe.status_code == 200:
                    logs.append(f"[*] Já existe: {nome}")
                else:
                    c = fg._req("POST", "/api/v2/cmdb/firewall/address", json=payload)
                    if c.status_code in (200, 201):
                        logs.append(f"[+] Criado {tipo}: {nome}")
                    else:
                        logs.append(f"[X] Erro ao criar {nome} (HTTP {c.status_code})")
                        falhas += 1
                        continue
                objetos.append(nome)
            except requests.exceptions.RequestException:
                logs.append(f"[X] Erro de rede em {nome}")
                falhas += 1

        objetos = list(dict.fromkeys(objetos))
        if not objetos:
            return False, logs + ["[X] Nenhum objeto válido para agrupar."]

        grp = {"name": group_name, "member": [{"name": o} for o in objetos],
               "comment": "Grupo Portal FortiGate"}
        existe = fg._req("GET", f"/api/v2/cmdb/firewall/addrgrp/{urlquote(group_name, safe='')}")
        if existe.status_code == 200:
            res_grp = fg._req("PUT", f"/api/v2/cmdb/firewall/addrgrp/{urlquote(group_name, safe='')}", json=grp)
        else:
            res_grp = fg._req("POST", "/api/v2/cmdb/firewall/addrgrp", json=grp)
        if res_grp.status_code not in (200, 201):
            return False, logs + [f"[X] Erro ao gravar o grupo (HTTP {res_grp.status_code})"]
        logs.append(f"[OK] Grupo '{group_name}' gravado ({len(objetos)} membros).")

        pol = {"name": policy_name, "srcintf": [{"name": "any"}], "dstintf": [{"name": "any"}],
               "srcaddr": [{"name": group_name}], "dstaddr": [{"name": "all"}],
               "action": "deny", "schedule": "always", "service": [{"name": "ALL"}],
               "logtraffic": "all", "status": "enable", "comments": "Bloqueio automático"}
        busca = fg._req("GET", "/api/v2/cmdb/firewall/policy",
                        params={"filter": f"name=={policy_name}"})
        pid = None
        if busca.status_code == 200:
            res = busca.json().get("results", [])
            pid = res[0].get("policyid") if res else None
        if pid:
            res_pol = fg._req("PUT", f"/api/v2/cmdb/firewall/policy/{int(pid)}", json=pol)
        else:
            res_pol = fg._req("POST", "/api/v2/cmdb/firewall/policy", json=pol)
        if res_pol.status_code not in (200, 201):
            return False, logs + [f"[X] Erro ao gravar a política (HTTP {res_pol.status_code})"]
        logs.append(f"[OK] Política '{policy_name}' gravada.")
        return falhas == 0, logs
    except requests.exceptions.RequestException:
        return False, logs + ["[X] Erro de rede durante a sincronização."]
    except ValueError:
        return False, logs + ["[X] Resposta inesperada da FortiGate."]
    finally:
        fg.logout()


# =============================================================================
# 10. TEMPLATES (sem CDN; CSS/JS com nonce; autoescape ativo em *.html)
# =============================================================================

_BASE = """<!DOCTYPE html>
<html lang="pt">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% block titulo %}Gestor FortiGate{% endblock %}</title>
<style nonce="{{ nonce() }}">
:root{--bg:#f4f5f7;--fg:#1f2430;--card:#fff;--bd:#d9dde3;--pri:#0b5ed7;--dan:#b02a37;--ok:#1e7b34;--warn:#8a5a00;--dark:#1b1f2a;--mut:#667}
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--fg)}
nav{background:var(--dark);color:#fff;padding:.6rem 1rem;display:flex;gap:1rem;align-items:center;flex-wrap:wrap}
nav a{color:#fff;text-decoration:none;font-weight:600}
nav .sp{flex:1}
main{max-width:1100px;margin:1rem auto;padding:0 1rem}
h1{font-size:1.4rem;margin:.2rem 0 1rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:1rem}
.card{background:var(--card);border:1px solid var(--bd);border-radius:8px;margin-bottom:1rem;overflow:hidden}
.card h2{margin:0;padding:.6rem 1rem;font-size:1rem;border-bottom:1px solid var(--bd);display:flex;justify-content:space-between;align-items:center}
.card .body{padding:1rem}
label{display:block;font-size:.85rem;margin:.5rem 0 .15rem;color:var(--mut)}
input[type=text],input[type=password],input[type=file],select,textarea{width:100%;padding:.45rem .6rem;border:1px solid var(--bd);border-radius:6px;font:inherit;background:#fff;color:var(--fg)}
textarea{font-family:ui-monospace,Consolas,monospace}
.btn{display:inline-block;padding:.4rem .9rem;border:1px solid var(--pri);background:var(--pri);color:#fff;border-radius:6px;font:inherit;font-weight:600;cursor:pointer;text-decoration:none}
.btn.dan{background:var(--dan);border-color:var(--dan)}
.btn.out{background:#fff;color:var(--pri)}
.btn.outdan{background:#fff;color:var(--dan);border-color:var(--dan)}
.btn.sm{padding:.15rem .5rem;font-size:.85rem}
.alert{padding:.6rem .9rem;border-radius:6px;margin-bottom:.8rem;border:1px solid;white-space:pre-wrap}
.alert-success{background:#e7f5ea;border-color:#b5dcbd;color:#14532d}
.alert-danger{background:#fbe9eb;border-color:#f0b9bf;color:#7a1a24}
.alert-warning{background:#fff4dd;border-color:#f0d9a0;color:#6b4700}
.alert-info{background:#e8f1fb;border-color:#b9d4f0;color:#0b3d75}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th,td{padding:.35rem .6rem;border-bottom:1px solid var(--bd);text-align:left;vertical-align:middle}
th{background:#f0f2f5}
.tw{overflow-x:auto}
.badge{display:inline-block;padding:.05rem .45rem;border-radius:99px;font-size:.75rem;font-weight:700;background:#444;color:#fff}
.b-ok{background:var(--ok)}.b-warn{background:#d99a00;color:#111}.b-dan{background:var(--dan)}
.mut{color:var(--mut)}.sm{font-size:.8rem}.mono{font-family:ui-monospace,Consolas,monospace}
.inline{display:inline}.wrap{white-space:pre-wrap;word-break:break-all}
.narrow{max-width:420px;margin:10vh auto}.mid{max-width:620px;margin:3rem auto}
.row{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center}
.box{background:#f0f2f5;border:1px solid var(--bd);padding:.6rem;border-radius:6px}
.qr-box{text-align:center;margin:.8rem 0;padding:.8rem;background:#fff;border:1px solid var(--bd);border-radius:6px}
.qr-box img{width:210px;height:210px;display:inline-block}
</style>
</head>
<body>
{% if g.user %}
<nav>
  <a href="{{ url_for('index') }}">Gestor FortiGate</a>
  {% if g.user["role"] == 'admin' %}
  <a href="{{ url_for('admin_users') }}">Utilizadores</a>
  <a href="{{ url_for('admin_audit') }}">Auditoria</a>
  {% endif %}
  <span class="sp"></span>
  <span>{{ g.user["username"] }}
    <span class="badge">{{ g.user["role"] }}</span>
    {% if g.user["totp_enabled"] %}<span class="badge b-ok">MFA</span>{% else %}<span class="badge b-warn">MFA inativo</span>{% endif %}
  </span>
  <form id="logout-form" class="inline" action="{{ url_for('logout') }}" method="POST">
    <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
    <button type="submit" class="btn outdan sm">Sair</button>
  </form>
</nav>
{% endif %}
<main>
{% for cat, msg in get_flashed_messages(with_categories=true) %}
  <div class="alert alert-{{ cat if cat in ['success','danger','warning','info'] else 'info' }}">{{ msg }}</div>
{% endfor %}
{% block conteudo %}{% endblock %}
</main>
<script nonce="{{ nonce() }}">
document.addEventListener('submit', function (e) {
  var m = e.target.getAttribute('data-confirm');
  if (m && !window.confirm(m)) { e.preventDefault(); }
});
{% if g.user %}
(function () {
  var t;
  function reiniciar() {
    clearTimeout(t);
    t = setTimeout(function () {
      var f = document.getElementById('logout-form');
      if (f) { f.submit(); }
    }, {{ idle_ms }});
  }
  ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'].forEach(function (ev) {
    window.addEventListener(ev, reiniciar, { passive: true });
  });
  reiniciar();
})();
{% endif %}
</script>
</body>
</html>
"""

_LOGIN = """{% extends "base.html" %}
{% block titulo %}Autenticação{% endblock %}
{% block conteudo %}
<div class="card narrow">
  <h2>Autenticação</h2>
  <div class="body">
    <form id="login-form" action="{{ url_for('login') }}" method="POST" autocomplete="off">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <label for="username">Utilizador</label>
      <input id="username" type="text" name="username" required autofocus maxlength="64" autocomplete="username">
      <label for="password">Palavra-passe</label>
      <input id="password" type="password" name="password" required maxlength="256" autocomplete="current-password">
      <label for="totp">Código MFA (se ativo)</label>
      <input id="totp" type="text" name="totp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" autocomplete="one-time-code">
      <p><button class="btn" type="submit">Entrar</button></p>
    </form>
  </div>
</div>
{% endblock %}
"""

_MFA = """{% extends "base.html" %}
{% block titulo %}Ativar MFA{% endblock %}
{% block conteudo %}
<div class="card mid">
  <h2>Ativar autenticação multifator (TOTP)</h2>
  <div class="body">
    <p>1. Abra o <strong>Google Authenticator</strong> (ou outra app TOTP) e leia este QR Code:</p>
    <div class="qr-box">
      <img src="{{ qr_data_uri }}" alt="QR Code para configuração TOTP">
    </div>
    <p>2. Se preferir configuração manual, introduza esta chave secreta:</p>
    <div class="box mono wrap">{{ secret }}</div>
    <p class="sm mut wrap">{{ uri }}</p>
    <p>3. Introduza o código de 6 dígitos gerado pela app para confirmar:</p>
    <form method="POST" action="{{ url_for('mfa_setup') }}" autocomplete="off">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <input type="text" name="totp" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus>
      <p><button class="btn" type="submit">Ativar MFA</button></p>
    </form>
  </div>
</div>
{% endblock %}
"""

_PW_CARD = """
<div class="card">
  <h2>Alterar palavra-passe</h2>
  <div class="body">
    <form action="{{ url_for('change_password') }}" method="POST">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <label for="current_password">Atual</label>
      <input id="current_password" type="password" name="current_password" required maxlength="256" autocomplete="current-password">
      <label for="new_password">Nova (mín. 12 carateres)</label>
      <input id="new_password" type="password" name="new_password" required minlength="12" maxlength="128" autocomplete="new-password">
      <label for="confirm_password">Confirmar</label>
      <input id="confirm_password" type="password" name="confirm_password" required minlength="12" maxlength="128" autocomplete="new-password">
      <p><button class="btn out" type="submit">Atualizar</button></p>
    </form>
  </div>
</div>
"""

_INDEX = """{% extends "base.html" %}
{% block conteudo %}
{% set role = g.user["role"] %}
{% if pend %}
  {% if 'password' in pend %}
  <div class="alert alert-danger">Palavra-passe temporária: altere-a antes de continuar.</div>
  {% elif 'mfa' in pend %}
  <div class="alert alert-danger">A autenticação multifator é obrigatória.
    <a href="{{ url_for('mfa_setup') }}">Ativar agora</a>.</div>
  {% endif %}
  <div class="grid">""" + _PW_CARD + """</div>
{% else %}
<h1>Portal de sincronização <span class="badge">{{ total }} IoCs</span></h1>
<div class="grid">
  {% if role in ['admin','operador'] %}
  <div class="card">
    <h2>Carregar IoCs</h2>
    <div class="body">
      <form action="{{ url_for('add') }}" method="POST" enctype="multipart/form-data">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <label for="raw_list">Colar lista de IPs e/ou domínios</label>
        <textarea id="raw_list" name="raw_list" rows="5" maxlength="200000" placeholder="example.com&#10;198.51.100.10"></textarea>
        <label for="ioc_file">Ou carregar ficheiro (.txt, .csv, .ioc, .lst — máx. 512 KB)</label>
        <input id="ioc_file" type="file" name="ioc_file" accept=".txt,.csv,.ioc,.lst,text/plain,text/csv">
        <label for="source">Origem</label>
        <input id="source" type="text" name="source" value="CNCS" maxlength="64">
        <p><button class="btn" type="submit">Processar</button></p>
      </form>
    </div>
  </div>
  <div class="card">
    <h2>Sincronizar FortiGate</h2>
    <div class="body">
      <form action="{{ url_for('sync') }}" method="POST">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <label>Host[:porta]</label><input type="text" name="host" required maxlength="260">
        <div class="row">
          <div><label>Utilizador</label><input type="text" name="user" required maxlength="64" autocomplete="off"></div>
          <div><label>Palavra-passe</label><input type="password" name="password" required maxlength="256" autocomplete="off"></div>
        </div>
        <label>VDOM</label><input type="text" name="vdom" value="root" maxlength="31">
        <label>Grupo</label><input type="text" name="group_name" value="GRP_BLOQUEIOS" maxlength="79">
        <label>Política</label><input type="text" name="policy_name" value="POLICY_DENY" maxlength="79">
        <p><label class="inline"><input type="checkbox" name="verify_ssl" value="1" checked> Verificar certificado TLS</label></p>
        {% if not demo_mode %}
          <label>Confirmação para operação real (escrever SINCRONIZAR)</label>
          <input type="text" name="confirm_live" maxlength="16" autocomplete="off" required>
        {% endif %}
        <p><button class="btn dan" type="submit">Sincronizar</button></p>
      </form>
    </div>
  </div>
  {% endif %}
  """ + _PW_CARD + """
  {% if role == 'admin' %}
  <div class="card">
    <h2>Formato dos nomes de objeto</h2>
    <div class="body">
      <form action="{{ url_for('update_settings') }}" method="POST">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <label>DNS (usar {value}, {value_us} ou {index})</label>
        <input type="text" name="dns_format" value="{{ settings['dns_format'] }}" required maxlength="79">
        <label>IP</label>
        <input type="text" name="ip_format" value="{{ settings['ip_format'] }}" required maxlength="79">
        <p><button class="btn out" type="submit">Guardar</button></p>
      </form>
    </div>
  </div>
  {% endif %}
</div>

<div class="card">
  <h2>IoCs registados
    <span class="row">
      <a class="btn out sm" href="{{ url_for('export_regras') }}">Exportar</a>
      {% if role == 'admin' %}
      <form class="inline" action="{{ url_for('clear_all') }}" method="POST" data-confirm="Apagar TODOS os registos?">
        <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
        <button class="btn outdan sm" type="submit">Limpar tudo</button>
      </form>
      {% endif %}
    </span>
  </h2>
  <div class="tw">
  <table>
    <thead><tr><th>#</th><th>Valor</th><th>Tipo</th><th>Nome do objeto</th><th>Origem</th><th>Criado</th><th></th></tr></thead>
    <tbody>
    {% for it in items %}
      <tr>
        <td>{{ it["id"] }}</td>
        <td class="mono">{{ it["value"] }}</td>
        <td><span class="badge {{ 'b-dan' if it['type'] == 'IP' else 'b-warn' }}">{{ it["type"] }}</span></td>
        <td class="sm mut">{{ it["obj_name"] }}</td>
        <td>{{ it["source"] }}</td>
        <td class="sm">{{ it["created_at"] }}</td>
        <td>
          {% if role in ['admin','operador'] %}
          <form class="inline" action="{{ url_for('delete', item_id=it['id']) }}" method="POST" data-confirm="Remover este registo?">
            <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
            <button class="btn outdan sm" type="submit">Remover</button>
          </form>
          {% endif %}
        </td>
      </tr>
    {% else %}
      <tr><td colspan="7" class="mut">Sem IoCs.</td></tr>
    {% endfor %}
    </tbody>
  </table>
  </div>
</div>
<p class="row">
  {% if pagina > 1 %}<a class="btn out sm" href="{{ url_for('index', pagina=pagina-1) }}">&laquo; Anterior</a>{% endif %}
  <span class="mut sm">Página {{ pagina }} de {{ paginas }}</span>
  {% if pagina < paginas %}<a class="btn out sm" href="{{ url_for('index', pagina=pagina+1) }}">Seguinte &raquo;</a>{% endif %}
</p>
{% endif %}
{% endblock %}
"""

_SYNC_RESULT = """{% extends "base.html" %}
{% block conteudo %}
<h1>Resultado da sincronização
  <span class="badge {{ 'b-ok' if ok else 'b-dan' }}">{{ 'Sucesso' if ok else 'Falha / parcial' }}</span></h1>
<div class="card"><div class="body"><pre class="wrap mono sm">{% for l in logs %}{{ l }}
{% endfor %}</pre></div></div>
<p><a class="btn out" href="{{ url_for('index') }}">Voltar</a></p>
{% endblock %}
"""

_ADMIN_USERS = """{% extends "base.html" %}
{% block titulo %}Utilizadores{% endblock %}
{% block conteudo %}
<h1>Gestão de utilizadores</h1>
{% if nova_pw %}
<div class="alert alert-warning">Palavra-passe temporária de <strong>{{ nova_pw[0] }}</strong>
  (mostrada apenas uma vez): <span class="mono">{{ nova_pw[1] }}</span></div>
{% endif %}
<div class="card">
  <h2>Criar utilizador</h2>
  <div class="body">
    <form action="{{ url_for('admin_user_criar') }}" method="POST" class="row">
      <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
      <input type="text" name="username" placeholder="utilizador" required maxlength="64" pattern="[A-Za-z0-9_.@-]{3,64}">
      <select name="role">{% for r in roles %}<option value="{{ r }}">{{ r }}</option>{% endfor %}</select>
      <button class="btn" type="submit">Criar</button>
    </form>
  </div>
</div>
<div class="card"><div class="tw">
<table>
  <thead><tr><th>Utilizador</th><th>Perfil</th><th>Estado</th><th>MFA</th><th>Último login</th><th>Ações</th></tr></thead>
  <tbody>
  {% for u in users %}
    <tr>
      <td>{{ u["username"] }}</td>
      <td>{{ u["role"] }}</td>
      <td>{% if u["active"] %}<span class="badge b-ok">ativo</span>{% else %}<span class="badge b-dan">desativado</span>{% endif %}
          {% if u["locked_until"] > agora %}<span class="badge b-warn">bloqueado</span>{% endif %}</td>
      <td>{{ 'sim' if u["totp_enabled"] else 'não' }}</td>
      <td class="sm">{{ u["last_login"] or '—' }}</td>
      <td>
        {% if u["id"] != g.user["id"] %}
        <form class="row inline" action="{{ url_for('admin_user_acao', uid=u['id']) }}" method="POST">
          <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
          <select name="role">{% for r in roles %}<option value="{{ r }}" {{ 'selected' if r == u['role'] }}>{{ r }}</option>{% endfor %}</select>
          <button class="btn out sm" type="submit" name="acao" value="role">Mudar perfil</button>
          <button class="btn out sm" type="submit" name="acao" value="toggle_active">{{ 'Desativar' if u['active'] else 'Ativar' }}</button>
          <button class="btn out sm" type="submit" name="acao" value="reset_mfa">Repor MFA</button>
          <button class="btn outdan sm" type="submit" name="acao" value="reset_password">Repor palavra-passe</button>
        </form>
        {% else %}<span class="mut sm">(a sua conta)</span>{% endif %}
      </td>
    </tr>
  {% endfor %}
  </tbody>
</table></div></div>
{% endblock %}
"""

_ADMIN_AUDIT = """{% extends "base.html" %}
{% block titulo %}Auditoria{% endblock %}
{% block conteudo %}
<h1>Registo de auditoria
  <span class="badge {{ 'b-ok' if cadeia_ok else 'b-dan' }}">{{ 'cadeia íntegra' if cadeia_ok else 'ADULTERAÇÃO DETETADA' }}</span></h1>
<p class="mut sm">{{ n_eventos }} eventos verificados{% if not cadeia_ok %}; primeiro evento inválido: #{{ falha_id }}{% endif %}.
 Mostram-se os 200 mais recentes.</p>
<div class="card"><div class="tw">
<table>
  <thead><tr><th>#</th><th>Data (UTC)</th><th>Utilizador</th><th>IP</th><th>Ação</th><th>Detalhes</th></tr></thead>
  <tbody>
  {% for e in eventos %}
    <tr><td>{{ e["id"] }}</td><td class="sm">{{ e["ts"] }}</td><td>{{ e["user"] }}</td>
        <td class="sm">{{ e["ip"] }}</td><td>{{ e["action"] }}</td><td class="sm wrap">{{ e["details"] }}</td></tr>
  {% endfor %}
  </tbody>
</table></div></div>
{% endblock %}
"""

_ERRO = """{% extends "base.html" %}
{% block titulo %}Erro {{ codigo }}{% endblock %}
{% block conteudo %}
<div class="card mid"><h2>Erro {{ codigo }}</h2>
<div class="body"><p>{{ mensagem }}</p>
<p><a class="btn out" href="{{ url_for('index') }}">Voltar ao início</a></p></div></div>
{% endblock %}
"""

app.jinja_env.loader = DictLoader({
    "base.html": _BASE, "login.html": _LOGIN, "mfa_setup.html": _MFA,
    "index.html": _INDEX, "sync_result.html": _SYNC_RESULT,
    "admin_users.html": _ADMIN_USERS, "admin_audit.html": _ADMIN_AUDIT,
    "erro.html": _ERRO,
})
app.jinja_env.globals.update(
    csrf_token=gerar_csrf_token, nonce=_nonce, idle_ms=SESSION_IDLE_MIN * 60 * 1000,
    demo_mode=DEMO_MODE)


# =============================================================================
# 11. ROTAS — AUTENTICAÇÃO
# =============================================================================

def _login_falhado(user, ip: str, username: str, motivo: str):
    LIMITE_LOGIN_IP.falha(ip)
    if user is not None:
        with db() as conn:
            falhas = user["failed_attempts"] + 1
            if falhas >= MAX_FALHAS_CONTA:
                conn.execute("UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
                             (time.time() + BLOQUEIO_CONTA_SEGUNDOS, user["id"]))
            else:
                conn.execute("UPDATE users SET failed_attempts = ? WHERE id = ?",
                             (falhas, user["id"]))
    registar_auditoria("login_falhado", f"user={limpar_log(username, 64)!r} motivo={motivo}",
                       utilizador="anonimo")
    flash("Credenciais inválidas ou conta temporariamente bloqueada.", "danger")
    return render_template("login.html"), 401


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user is not None:
        return redirect(url_for("index"))
    if request.method == "GET":
        return render_template("login.html")

    ip = request.remote_addr or "desconhecido"
    if LIMITE_LOGIN_IP.bloqueado(ip):
        registar_auditoria("login_rate_limited", utilizador="anonimo")
        flash("Demasiadas tentativas. Aguarde alguns minutos.", "danger")
        return render_template("login.html"), 429

    username = request.form.get("username", "").strip()[:64]
    password = request.form.get("password", "")[:256]
    totp_input = request.form.get("totp", "").strip()

    with db() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    password_ok = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
    if user is None or not password_ok or not user["active"]:
        return _login_falhado(user, ip, username, "credenciais")
    if user["locked_until"] > time.time():
        LIMITE_LOGIN_IP.falha(ip)
        registar_auditoria("login_falhado",
                           f"user={limpar_log(username, 64)!r} motivo=conta_bloqueada",
                           utilizador="anonimo")
        flash("Credenciais inválidas ou conta temporariamente bloqueada.", "danger")
        return render_template("login.html"), 401

    passo = None
    if user["totp_enabled"]:
        if not totp_input:
            flash("Introduza o código MFA.", "warning")
            return render_template("login.html"), 401
        passo = verificar_totp(decifrar(user["totp_secret"]), totp_input, user["totp_last_step"])
        if passo is None:
            return _login_falhado(user, ip, username, "mfa")

    LIMITE_LOGIN_IP.limpar(ip)
    session.clear()
    session.update(logged_in=True, uid=user["id"], tv=user["token_version"],
                   login_ts=time.time())
    with db() as conn:
        conn.execute(
            "UPDATE users SET last_login = ?, failed_attempts = 0, locked_until = 0, "
            "totp_last_step = CASE WHEN ? IS NULL THEN totp_last_step ELSE ? END WHERE id = ?",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), passo, passo, user["id"]))
    registar_auditoria("login_sucesso", f"mfa={bool(user['totp_enabled'])}",
                       utilizador=user["username"])
    return redirect(url_for("index"))


@app.route("/logout", methods=["POST"])
def logout():
    if g.user is not None:
        registar_auditoria("logout")
    session.clear()
    flash("Sessão encerrada.", "info")
    return redirect(url_for("login"))


@app.route("/mfa_setup", methods=["GET", "POST"])
@requer()
def mfa_setup():
    if g.user["totp_enabled"]:
        flash("O MFA já está ativo. Para o repor, peça a um administrador.", "info")
        return redirect(url_for("index"))
    if request.method == "POST":
        if LIMITE_OPERACOES_SENSIVEIS.bloqueado(f"mfa:{g.user['id']}"):
            abort(429)
        with db() as conn:
            pendente = conn.execute("SELECT secret_enc, expires FROM mfa_pending WHERE uid=?",
                                    (g.user["id"],)).fetchone()
        segredo = (decifrar(pendente["secret_enc"]) if pendente and
                   pendente["expires"] > time.time() else "")
        passo = verificar_totp(segredo, request.form.get("totp", "").strip(), 0)
        if passo is None:
            LIMITE_OPERACOES_SENSIVEIS.falha(f"mfa:{g.user['id']}")
            flash("Código inválido. Tente novamente.", "danger")
            return redirect(url_for("mfa_setup"))
        with db() as conn:
            conn.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1, totp_last_step = ? "
                         "WHERE id = ?", (cifrar(segredo), passo, g.user["id"]))
            conn.execute("DELETE FROM mfa_pending WHERE uid=?", (g.user["id"],))
        LIMITE_OPERACOES_SENSIVEIS.limpar(f"mfa:{g.user['id']}")
        registar_auditoria("mfa_ativado")
        flash("MFA ativado com sucesso.", "success")
        return redirect(url_for("index"))

    with db() as conn:
        pendente = conn.execute("SELECT secret_enc, expires FROM mfa_pending WHERE uid=?",
                                (g.user["id"],)).fetchone()
        if pendente and pendente["expires"] > time.time():
            segredo = decifrar(pendente["secret_enc"])
        else:
            segredo = pyotp.random_base32()
            conn.execute("INSERT OR REPLACE INTO mfa_pending(uid, secret_enc, expires) VALUES (?, ?, ?)",
                         (g.user["id"], cifrar(segredo), time.time() + 600))
    uri = pyotp.TOTP(segredo).provisioning_uri(name=g.user["username"],
                                               issuer_name="Gestor FortiGate")
    qr_data_uri = gerar_qr_data_uri(uri)
    return render_template("mfa_setup.html", secret=segredo, uri=uri, qr_data_uri=qr_data_uri)


@app.route("/change_password", methods=["POST"])
@requer()
def change_password():
    chave = f"pw:{g.user['id']}"
    if LIMITE_OPERACOES_SENSIVEIS.bloqueado(chave):
        abort(429)
    atual = request.form.get("current_password", "")[:256]
    nova = request.form.get("new_password", "")
    conf = request.form.get("confirm_password", "")

    if not check_password_hash(g.user["password_hash"], atual):
        LIMITE_OPERACOES_SENSIVEIS.falha(chave)
        registar_auditoria("password_alteracao_falhada")
        flash("Palavra-passe atual incorreta.", "danger")
        return redirect(url_for("index"))
    erro = validar_password(nova, g.user["username"], atual)
    if erro is None and nova != conf:
        erro = "A confirmação não coincide com a nova palavra-passe."
    if erro:
        flash(erro, "warning")
        return redirect(url_for("index"))

    nova_versao = g.user["token_version"] + 1
    with db() as conn:
        conn.execute("UPDATE users SET password_hash = ?, must_change_password = 0, "
                     "token_version = ? WHERE id = ?",
                     (generate_password_hash(nova), nova_versao, g.user["id"]))
    session["tv"] = nova_versao
    LIMITE_OPERACOES_SENSIVEIS.limpar(chave)
    registar_auditoria("password_alterada")
    flash("Palavra-passe atualizada. As outras sessões foram terminadas.", "success")
    return redirect(url_for("index"))


# =============================================================================
# 12. ROTAS — IoCs
# =============================================================================

@app.route("/")
@requer(*PERM_LEITURA)
def index():
    pend = pendencias(g.user)
    if pend:
        return render_template("index.html", pend=pend)
    try:
        pagina = max(1, int(request.args.get("pagina", "1")))
    except ValueError:
        pagina = 1
    with db() as conn:
        total = conn.execute("SELECT COUNT(*) AS c FROM iocs").fetchone()["c"]
        paginas = max(1, -(-total // PAGE_SIZE))
        pagina = min(pagina, paginas)
        items = conn.execute(
            "SELECT id, value, type, source, obj_name, created_at FROM iocs "
            "ORDER BY id DESC LIMIT ? OFFSET ?", (PAGE_SIZE, (pagina - 1) * PAGE_SIZE)).fetchall()
        settings = get_settings(conn)
    return render_template("index.html", pend=[], items=items, total=total,
                           pagina=pagina, paginas=paginas, settings=settings)


@app.route("/add", methods=["POST"])
@requer(*PERM_OPERACAO)
def add():
    raw_texto = request.form.get("raw_list", "")
    ficheiro = request.files.get("ioc_file")
    texto_ficheiro, nome_ficheiro, erro_ficheiro = ler_ficheiro_iocs(ficheiro)

    if erro_ficheiro:
        registar_auditoria("upload_iocs_rejeitado", f"motivo={erro_ficheiro}")
        flash(erro_ficheiro, "danger")
        return redirect(url_for("index"))

    combinado = "\n".join(parte for parte in (raw_texto, texto_ficheiro) if parte.strip())
    if not combinado.strip() or len(combinado) > MAX_RAW_CHARS:
        flash("Indique uma lista de IoCs (texto ou ficheiro) dentro do limite permitido.", "warning")
        return redirect(url_for("index"))

    source = re.sub(r"[^A-Za-z0-9 _.\-]", "", request.form.get("source", "CNCS"))[:64].strip() or "CNCS"

    adicionados = ignorados = 0
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        s = get_settings(conn)
        try:
            inicio = max(1, int(s["next_index"]))
        except ValueError:
            inicio = 1
        iocs, proximo, rejeitados = normalizar_e_extrair(
            combinado, s["dns_format"], s["ip_format"], inicio)
        for valor, tipo, nome in iocs:
            try:
                conn.execute("INSERT INTO iocs (value, type, source, obj_name, created_by) "
                             "VALUES (?, ?, ?, ?, ?)", (valor, tipo, source, nome, g.user["username"]))
                adicionados += 1
            except sqlite3.IntegrityError:
                ignorados += 1
        guardar_setting(conn, "next_index", str(proximo))

    detalhe_ficheiro = f" ficheiro={nome_ficheiro!r}" if nome_ficheiro else ""
    registar_auditoria(
        "add_iocs",
        f"fonte={source!r}{detalhe_ficheiro} add={adicionados} dup={ignorados} rej={len(rejeitados)}",
    )
    msg = f"{adicionados} IoC(s) guardado(s)."
    if nome_ficheiro:
        msg += f" Ficheiro processado: {nome_ficheiro}."
    if ignorados:
        msg += f" {ignorados} já existiam."
    if rejeitados:
        exemplos = "; ".join(f"{v} ({m})" for v, m in rejeitados[:3])
        msg += f" {len(rejeitados)} rejeitado(s): {exemplos}."
    flash(msg, "success" if adicionados else "warning")
    return redirect(url_for("index"))


@app.route("/delete/<int:item_id>", methods=["POST"])
@requer(*PERM_OPERACAO)
def delete(item_id):
    with db() as conn:
        n = conn.execute("DELETE FROM iocs WHERE id = ?", (item_id,)).rowcount
    registar_auditoria("delete_ioc", f"id={item_id} removidos={n}")
    flash("Registo removido (não remove o objeto da FortiGate)." if n else "Registo não encontrado.",
          "info" if n else "warning")
    return redirect(url_for("index"))


@app.route("/clear_all", methods=["POST"])
@requer(*PERM_ADMIN)
def clear_all():
    with db() as conn:
        n = conn.execute("DELETE FROM iocs").rowcount
    registar_auditoria("clear_all", f"removidos={n}")
    flash(f"{n} registo(s) apagado(s) (a FortiGate não é afetada).", "info")
    return redirect(url_for("index"))


@app.route("/export")
@requer(*PERM_LEITURA)
def export_regras():
    with db() as conn:
        dns = conn.execute("SELECT obj_name FROM iocs WHERE type = 'DOMAIN' ORDER BY id").fetchall()
        ips = conn.execute("SELECT obj_name FROM iocs WHERE type = 'IP' ORDER BY id").fetchall()
    linhas = ["=== REGRAS DE BLOQUEIO ===", "", "--- DOMÍNIOS ---"]
    linhas += [r["obj_name"] for r in dns] + ["", "--- IPs ---"] + [r["obj_name"] for r in ips]
    registar_auditoria("export_regras", f"n={len(dns) + len(ips)}")
    return Response("\n".join(linhas) + "\n", mimetype="text/plain",
                    headers={"Content-Disposition": "attachment; filename=regras_bloqueio.txt"})


@app.route("/settings", methods=["POST"])
@requer(*PERM_ADMIN)
def update_settings():
    dns_format = request.form.get("dns_format", "").strip()
    ip_format = request.form.get("ip_format", "").strip()
    if not formato_valido(dns_format) or not formato_valido(ip_format):
        flash("Formato inválido: use apenas {value}, {value_us} ou {index} (pelo menos "
              "{value} ou {value_us}), até 79 carateres.", "warning")
        return redirect(url_for("index"))
    with db() as conn:
        guardar_setting(conn, "dns_format", dns_format)
        guardar_setting(conn, "ip_format", ip_format)
    registar_auditoria("settings_atualizadas", f"dns={dns_format!r} ip={ip_format!r}")
    flash("Formato atualizado. Aplica-se aos novos IoCs.", "success")
    return redirect(url_for("index"))


# =============================================================================
# 13. ROTA — SINCRONIZAÇÃO FORTIGATE
# =============================================================================

_SYNC_LOCK = threading.Lock()


@app.route("/sync", methods=["POST"])
@requer(*PERM_OPERACAO)
def sync():
    host = request.form.get("host", "")
    user = request.form.get("user", "").strip()
    password = request.form.get("password", "")[:256]
    vdom = request.form.get("vdom", "root").strip()
    group_name = request.form.get("group_name", "").strip()
    policy_name = request.form.get("policy_name", "").strip()
    verificar_tls = request.form.get("verify_ssl") == "1"

    if not user or not password or len(user) > 64 or _CTRL.search(user):
        flash("Indique o utilizador e a palavra-passe da FortiGate.", "warning")
        return redirect(url_for("index"))
    if not (_NOME_VDOM.match(vdom) and _NOME_OBJ.match(group_name) and _NOME_OBJ.match(policy_name)):
        flash("VDOM, grupo ou política com nome inválido (use letras, números, espaços, . _ -).", "warning")
        return redirect(url_for("index"))
    if not verificar_tls and not ALLOW_INSECURE_TLS:
        flash("A verificação do certificado TLS é obrigatória neste ambiente "
              "(use FORTIGATE_CA_BUNDLE para CAs internas).", "danger")
        return redirect(url_for("index"))

    if not DEMO_MODE:
        if not ENABLE_LIVE_SYNC:
            registar_auditoria("sync_bloqueado", "Sincronização real desativada")
            abort(403, description="Sincronização real desativada")
        if request.form.get("confirm_live") != "SINCRONIZAR":
            flash("Confirme a operação real escrevendo SINCRONIZAR.", "warning")
            return redirect(url_for("index"))
        if not FORTIGATE_ALLOWED_HOSTS:
            flash("Defina FORTIGATE_ALLOWED_HOSTS para sincronização real.", "danger")
            return redirect(url_for("index"))
        try:
            ipaddress.IPv4Address(host.split(":", 1)[0])
        except ValueError:
            flash("Em modo real utilize IP IPv4 literal autorizado; DNS não é permitido.", "danger")
            return redirect(url_for("index"))

    base_url, erro = validar_destino_fortigate(host)
    if erro:
        registar_auditoria("sync_destino_rejeitado", f"host={limpar_log(host, 80)!r} motivo={erro}")
        flash(erro, "danger")
        return redirect(url_for("index"))

    if not _SYNC_LOCK.acquire(blocking=False):
        flash("Já existe uma sincronização em curso. Aguarde.", "warning")
        return redirect(url_for("index"))
    try:
        registar_auditoria("sync_iniciado",
                           f"destino={base_url} vdom={vdom} tls_verify={verificar_tls} demo={DEMO_MODE}")
        if DEMO_MODE:
            ok, logs = sincronizar_simulado(base_url)
        else:
            verify = (FORTIGATE_CA_BUNDLE or True) if verificar_tls else False
            ok, logs = sincronizar_fortigate(base_url, user, password, vdom,
                                             group_name, policy_name, verify)
    finally:
        _SYNC_LOCK.release()
    registar_auditoria("sync_concluido", f"destino={base_url} ok={ok}")
    return render_template("sync_result.html", ok=ok, logs=logs[:500])


# =============================================================================
# 14. ROTAS — ADMINISTRAÇÃO (apenas perfil admin)
# =============================================================================

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{3,64}$")


def _render_admin_users(nova_pw=None):
    with db() as conn:
        users = conn.execute("SELECT * FROM users ORDER BY username").fetchall()
    return render_template("admin_users.html", users=users, roles=ROLES,
                           nova_pw=nova_pw, agora=time.time())


@app.route("/admin/users")
@requer(*PERM_ADMIN)
def admin_users():
    return _render_admin_users()


@app.route("/admin/users/criar", methods=["POST"])
@requer(*PERM_ADMIN)
def admin_user_criar():
    username = request.form.get("username", "").strip()
    role = request.form.get("role", "")
    if not _USERNAME_RE.match(username) or role not in ROLES:
        flash("Nome de utilizador ou perfil inválido.", "warning")
        return redirect(url_for("admin_users"))
    temporaria = secrets.token_urlsafe(14)
    try:
        with db() as conn:
            conn.execute("INSERT INTO users (username, password_hash, role, must_change_password) "
                         "VALUES (?, ?, ?, 1)", (username, generate_password_hash(temporaria), role))
    except sqlite3.IntegrityError:
        flash("Esse utilizador já existe.", "warning")
        return redirect(url_for("admin_users"))
    registar_auditoria("user_criado", f"alvo={username!r} role={role}")
    return _render_admin_users(nova_pw=(username, temporaria))


@app.route("/admin/users/<int:uid>/acao", methods=["POST"])
@requer(*PERM_ADMIN)
def admin_user_acao(uid):
    acao = request.form.get("acao", "")
    if uid == g.user["id"]:
        flash("Não pode alterar a sua própria conta aqui (use 'Alterar palavra-passe').", "warning")
        return redirect(url_for("admin_users"))
    nova_pw = None
    with db() as conn:
        conn.execute("BEGIN IMMEDIATE")
        alvo = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        if alvo is None:
            abort(404)
        if acao == "role":
            role = request.form.get("role", "")
            if role not in ROLES:
                abort(400)
            conn.execute("UPDATE users SET role = ?, token_version = token_version + 1 "
                         "WHERE id = ?", (role, uid))
            detalhe = f"role={role}"
        elif acao == "toggle_active":
            novo = 0 if alvo["active"] else 1
            conn.execute("UPDATE users SET active = ?, token_version = token_version + 1 "
                         "WHERE id = ?", (novo, uid))
            detalhe = f"active={novo}"
        elif acao == "reset_mfa":
            conn.execute("UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_last_step = 0, "
                         "token_version = token_version + 1 WHERE id = ?", (uid,))
            detalhe = ""
        elif acao == "reset_password":
            temporaria = secrets.token_urlsafe(14)
            conn.execute("UPDATE users SET password_hash = ?, must_change_password = 1, "
                         "failed_attempts = 0, locked_until = 0, token_version = token_version + 1 "
                         "WHERE id = ?", (generate_password_hash(temporaria), uid))
            nova_pw = (alvo["username"], temporaria)
            detalhe = ""
        else:
            abort(400)
    registar_auditoria(f"user_{acao}", f"alvo={alvo['username']!r} {detalhe}".strip())
    if nova_pw:
        return _render_admin_users(nova_pw=nova_pw)
    flash("Alteração aplicada. As sessões ativas desse utilizador foram revogadas.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/audit")
@requer(*PERM_ADMIN)
def admin_audit():
    ok, n, falha_id = verificar_cadeia_auditoria()
    with db() as conn:
        eventos = conn.execute("SELECT * FROM audit_events ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("admin_audit.html", eventos=eventos, cadeia_ok=ok,
                           n_eventos=n, falha_id=falha_id)


# =============================================================================
# 15. ERROS (mensagens genéricas — sem fugas de informação)
# =============================================================================

_MENSAGENS_HTTP = {
    400: "Pedido inválido ou sessão expirada. Volte a abrir a página e tente novamente "
         "(em testes locais sem HTTPS, defina FLASK_COOKIE_SECURE=false).",
    403: "Não tem permissões para esta operação.",
    404: "Recurso não encontrado.",
    405: "Método não permitido.",
    413: "Pedido demasiado grande.",
    429: "Demasiados pedidos. Aguarde alguns minutos.",
}


@app.errorhandler(HTTPException)
def _erro_http(e):
    codigo = e.code or 500
    msg = (e.description if codigo == 403 and e.description == "Sincronização real desativada"
           else _MENSAGENS_HTTP.get(codigo, "Não foi possível concluir o pedido."))
    return render_template("erro.html", codigo=codigo, mensagem=msg), codigo


@app.errorhandler(Exception)
def _erro_interno(e):
    logger.exception("Erro interno não tratado: %s", limpar_log(e))
    return render_template("erro.html", codigo=500,
                           mensagem="Erro interno. Contacte o administrador."), 500


# =============================================================================
# 16. ARRANQUE
# =============================================================================

init_db()

if __name__ == "__main__":
    contexto_tls = None
    cert, chave = os.getenv("LOCAL_TLS_CERT"), os.getenv("LOCAL_TLS_KEY")
    if cert and chave:
        contexto_tls = (cert, chave)
    elif os.getenv("LOCAL_TLS", "").lower() == "adhoc":
        contexto_tls = "adhoc"
    elif COOKIE_SECURE:
        logger.warning("A arrancar em HTTP com FLASK_COOKIE_SECURE=true: o browser não vai "
                       "guardar o cookie de sessão. Use LOCAL_TLS=adhoc ou "
                       "FLASK_COOKIE_SECURE=false (apenas para testes locais).")
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=_env_int("PORT", 5000, 1),
            debug=False, ssl_context=contexto_tls)
