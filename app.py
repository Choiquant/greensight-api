"""
Greensight Dashboard — Backend Produção
Deploy: Railway / Render / qualquer PaaS
"""

import os, json, sqlite3, secrets, hashlib, base64, time
from datetime import datetime, date, timedelta
from decimal import Decimal
from functools import wraps
from flask import Flask, jsonify, request, g
from flask_cors import CORS
import pymysql, pymysql.cursors
import jwt
import bcrypt

# ============================================================
# CONFIG
# ============================================================
app = Flask(__name__)

# CORS — aceita frontend do Vercel
FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:3000")
CORS(app, resources={r"/api/*": {
    "origins": [FRONTEND_URL, "http://localhost:3000"],
    "supports_credentials": True,
    "allow_headers": ["Content-Type", "Authorization"]
}})

SECRET_KEY = os.getenv("SECRET_KEY", secrets.token_hex(32))
JWT_SECRET = os.getenv("JWT_SECRET", secrets.token_hex(32))
ADMIN_DB = os.getenv("ADMIN_DB", "admin.db")
app.secret_key = SECRET_KEY

# Rate limiting simples (em produção usar Redis)
login_attempts = {}  # ip -> (count, first_attempt_time)

# ============================================================
# ADMIN DB
# ============================================================
def get_admin_db():
    if "admin_db" not in g:
        g.admin_db = sqlite3.connect(ADMIN_DB)
        g.admin_db.row_factory = sqlite3.Row
    return g.admin_db

@app.teardown_appcontext
def close_admin_db(exc):
    db = g.pop("admin_db", None)
    if db: db.close()

def init_admin_db():
    conn = sqlite3.connect(ADMIN_DB)
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, name TEXT, email TEXT, role TEXT DEFAULT 'user',
            active INTEGER DEFAULT 1, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS tenants (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            company_name TEXT NOT NULL, db_host TEXT NOT NULL, db_port INTEGER DEFAULT 3306,
            db_user TEXT NOT NULL, db_password TEXT NOT NULL, db_name TEXT NOT NULL,
            active INTEGER DEFAULT 1, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id));
        CREATE TABLE IF NOT EXISTS integrations (
            id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER NOT NULL,
            service TEXT NOT NULL, credentials TEXT NOT NULL,
            active INTEGER DEFAULT 1, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(tenant_id, service),
            FOREIGN KEY (tenant_id) REFERENCES tenants(id));
    """)
    conn.commit(); conn.close()

# ============================================================
# AUTH — bcrypt + JWT
# ============================================================
def hash_pw(password):
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12)).decode('utf-8')

def check_pw(password, hashed):
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def make_token(user_id, tenant_id, company, db_config, expires_hours=12):
    payload = {
        "user_id": user_id, "tenant_id": tenant_id, "company": company,
        "db": db_config,
        "exp": datetime.utcnow() + timedelta(hours=expires_hours),
        "iat": datetime.utcnow()
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

def decode_token(token):
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        t = request.headers.get("Authorization", "").replace("Bearer ", "")
        if not t:
            return jsonify({"error": "Não autorizado."}), 401
        payload = decode_token(t)
        if not payload:
            return jsonify({"error": "Sessão expirada."}), 401
        g.db_config = payload["db"]
        g.tenant_id = payload["tenant_id"]
        g.company_name = payload["company"]
        g.user_id = payload["user_id"]
        return f(*args, **kwargs)
    return decorated

def rate_limit_check(ip, max_attempts=5, window_seconds=300):
    now = time.time()
    if ip in login_attempts:
        count, first = login_attempts[ip]
        if now - first > window_seconds:
            login_attempts[ip] = (1, now)
            return True
        if count >= max_attempts:
            return False
        login_attempts[ip] = (count + 1, first)
    else:
        login_attempts[ip] = (1, now)
    return True

def get_db():
    c = g.db_config
    return pymysql.connect(
        host=c["host"], port=c["port"], user=c["user"],
        password=c["password"], database=c["database"],
        charset="utf8mb4", cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=10, read_timeout=30
    )

def json_serial(obj):
    if isinstance(obj, (datetime, date)): return obj.isoformat()
    if isinstance(obj, Decimal): return float(obj)
    raise TypeError(f"Type {type(obj)} not serializable")

def query_db(sql, params=None):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute(sql, params or ())
            return json.loads(json.dumps(cur.fetchall(), default=json_serial))
    finally:
        conn.close()

# ============================================================
# AUTH ENDPOINTS
# ============================================================
@app.route("/api/auth/login", methods=["POST"])
def login():
    ip = request.remote_addr
    if not rate_limit_check(ip):
        return jsonify({"error": "Muitas tentativas. Aguarde 5 minutos."}), 429
    data = request.get_json()
    u, p = data.get("username", "").strip(), data.get("password", "")
    if not u or not p:
        return jsonify({"error": "Preencha usuário e senha."}), 400
    db = get_admin_db()
    user = db.execute("SELECT * FROM users WHERE username=? AND active=1", (u,)).fetchone()
    if not user or not check_pw(p, user["password_hash"]):
        return jsonify({"error": "Usuário ou senha incorretos."}), 401
    tenant = db.execute("SELECT * FROM tenants WHERE user_id=? AND active=1", (user["id"],)).fetchone()
    if not tenant:
        return jsonify({"error": "Nenhuma empresa vinculada."}), 403
    # Test MySQL connection
    try:
        tc = pymysql.connect(host=tenant["db_host"], port=tenant["db_port"],
            user=tenant["db_user"], password=tenant["db_password"],
            database=tenant["db_name"], connect_timeout=5)
        tc.close()
    except Exception as e:
        return jsonify({"error": f"Erro ao conectar banco: {e}"}), 500
    db_config = {
        "host": tenant["db_host"], "port": tenant["db_port"],
        "user": tenant["db_user"], "password": tenant["db_password"],
        "database": tenant["db_name"]
    }
    token = make_token(user["id"], tenant["id"], tenant["company_name"], db_config)
    # Clear login attempts on success
    login_attempts.pop(ip, None)
    return jsonify({
        "token": token,
        "user": {"id": user["id"], "username": user["username"], "name": user["name"], "role": user["role"]},
        "company": tenant["company_name"]
    })

@app.route("/api/auth/logout", methods=["POST"])
def logout():
    return jsonify({"status": "ok"})

@app.route("/api/auth/me")
def auth_me():
    t = request.headers.get("Authorization", "").replace("Bearer ", "")
    if t:
        payload = decode_token(t)
        if payload:
            return jsonify({"authenticated": True, "company": payload["company"]})
    return jsonify({"authenticated": False}), 401

@app.route("/api/admin/setup", methods=["POST"])
def admin_setup():
    data = request.get_json()
    for f in ["username","password","company_name","db_host","db_user","db_password","db_name"]:
        if not data.get(f):
            return jsonify({"error": f"Campo '{f}' obrigatório."}), 400
    db = get_admin_db()
    if db.execute("SELECT id FROM users WHERE username=?", (data["username"],)).fetchone():
        return jsonify({"error": "Usuário já existe."}), 409
    cur = db.execute(
        "INSERT INTO users (username,password_hash,name,email,role) VALUES (?,?,?,?,?)",
        (data["username"], hash_pw(data["password"]), data.get("name",""), data.get("email",""), "admin")
    )
    db.execute(
        "INSERT INTO tenants (user_id,company_name,db_host,db_port,db_user,db_password,db_name) VALUES (?,?,?,?,?,?,?)",
        (cur.lastrowid, data["company_name"], data["db_host"], data.get("db_port",3306),
         data["db_user"], data["db_password"], data["db_name"])
    )
    db.commit()
    return jsonify({"status": "ok", "message": f"Usuário '{data['username']}' criado."})

# ============================================================
# FILTERS
# ============================================================
def build_filters(req, va="v"):
    c, p = [], []
    loja = req.args.get("loja")
    if loja and loja != "todas": c.append(f"{va}.idloja=%s"); p.append(int(loja))
    di = req.args.get("data_inicio")
    if di: c.append(f"{va}.data>=%s"); p.append(di)
    df = req.args.get("data_fim")
    if df: c.append(f"{va}.data<=%s"); p.append(df)
    cor = req.args.get("cor")
    if cor: c.append("e.idcor=%s"); p.append(cor)
    cat = req.args.get("categoria")
    if cat: c.append("p.idcategoria=%s"); p.append(cat)
    material = req.args.get("material")
    if material: c.append("p.idmodelo=%s"); p.append(material)
    prod = req.args.get("produto")
    if prod: c.append("p.id=%s"); p.append(prod)
    vend = req.args.get("vendedor")
    if vend: c.append(f"{va}.idvendedor=%s"); p.append(vend)
    cli = req.args.get("cliente")
    if cli: c.append(f"{va}.idcliente=%s"); p.append(cli)
    return " AND ".join(c) if c else "1=1", p

def build_filters_simple(req, va="v"):
    c, p = [], []
    loja = req.args.get("loja")
    if loja and loja != "todas": c.append(f"{va}.idloja=%s"); p.append(int(loja))
    di = req.args.get("data_inicio")
    if di: c.append(f"{va}.data>=%s"); p.append(di)
    df = req.args.get("data_fim")
    if df: c.append(f"{va}.data<=%s"); p.append(df)
    vend = req.args.get("vendedor")
    if vend: c.append(f"{va}.idvendedor=%s"); p.append(vend)
    cli = req.args.get("cliente")
    if cli: c.append(f"{va}.idcliente=%s"); p.append(cli)
    return " AND ".join(c) if c else "1=1", p

# ============================================================
# HEALTH
# ============================================================
@app.route("/api/health")
def health_public():
    return jsonify({"status": "ok", "service": "greensight-api"})

@app.route("/api/health/db")
@require_auth
def health_db():
    try:
        conn = get_db(); conn.close()
        return jsonify({"status": "ok", "company": g.company_name})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500

# ============================================================
# VENDAS
# ============================================================
@app.route("/api/vendas/mensal")
@require_auth
def vendas_mensal():
    f, p = build_filters_simple(request)
    return jsonify(query_db(f"""
        SELECT DATE_FORMAT(v.data,'%%Y-%%m') AS mes, COUNT(DISTINCT v.idvenda) AS qtd_vendas,
        ROUND(SUM(v.total),2) AS faturamento_bruto, ROUND(SUM(v.liquido),2) AS faturamento_liquido,
        ROUND(SUM(v.total)-SUM(v.liquido),2) AS desconto_total, ROUND(SUM(v.quantidade),0) AS volume_pecas,
        ROUND(AVG(v.total),2) AS ticket_medio, COUNT(DISTINCT v.idcliente) AS clientes_unicos
        FROM venda v WHERE v.operacao='V' AND {f} GROUP BY mes ORDER BY mes""", p))

@app.route("/api/vendas/diario")
@require_auth
def vendas_diario():
    f, p = build_filters_simple(request)
    return jsonify(query_db(f"""
        SELECT DATE_FORMAT(v.data,'%%Y-%%m-%%d') AS dia, COUNT(DISTINCT v.idvenda) AS qtd_vendas,
        ROUND(SUM(v.total),2) AS faturamento_bruto, ROUND(SUM(v.liquido),2) AS faturamento_liquido,
        ROUND(SUM(v.quantidade),0) AS volume_pecas
        FROM venda v WHERE v.operacao='V' AND {f} GROUP BY dia ORDER BY dia""", p))

@app.route("/api/vendas/por-produto")
@require_auth
def vendas_por_produto():
    f, p = build_filters(request)
    lim = request.args.get("limit", 50, type=int); p.append(lim)
    return jsonify(query_db(f"""
        SELECT p.id AS produto_id, p.descricao AS produto_nome, p.idcategoria AS categoria,
        p.idmodelo AS material, COUNT(i.dbid) AS qtd_vendas,
        ROUND(SUM(i.quant),0) AS volume_total, ROUND(SUM(i.total),2) AS faturamento_total,
        ROUND(AVG(i.preco),2) AS preco_medio
        FROM item i JOIN venda v ON i.idvenda=v.idvenda AND i.idloja=v.idloja
        JOIN estoque e ON i.idestoque=e.id AND i.idloja=e.idloja
        JOIN produto p ON e.referencia=p.id
        WHERE v.operacao='V' AND i.oper='V' AND {f}
        GROUP BY p.id,p.descricao,p.idcategoria,p.idmodelo
        ORDER BY faturamento_total DESC LIMIT %s""", p))

@app.route("/api/vendas/por-cor")
@require_auth
def vendas_por_cor():
    f, p = build_filters(request)
    return jsonify(query_db(f"""
        SELECT e.idcor AS cor, COUNT(i.dbid) AS qtd_vendas, ROUND(SUM(i.quant),0) AS volume_total,
        ROUND(SUM(i.total),2) AS faturamento_total
        FROM item i JOIN venda v ON i.idvenda=v.idvenda AND i.idloja=v.idloja
        JOIN estoque e ON i.idestoque=e.id AND i.idloja=e.idloja
        JOIN produto p ON e.referencia=p.id
        WHERE i.oper='V' AND v.operacao='V' AND {f} GROUP BY e.idcor ORDER BY faturamento_total DESC""", p))

@app.route("/api/vendas/por-categoria")
@require_auth
def vendas_por_categoria():
    f, p = build_filters(request)
    return jsonify(query_db(f"""
        SELECT p.idcategoria AS categoria, COUNT(i.dbid) AS qtd_vendas,
        ROUND(SUM(i.quant),0) AS volume_total, ROUND(SUM(i.total),2) AS faturamento_total
        FROM item i JOIN venda v ON i.idvenda=v.idvenda AND i.idloja=v.idloja
        JOIN estoque e ON i.idestoque=e.id AND i.idloja=e.idloja
        JOIN produto p ON e.referencia=p.id
        WHERE i.oper='V' AND v.operacao='V' AND {f} GROUP BY p.idcategoria ORDER BY faturamento_total DESC""", p))

@app.route("/api/vendas/por-material")
@require_auth
def vendas_por_material():
    f, p = build_filters(request)
    return jsonify(query_db(f"""
        SELECT p.idmodelo AS material, COUNT(i.dbid) AS qtd_vendas,
        ROUND(SUM(i.quant),0) AS volume_total, ROUND(SUM(i.total),2) AS faturamento_total
        FROM item i JOIN venda v ON i.idvenda=v.idvenda AND i.idloja=v.idloja
        JOIN estoque e ON i.idestoque=e.id AND i.idloja=e.idloja
        JOIN produto p ON e.referencia=p.id
        WHERE i.oper='V' AND v.operacao='V' AND p.idmodelo IS NOT NULL AND p.idmodelo!='' AND {f}
        GROUP BY p.idmodelo ORDER BY faturamento_total DESC""", p))

@app.route("/api/vendas/forma-pagamento")
@require_auth
def vendas_forma_pagamento():
    f, p = build_filters_simple(request)
    return jsonify(query_db(f"""
        SELECT pl.tipo AS forma_pagamento, COUNT(DISTINCT v.idvenda) AS qtd_vendas,
        ROUND(SUM(v.total),2) AS faturamento
        FROM venda v LEFT JOIN plano pl ON v.idplano=pl.id AND v.idloja=pl.idloja
        WHERE v.operacao='V' AND {f} GROUP BY pl.tipo ORDER BY faturamento DESC""", p))

@app.route("/api/vendas/devolucoes")
@require_auth
def devolucoes():
    f, p = build_filters(request)
    return jsonify(query_db(f"""
        SELECT p.id AS produto_id, p.descricao AS produto_nome, p.idcategoria AS categoria,
        ROUND(SUM(i.quant),0) AS volume_devolvido, ROUND(SUM(i.total),2) AS valor_devolvido
        FROM item i JOIN venda v ON i.idvenda=v.idvenda AND i.idloja=v.idloja
        JOIN estoque e ON i.idestoque=e.id AND i.idloja=e.idloja
        JOIN produto p ON e.referencia=p.id
        WHERE (v.operacao='D' OR i.oper='D') AND {f}
        GROUP BY p.id,p.descricao,p.idcategoria ORDER BY valor_devolvido DESC LIMIT 30""", p))

# ============================================================
# TENDÊNCIAS
# ============================================================
@app.route("/api/tendencia/categoria")
@require_auth
def tendencia_categoria():
    f, p = build_filters(request)
    return jsonify(query_db(f"""
        SELECT DATE_FORMAT(v.data,'%%Y-%%m') AS mes, p.idcategoria AS categoria,
        ROUND(SUM(i.quant),0) AS volume, ROUND(SUM(i.total),2) AS faturamento
        FROM item i JOIN venda v ON i.idvenda=v.idvenda AND i.idloja=v.idloja
        JOIN estoque e ON i.idestoque=e.id AND i.idloja=e.idloja
        JOIN produto p ON e.referencia=p.id
        WHERE i.oper='V' AND v.operacao='V' AND {f}
        GROUP BY mes,p.idcategoria ORDER BY mes,faturamento DESC""", p))

@app.route("/api/tendencia/cor")
@require_auth
def tendencia_cor():
    f, p = build_filters(request)
    return jsonify(query_db(f"""
        SELECT DATE_FORMAT(v.data,'%%Y-%%m') AS mes, e.idcor AS cor,
        ROUND(SUM(i.quant),0) AS volume, ROUND(SUM(i.total),2) AS faturamento
        FROM item i JOIN venda v ON i.idvenda=v.idvenda AND i.idloja=v.idloja
        JOIN estoque e ON i.idestoque=e.id AND i.idloja=e.idloja
        JOIN produto p ON e.referencia=p.id
        WHERE i.oper='V' AND v.operacao='V' AND {f}
        GROUP BY mes,e.idcor ORDER BY mes,faturamento DESC""", p))

@app.route("/api/tendencia/produto")
@require_auth
def tendencia_produto():
    f, p = build_filters(request)
    return jsonify(query_db(f"""
        SELECT DATE_FORMAT(v.data,'%%Y-%%m') AS mes, p.descricao AS produto_nome,
        ROUND(SUM(i.quant),0) AS volume, ROUND(SUM(i.total),2) AS faturamento
        FROM item i JOIN venda v ON i.idvenda=v.idvenda AND i.idloja=v.idloja
        JOIN estoque e ON i.idestoque=e.id AND i.idloja=e.idloja
        JOIN produto p ON e.referencia=p.id
        WHERE i.oper='V' AND v.operacao='V' AND {f}
        GROUP BY mes,p.descricao ORDER BY mes,faturamento DESC""", p))

@app.route("/api/tendencia/ranking-variacao")
@require_auth
def ranking_variacao():
    f, p = build_filters(request)
    return jsonify(query_db(f"""
        WITH monthly AS (
            SELECT DATE_FORMAT(v.data,'%%Y-%%m') AS mes, p.descricao AS produto_nome,
            ROUND(SUM(i.total),2) AS faturamento
            FROM item i JOIN venda v ON i.idvenda=v.idvenda AND i.idloja=v.idloja
            JOIN estoque e ON i.idestoque=e.id AND i.idloja=e.idloja
            JOIN produto p ON e.referencia=p.id
            WHERE i.oper='V' AND v.operacao='V' AND {f}
            GROUP BY mes, p.descricao),
        ranked AS (SELECT *, RANK() OVER (PARTITION BY mes ORDER BY faturamento DESC) AS posicao FROM monthly),
        with_prev AS (SELECT r.*, LAG(r.posicao) OVER (PARTITION BY r.produto_nome ORDER BY r.mes) AS posicao_anterior
            FROM ranked r WHERE r.posicao<=15)
        SELECT * FROM with_prev ORDER BY mes DESC, posicao ASC""", p))

# ============================================================
# CLIENTES
# ============================================================
@app.route("/api/clientes/top")
@require_auth
def clientes_top():
    f, p = build_filters_simple(request)
    lim = request.args.get("limit", 100, type=int); p.append(lim)
    return jsonify(query_db(f"""
        SELECT c.id AS cliente_id, c.nome AS cliente_nome, c.cidade, c.uf,
        c.tipo AS tipo_pessoa, c.dataultcompra,
        COUNT(DISTINCT v.idvenda) AS qtd_compras, ROUND(SUM(v.total),2) AS total_compras,
        ROUND(SUM(v.liquido),2) AS total_liquido, ROUND(AVG(v.total),2) AS ticket_medio,
        ROUND(SUM(v.quantidade),0) AS pecas_compradas,
        DATEDIFF(CURDATE(), MAX(v.data)) AS dias_sem_compra,
        ROUND(COUNT(DISTINCT v.idvenda)/GREATEST(TIMESTAMPDIFF(YEAR,MIN(v.data),MAX(v.data)),1),1) AS freq_anual
        FROM cliente c JOIN venda v ON c.id=v.idcliente
        WHERE v.operacao='V' AND {f}
        GROUP BY c.id,c.nome,c.cidade,c.uf,c.tipo,c.dataultcompra
        ORDER BY total_compras DESC LIMIT %s""", p))

@app.route("/api/clientes/por-regiao")
@require_auth
def clientes_por_regiao():
    f, p = build_filters_simple(request)
    return jsonify(query_db(f"""
        SELECT c.uf, c.cidade, COUNT(DISTINCT c.id) AS qtd_clientes,
        COUNT(DISTINCT v.idvenda) AS qtd_vendas, ROUND(SUM(v.total),2) AS faturamento,
        ROUND(AVG(v.total),2) AS ticket_medio
        FROM cliente c JOIN venda v ON c.id=v.idcliente
        WHERE v.operacao='V' AND {f} GROUP BY c.uf,c.cidade ORDER BY faturamento DESC""", p))

@app.route("/api/clientes/inativos")
@require_auth
def clientes_inativos():
    dias = request.args.get("dias", 180, type=int)
    lim = request.args.get("limit", 50, type=int)
    return jsonify(query_db("""
        SELECT c.id AS cliente_id, c.nome AS cliente_nome, c.cidade, c.uf,
        c.tipo AS tipo_pessoa, c.celular, c.fone,
        MAX(v.data) AS ultima_compra, DATEDIFF(CURDATE(),MAX(v.data)) AS dias_sem_compra,
        COUNT(DISTINCT v.idvenda) AS total_compras_historico,
        ROUND(SUM(v.total),2) AS faturamento_historico, ROUND(AVG(v.total),2) AS ticket_medio
        FROM cliente c JOIN venda v ON c.id=v.idcliente
        WHERE v.operacao='V'
        GROUP BY c.id,c.nome,c.cidade,c.uf,c.tipo,c.celular,c.fone
        HAVING dias_sem_compra>=%s ORDER BY faturamento_historico DESC LIMIT %s""", (dias, lim)))

@app.route("/api/clientes/<cliente_id>/perfil")
@require_auth
def cliente_perfil(cliente_id):
    cats = query_db("""SELECT p.idcategoria AS categoria, ROUND(SUM(i.total),2) AS faturamento
        FROM item i JOIN venda v ON i.idvenda=v.idvenda AND i.idloja=v.idloja
        JOIN estoque e ON i.idestoque=e.id AND i.idloja=e.idloja JOIN produto p ON e.referencia=p.id
        WHERE v.operacao='V' AND i.oper='V' AND v.idcliente=%s
        GROUP BY p.idcategoria ORDER BY faturamento DESC LIMIT 5""", (cliente_id,))
    cores = query_db("""SELECT e.idcor AS cor, ROUND(SUM(i.total),2) AS faturamento
        FROM item i JOIN venda v ON i.idvenda=v.idvenda AND i.idloja=v.idloja
        JOIN estoque e ON i.idestoque=e.id AND i.idloja=e.idloja
        WHERE v.operacao='V' AND i.oper='V' AND v.idcliente=%s
        GROUP BY e.idcor ORDER BY faturamento DESC LIMIT 5""", (cliente_id,))
    return jsonify({"categorias": cats, "cores": cores})

# ============================================================
# ESTOQUE
# ============================================================
@app.route("/api/estoque/resumo")
@require_auth
def estoque_resumo():
    p = []; cl = []
    loja = request.args.get("loja")
    if loja and loja != "todas": cl.append("e.idloja=%s"); p.append(int(loja))
    extra = ("AND "+" AND ".join(cl)) if cl else ""
    return jsonify(query_db(f"""
        SELECT p.idcategoria AS categoria, e.idcor AS cor, COUNT(e.id) AS qtd_skus,
        ROUND(SUM(e.saldo),0) AS saldo_total
        FROM estoque e JOIN produto p ON e.referencia=p.id
        WHERE e.status='ATIVO' {extra}
        GROUP BY p.idcategoria,e.idcor ORDER BY saldo_total DESC""", p))

@app.route("/api/estoque/alertas")
@require_auth
def estoque_alertas():
    lim = request.args.get("limite", 5, type=int); p = [lim]
    loja = request.args.get("loja"); lc = ""
    if loja and loja != "todas": lc = "AND e.idloja=%s"; p.append(int(loja))
    return jsonify(query_db(f"""
        SELECT e.id AS estoque_id, e.referencia, p.descricao AS produto_nome,
        e.idcor AS cor, e.idtamanho AS tamanho, ROUND(e.saldo,0) AS saldo
        FROM estoque e JOIN produto p ON e.referencia=p.id
        WHERE e.status='ATIVO' AND e.saldo>0 AND e.saldo<=%s {lc}
        ORDER BY e.saldo ASC LIMIT 50""", p))

@app.route("/api/estoque/demanda")
@require_auth
def estoque_demanda():
    p = []; cl = []
    loja = request.args.get("loja")
    if loja and loja != "todas": cl.append("e.idloja=%s"); p.append(int(loja))
    extra = ("AND "+" AND ".join(cl)) if cl else ""
    return jsonify(query_db(f"""
        SELECT p.descricao AS produto_nome, p.idcategoria AS categoria,
        ROUND(SUM(e.saldo),0) AS saldo_atual,
        ROUND(SUM(e.saida)/12,0) AS media_mensal,
        ROUND(CASE WHEN SUM(e.saida)>0 THEN SUM(e.saldo)/(SUM(e.saida)/12)*30 ELSE 999 END,0) AS dias_cobertura,
        CASE WHEN SUM(e.saida)>0 AND SUM(e.saldo)/(SUM(e.saida)/12)*30<=15 THEN 'CRITICO'
            WHEN SUM(e.saida)>0 AND SUM(e.saldo)/(SUM(e.saida)/12)*30<=45 THEN 'ATENCAO'
            WHEN SUM(e.saida)>0 AND SUM(e.saldo)/(SUM(e.saida)/12)*30<=90 THEN 'OK'
            ELSE 'EXCESSO' END AS status_cobertura
        FROM estoque e JOIN produto p ON e.referencia=p.id
        WHERE e.status='ATIVO' AND e.saldo>0 {extra}
        GROUP BY p.descricao,p.idcategoria HAVING media_mensal>0
        ORDER BY dias_cobertura ASC LIMIT 50""", p))

# ============================================================
# VENDEDORAS
# ============================================================
@app.route("/api/vendedoras")
@require_auth
def vendedoras():
    f, p = build_filters_simple(request)
    return jsonify(query_db(f"""
        SELECT vd.id AS vendedor_id, vd.nome AS vendedor_nome, vd.comissao,
        COUNT(DISTINCT v.idvenda) AS qtd_vendas, ROUND(SUM(v.total),2) AS faturamento,
        ROUND(SUM(v.liquido),2) AS faturamento_liquido, ROUND(AVG(v.total),2) AS ticket_medio,
        COUNT(DISTINCT v.idcliente) AS clientes_atendidos, ROUND(SUM(v.quantidade),0) AS pecas_vendidas,
        COUNT(DISTINCT DATE_FORMAT(v.data,'%%Y-%%m')) AS meses_ativos,
        ROUND(SUM(v.total)/GREATEST(COUNT(DISTINCT DATE_FORMAT(v.data,'%%Y-%%m')),1),2) AS fat_mensal,
        ROUND(COUNT(DISTINCT v.idvenda)/GREATEST(COUNT(DISTINCT DATE_FORMAT(v.data,'%%Y-%%m')),1),1) AS vendas_mes,
        ROUND(COUNT(DISTINCT v.idcliente)/GREATEST(COUNT(DISTINCT DATE_FORMAT(v.data,'%%Y-%%m')),1),1) AS clientes_mes
        FROM vendedor vd JOIN venda v ON vd.id=v.idvendedor
        WHERE v.operacao='V' AND {f}
        GROUP BY vd.id,vd.nome,vd.comissao ORDER BY fat_mensal DESC""", p))

# ============================================================
# RECEBÍVEIS
# ============================================================
@app.route("/api/recebiveis/resumo")
@require_auth
def recebiveis_resumo():
    return jsonify(query_db("""
        SELECT CASE WHEN quitado=1 THEN 'RECEBIDO'
        WHEN vencimento<CURDATE() AND (quitado=0 OR quitado IS NULL) THEN 'VENCIDO'
        ELSE 'A_VENCER' END AS status_parcela,
        COUNT(*) AS qtd_parcelas, ROUND(SUM(valor),2) AS valor_total
        FROM parcela WHERE cancelado=0 OR cancelado IS NULL GROUP BY status_parcela"""))

@app.route("/api/recebiveis/mensal")
@require_auth
def recebiveis_mensal():
    return jsonify(query_db("""
        SELECT DATE_FORMAT(vencimento,'%%Y-%%m') AS mes,
        ROUND(SUM(CASE WHEN quitado=1 THEN valor ELSE 0 END),2) AS recebido,
        ROUND(SUM(CASE WHEN quitado=0 AND vencimento>=CURDATE() THEN valor ELSE 0 END),2) AS a_vencer,
        ROUND(SUM(CASE WHEN quitado=0 AND vencimento<CURDATE() THEN valor ELSE 0 END),2) AS vencido
        FROM parcela WHERE (cancelado=0 OR cancelado IS NULL)
        AND vencimento>=DATE_SUB(CURDATE(),INTERVAL 12 MONTH) GROUP BY mes ORDER BY mes"""))

@app.route("/api/recebiveis/por-forma")
@require_auth
def recebiveis_por_forma():
    return jsonify(query_db("""
        SELECT pl.tipo AS forma_pagamento, COUNT(*) AS qtd_parcelas,
        ROUND(SUM(pa.valor),2) AS valor_total,
        ROUND(SUM(CASE WHEN pa.quitado=1 THEN pa.valor ELSE 0 END),2) AS recebido,
        ROUND(SUM(CASE WHEN pa.quitado=0 AND pa.vencimento<CURDATE() THEN pa.valor ELSE 0 END),2) AS vencido
        FROM parcela pa JOIN venda v ON pa.idvenda=v.idvenda AND pa.idloja=v.idloja
        LEFT JOIN plano pl ON v.idplano=pl.id AND v.idloja=pl.idloja
        WHERE pa.cancelado=0 OR pa.cancelado IS NULL GROUP BY pl.tipo ORDER BY valor_total DESC"""))

@app.route("/api/recebiveis/aging")
@require_auth
def recebiveis_aging():
    return jsonify(query_db("""
        SELECT CASE
            WHEN DATEDIFF(CURDATE(),vencimento) BETWEEN 1 AND 30 THEN '01-30 dias'
            WHEN DATEDIFF(CURDATE(),vencimento) BETWEEN 31 AND 60 THEN '31-60 dias'
            WHEN DATEDIFF(CURDATE(),vencimento) BETWEEN 61 AND 90 THEN '61-90 dias'
            WHEN DATEDIFF(CURDATE(),vencimento) BETWEEN 91 AND 120 THEN '91-120 dias'
            WHEN DATEDIFF(CURDATE(),vencimento)>120 THEN '120+ dias'
        END AS faixa, COUNT(*) AS qtd_parcelas, ROUND(SUM(valor),2) AS valor_total
        FROM parcela WHERE (quitado=0 OR quitado IS NULL) AND (cancelado=0 OR cancelado IS NULL)
        AND vencimento<CURDATE() GROUP BY faixa ORDER BY MIN(DATEDIFF(CURDATE(),vencimento))"""))

@app.route("/api/recebiveis/vencidos")
@require_auth
def recebiveis_vencidos():
    lim = request.args.get("limit", 50, type=int)
    return jsonify(query_db("""
        SELECT pa.valor, pa.vencimento, DATEDIFF(CURDATE(),pa.vencimento) AS dias_atraso,
        c.id AS cliente_id, c.nome AS cliente_nome, c.cidade, c.uf, c.celular, c.fone,
        pl.tipo AS forma_pagamento
        FROM parcela pa JOIN venda v ON pa.idvenda=v.idvenda AND pa.idloja=v.idloja
        JOIN cliente c ON v.idcliente=c.id
        LEFT JOIN plano pl ON v.idplano=pl.id AND v.idloja=pl.idloja
        WHERE (pa.quitado=0 OR pa.quitado IS NULL) AND (pa.cancelado=0 OR pa.cancelado IS NULL)
        AND pa.vencimento<CURDATE() ORDER BY dias_atraso DESC LIMIT %s""", (lim,)))

# ============================================================
# DIMENSÕES
# ============================================================
@app.route("/api/lojas")
@require_auth
def lojas():
    return jsonify(query_db("SELECT idloja, loja, fantasia FROM lojas ORDER BY idloja"))

# ============================================================
# RUN
# ============================================================
if __name__ == "__main__":
    init_admin_db()
    port = int(os.getenv("PORT", 5000))
    debug = os.getenv("FLASK_ENV") == "development"
    print(f"\n{'='*55}")
    print(f"  Greensight API — {'DEV' if debug else 'PROD'}")
    print(f"  http://0.0.0.0:{port}")
    print(f"{'='*55}\n")
    app.run(debug=debug, host="0.0.0.0", port=port)
