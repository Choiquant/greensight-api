"""
Cria usuário demo. Roda UMA VEZ antes do deploy:
  pip install bcrypt
  python setup_demo.py
"""
import sqlite3, bcrypt

ADMIN_DB = "admin.db"

def hash_pw(p):
    return bcrypt.hashpw(p.encode('utf-8'), bcrypt.gensalt(rounds=12)).decode('utf-8')

conn = sqlite3.connect(ADMIN_DB)
conn.row_factory = sqlite3.Row

# Garante que as tabelas existem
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

# Remove demo existente
existing = conn.execute("SELECT id FROM users WHERE username='demo'").fetchone()
if existing:
    conn.execute("DELETE FROM tenants WHERE user_id=?", (existing["id"],))
    conn.execute("DELETE FROM users WHERE id=?", (existing["id"],))

# Cria demo
cur = conn.execute(
    "INSERT INTO users (username,password_hash,name,email,role) VALUES (?,?,?,?,?)",
    ("demo", hash_pw("greensight2024"), "Conta Demo", "demo@greensight.com.br", "demo")
)
conn.execute(
    "INSERT INTO tenants (user_id,company_name,db_host,db_port,db_user,db_password,db_name) VALUES (?,?,?,?,?,?,?)",
    (cur.lastrowid, "DEMO STORE", "132.226.243.54", 3306, "daviskai", "davi1234", "0009")
)
conn.commit()
conn.close()

print()
print("=" * 50)
print("  DEMO USER CRIADO (bcrypt)")
print("=" * 50)
print("  Login:  demo")
print("  Senha:  greensight2024")
print("  Empresa: DEMO STORE")
print()
