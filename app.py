from flask import Flask, jsonify, request, render_template, session, abort
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.pool import NullPool
from apscheduler.schedulers.background import BackgroundScheduler
from functools import wraps
from cryptography.fernet import Fernet
import json
import pyodbc
import os
import datetime
import time
import secrets
import re
from collections import defaultdict
from types import SimpleNamespace
from dotenv import load_dotenv
from adapters import ADAPTERS, mysql as mysql_adapter
from adapters import mariadb, postgresql, oracle

# Load environment variables from the .env file
load_dotenv()

app = Flask(__name__)
# Pull from .env, but fallback to urandom just in case it's missing
app.secret_key = os.getenv("FLASK_SECRET_KEY", os.urandom(24))

# ---------------- SECURITY SETTINGS ----------------
SESSION_IDLE_MINUTES = 30
app.config['PERMANENT_SESSION_LIFETIME'] = datetime.timedelta(minutes=SESSION_IDLE_MINUTES)
BIND_HOST = os.getenv('BIND_HOST', '127.0.0.1')   # LAN requires explicit opt-in
BIND_PORT = int(os.getenv('BIND_PORT', '5000'))
AUDIT_LOG = os.getenv('AUDIT_LOG', 'audit.log')
AUDIT_MAX_BYTES = int(os.getenv('AUDIT_MAX_BYTES', str(5 * 1024 * 1024)))
LOGIN_ATTEMPTS = defaultdict(list)
SCAN_ATTEMPTS = defaultdict(list)
SAFE_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_ .$\-]*$")
MUTATION_WORDS = re.compile(r"\b(INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|EXEC|EXECUTE|MERGE|REPLACE)\b", re.I)
ALLOWED_PLATFORMS = {'sqlserver', 'mysql', 'mariadb', 'postgresql', 'oracle'}

def normalize_service(platform, value):
    value = str(value or '').strip()
    if not value and platform == 'postgresql':
        return 'postgres'
    if value and not SAFE_NAME.fullmatch(value):
        return None
    return value

def dead_cutoff():
    return (datetime.datetime.now(datetime.timezone.utc).date() - datetime.timedelta(days=730)).isoformat()

def client_ip():
    try:
        forwarded = request.headers.get('X-Forwarded-For', '')
        if forwarded:
            return forwarded.split(',')[0].strip()
        return request.remote_addr or 'unknown'
    except Exception:
        return 'system'

def redact_detail(detail):
    text = str(detail)
    text = re.sub(r'(?i)\b(PWD|PASSWORD|PASS|SECRET|TOKEN|KEY)\s*=\s*[^;&,\s]+', r'\1=***', text)
    text = re.sub(r'(?i)\b(password|pwd|pass|secret|token|key)\s*[:=]\s*[^;&,\s]+', r'\1=***', text)
    return text[:500]

def rotate_audit_if_needed():
    try:
        if os.path.exists(AUDIT_LOG) and os.path.getsize(AUDIT_LOG) >= AUDIT_MAX_BYTES:
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
            os.replace(AUDIT_LOG, f'{AUDIT_LOG}.{stamp}')
    except Exception:
        pass

def audit(action, alias='', db='', success=True, detail=''):
    try:
        record = {
            'ts': datetime.datetime.now(datetime.timezone.utc).isoformat(),
            'ip': client_ip(),
            'action': action,
            'alias': alias,
            'db': db,
            'success': bool(success),
            'detail': redact_detail(detail)
        }
        rotate_audit_if_needed()
        with open(AUDIT_LOG, 'a', encoding='utf-8') as f:
            f.write(json.dumps(record, ensure_ascii=False) + '\n')
    except Exception:
        pass

def rate_limited(bucket, key, max_hits, window_sec):
    now = time.time()
    hits = [t for t in bucket[key] if now - t < window_sec]
    bucket[key] = hits
    if len(hits) >= max_hits:
        return True
    hits.append(now)
    return False

def internal_error(action, exc, alias='', db=''):
    ref = secrets.token_hex(4)
    audit(action, alias=alias, db=db, success=False, detail=f'{type(exc).__name__}: {exc} ref={ref}')
    return jsonify({'error': f'Internal error. Reference {ref}. Check audit.log.'}), 500

@app.before_request
def security_before_request():
    if request.endpoint == 'static':
        return None
    if session.get('logged_in'):
        session.modified = True
    if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
        expected = session.get('_csrf_token')
        supplied = request.headers.get('X-CSRF-Token') or request.form.get('csrf_token')
        if not expected or not supplied or not secrets.compare_digest(str(expected), str(supplied)):
            audit('csrf_reject', success=False, detail=request.endpoint or request.path)
            return jsonify({'error': 'Invalid or missing CSRF token'}), 403
    return None

@app.after_request
def security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    # SPA single page: never serve a stale cached HTML/JS after a code update
    if request.path == '/':
        response.headers['Cache-Control'] = 'no-store'
    return response

# ==========================================
# ⚙️ ARCHITECTURE: SQLITE LOCAL DATABASE
# ==========================================
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///monitor.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

class ServerConfig(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    alias = db.Column(db.String(100), unique=True, nullable=False)
    host = db.Column(db.String(255), nullable=False)
    port = db.Column(db.String(10))
    type = db.Column(db.String(50), default="sqlserver")
    service_name = db.Column(db.String(255))
    user = db.Column(db.String(100), nullable=False)
    password = db.Column(db.String(500), nullable=False)
    is_disabled = db.Column(db.Boolean, default=False)

class IndexCache(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    server_alias = db.Column(db.String(100), index=True)
    db_name = db.Column(db.String(100), index=True)
    table_name = db.Column(db.String(200))
    index_name = db.Column(db.String(200))
    fragmentation = db.Column(db.Float)
    page_count = db.Column(db.Integer)
    last_scanned = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.UTC))

class TableStatsCache(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    server_alias = db.Column(db.String(100), index=True)
    db_name = db.Column(db.String(100))
    schema_name = db.Column(db.String(100))
    table_name = db.Column(db.String(200))
    total_rows = db.Column(db.BigInteger)
    cleanup_status = db.Column(db.String(100))
    last_update = db.Column(db.String(50))
    last_scan = db.Column(db.String(50))
    last_seek = db.Column(db.String(50))
    last_scanned = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.UTC))

class DatabasePurgeCache(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    server_alias = db.Column(db.String(100), index=True)
    db_name = db.Column(db.String(100))
    total_tables = db.Column(db.Integer)
    dead_tables = db.Column(db.Integer)
    action_plan = db.Column(db.String(200))
    last_scanned = db.Column(db.DateTime, default=lambda: datetime.datetime.now(datetime.UTC))

with app.app_context():
    db.create_all()

# ==========================================
# 🔐 ADMIN CREDENTIALS & ENCRYPTION
# ==========================================
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")

# Add the KEY_FILE definition back right here!
KEY_FILE = "encryption.key" 

if not ADMIN_USERNAME or not ADMIN_PASSWORD:
    print("⚠️ WARNING: ADMIN_USERNAME or ADMIN_PASSWORD is not set in the .env file!")

if not os.path.exists(KEY_FILE):
    with open(KEY_FILE, 'wb') as f:
        f.write(Fernet.generate_key())

with open(KEY_FILE, 'rb') as f:
    cipher_suite = Fernet(f.read())

def encrypt_password(plain_text):
    if not plain_text: return ""
    return cipher_suite.encrypt(plain_text.encode('utf-8')).decode('utf-8')

def decrypt_password(cipher_text):
    if not cipher_text: return ""
    try:
        return cipher_suite.decrypt(cipher_text.encode('utf-8')).decode('utf-8')
    except:
        return cipher_text

# ==========================================
# 🔌 CONNECTION MANAGEMENT (NULL POOL)
# ==========================================
target_engines = {}

def get_server(alias):
    return ServerConfig.query.filter_by(alias=alias).first()

def get_platform(alias):
    server = get_server(alias)
    return str(server.type or 'sqlserver').lower() if server else None

def get_adapter(alias):
    return ADAPTERS.get(get_platform(alias))

def get_target_engine(alias, database=None):
    engine_key = alias if not database else f'{alias}:{database}'
    if engine_key in target_engines:
        return target_engines[engine_key]

    server = get_server(alias)
    if not server or server.is_disabled:
        return None

    pwd = decrypt_password(server.password)
    platform = get_platform(alias)

    if platform in ('mysql', 'mariadb'):
        adapter = mysql_adapter if platform == 'mysql' else mariadb
        engine = create_engine(adapter.connect_url(server, pwd), poolclass=NullPool, pool_pre_ping=True)
    elif platform == 'postgresql':
        engine = create_engine(postgresql.connect_url(server, pwd, database), poolclass=NullPool, pool_pre_ping=True)
    elif platform == 'oracle':
        engine = create_engine(oracle.connect_url(server, pwd), poolclass=NullPool, pool_pre_ping=True)
    elif platform == 'sqlserver':
        host_str = f"{server.host},{server.port}" if server.port else server.host
        conn_str = f"DRIVER={{ODBC Driver 17 for SQL Server}};SERVER={host_str};DATABASE=master;UID={server.user};PWD={pwd};Encrypt=yes;TrustServerCertificate=yes;"
        conn_url = URL.create("mssql+pyodbc", query={"odbc_connect": conn_str})
        engine = create_engine(conn_url, poolclass=NullPool, pool_pre_ping=True)
    else:
        return None

    target_engines[engine_key] = engine
    return engine

# ---------- IDENTIFIER VALIDATION (MSSQL) ----------
def mssql_quote_db(engine, db_name):
    if not db_name or not SAFE_NAME.fullmatch(db_name):
        return None
    try:
        with engine.connect() as conn:
            row = conn.execute(text("SELECT QUOTENAME(name) AS qname FROM sys.databases WHERE name = :n AND HAS_DBACCESS(name) = 1"), {'n': db_name}).mappings().first()
        return row['qname'] if row else None
    except Exception:
        return None

def mssql_quote_table(engine, db_name, table_name):
    qdb = mssql_quote_db(engine, db_name)
    if not qdb or not table_name or not SAFE_NAME.fullmatch(table_name):
        return None, None
    try:
        with engine.connect() as conn:
            row = conn.execute(text(f"SELECT QUOTENAME(t.name) AS qname FROM {qdb}.sys.tables t WHERE t.name = :n AND t.is_ms_shipped = 0"), {'n': table_name}).mappings().first()
        return qdb, (row['qname'] if row else None)
    except Exception:
        return qdb, None

def store_mysql_table_cache(alias, rows):
    TableStatsCache.query.filter_by(server_alias=alias).delete()
    now = datetime.datetime.now(datetime.UTC)
    for r in rows:
        db.session.add(TableStatsCache(
            server_alias=alias, db_name=r['database'], schema_name=r['schema'], table_name=r['table'],
            total_rows=r['rows'], cleanup_status=r['status'], last_update=r['last_update'],
            last_scan=r['last_scan'], last_seek=r['last_seek'], last_scanned=now
        ))
    db.session.commit()

def store_mysql_index_cache(alias, rows):
    IndexCache.query.filter_by(server_alias=alias).delete()
    now = datetime.datetime.now(datetime.UTC)
    for r in rows:
        db.session.add(IndexCache(
            server_alias=alias, db_name=r['database'], table_name=r['table'], index_name=r['index'],
            fragmentation=r['fragmentation'], page_count=r['pages'], last_scanned=now
        ))
    if not rows:
        db.session.add(IndexCache(server_alias=alias, db_name='[System_Clean]', table_name='[System_Clean]',
                                  index_name='[No_Fragmentation]', fragmentation=0.0, page_count=0, last_scanned=now))
    db.session.commit()

def store_index_cache_db(alias, db_name, rows):
    """Write-back for a live /api/indexes scan of one database so the next load is a cache hit."""
    IndexCache.query.filter_by(server_alias=alias, db_name=db_name).delete(synchronize_session=False)
    now = datetime.datetime.now(datetime.UTC)
    if rows:
        for r in rows:
            db.session.add(IndexCache(server_alias=alias, db_name=db_name, table_name=r['table'],
                                      index_name=r['index'], fragmentation=r['fragmentation'],
                                      page_count=r['pages'], last_scanned=now))
    else:
        db.session.add(IndexCache(server_alias=alias, db_name=db_name, table_name='[System_Clean]',
                                  index_name='[No_Fragmentation]', fragmentation=0.0, page_count=0, last_scanned=now))
    db.session.commit()

# ==========================================
# ⏱️ BACKGROUND SCANNER LOGIC
# ==========================================
def perform_table_scan(server, engine, force=False):
    if not force:
        latest_cache = TableStatsCache.query.filter_by(server_alias=server.alias).order_by(TableStatsCache.last_scanned.desc()).first()
        if latest_cache:
            time_since_scan = datetime.datetime.now(datetime.UTC) - latest_cache.last_scanned.replace(tzinfo=datetime.UTC)
            if time_since_scan.total_seconds() < (167 * 3600): 
                print(f"     [⏭️] Skipping Ghost Table Scan for: {server.alias} (Cache is under 7 days old)")
                return True

    try:
        with engine.connect() as conn:
            # --- 🛡️ EXCLUDE SYSTEM DATABASES ---
            safe_dbs_query = text("SELECT name, QUOTENAME(name) AS qname FROM sys.databases WHERE state_desc = 'ONLINE' AND database_id > 4 AND HAS_DBACCESS(name) = 1 AND name NOT IN ('ReportServer', 'ReportServerTempDB', 'SSISDB');")
            safe_dbs = [(row['name'], row['qname']) for row in conn.execute(safe_dbs_query).mappings()]

            if not safe_dbs:
                return True

            union_queries = []
            params = {'cutoff': dead_cutoff()}
            for i, (db_name, qname) in enumerate(safe_dbs):
                if not qname:
                    continue
                pname = f'db_{i}'
                params[pname] = db_name
                union_queries.append(f"""
                SELECT :{pname} COLLATE DATABASE_DEFAULT AS DatabaseName,
                       s.name COLLATE DATABASE_DEFAULT AS SchemaName,
                       t.name COLLATE DATABASE_DEFAULT AS TableName,
                       SUM(p.rows) AS TotalRows,
                       MAX(ius.last_user_update) AS LastUserUpdate,
                       MAX(ius.last_user_scan) AS LastUserScan,
                       MAX(ius.last_user_seek) AS LastUserSeek
                FROM {qname}.sys.tables t WITH (NOLOCK)
                INNER JOIN {qname}.sys.schemas s WITH (NOLOCK) ON t.schema_id = s.schema_id
                INNER JOIN {qname}.sys.partitions p WITH (NOLOCK) ON t.object_id = p.object_id AND p.index_id IN (0, 1)
                LEFT JOIN sys.dm_db_index_usage_stats ius WITH (NOLOCK) ON t.object_id = ius.object_id AND ius.database_id = DB_ID(:{pname})
                WHERE t.is_ms_shipped = 0
                GROUP BY s.name, t.name
                """)

            if not union_queries:
                return True

            final_query = " UNION ALL ".join(union_queries)

            wrapper_query = text(f"""
            WITH AllTables AS (
                {final_query}
            ),
            CategorizedTables AS (
                SELECT DatabaseName, SchemaName, TableName, TotalRows, LastUserUpdate, LastUserScan, LastUserSeek,
                CASE 
                    WHEN (LastUserUpdate IS NULL OR LastUserUpdate <= :cutoff) AND (LastUserScan IS NULL OR LastUserScan <= :cutoff) AND (LastUserSeek IS NULL OR LastUserSeek <= :cutoff) THEN 'SAFE TO PURGE: Dead Table'
                    WHEN (LastUserUpdate IS NULL OR LastUserUpdate <= :cutoff) AND (LastUserScan > :cutoff OR LastUserSeek > :cutoff) THEN 'LOOK CLOSER: Read-Only / Lookup Table'
                    WHEN LastUserUpdate > :cutoff THEN 'ACTIVE: Do Not Touch'
                    ELSE 'REVIEW: Unknown State' 
                END AS CleanupStatus
                FROM AllTables
                WHERE TotalRows > 0
            )
            SELECT TOP 300 
                DatabaseName, SchemaName, TableName, TotalRows, CleanupStatus,
                CONVERT(VARCHAR, LastUserUpdate, 120) AS LastUpdate,
                CONVERT(VARCHAR, LastUserScan, 120) AS LastScan,
                CONVERT(VARCHAR, LastUserSeek, 120) AS LastSeek
            FROM CategorizedTables
            WHERE CleanupStatus != 'ACTIVE: Do Not Touch'
            ORDER BY 
                CASE CleanupStatus
                    WHEN 'SAFE TO PURGE: Dead Table' THEN 1
                    WHEN 'LOOK CLOSER: Read-Only / Lookup Table' THEN 2
                    WHEN 'REVIEW: Unknown State' THEN 3
                END,
                DatabaseName, TotalRows DESC;
            """)

            results = conn.execute(wrapper_query, params).mappings()
            
            TableStatsCache.query.filter_by(server_alias=server.alias).delete()
            current_time = datetime.datetime.now(datetime.UTC)
            
            for r in results:
                new_stat = TableStatsCache(
                    server_alias=server.alias,
                    db_name=r['DatabaseName'],
                    schema_name=r['SchemaName'],
                    table_name=r['TableName'],
                    total_rows=int(r['TotalRows'] or 0),
                    cleanup_status=r['CleanupStatus'],
                    last_update=r['LastUpdate'] or 'Never',
                    last_scan=r['LastScan'] or 'Never',
                    last_seek=r['LastSeek'] or 'Never',
                    last_scanned=current_time
                )
                db.session.add(new_stat)

            db.session.commit()
            return True
            
    except Exception as e:
        print(f"     [!] Error processing tables for {server.alias}: {str(e)}")
        db.session.rollback()
        return False

# DBs that are never scanned for fragmentation. Any pre-existing IndexCache rows
# for these are purged on every scan, otherwise fossil values (written before this
# exclusion existed) would be served by the cache-first /api/indexes forever.
EXCLUDED_INDEX_DBS = ('ReportServer', 'ReportServerTempDB', 'SSISDB')

def perform_index_scan(server, engine, force=False):
    try:
        with engine.connect() as conn:
            conn.execute(text("SET DEADLOCK_PRIORITY LOW"))
            conn.execute(text("SET LOCK_TIMEOUT 2000"))
            # Purge system-DB cache rows only when they're stale fossils (>167h);
            # fresh rows here are live-scan write-backs and must survive the scan
            # (unconditional purge here re-forced live scans after every scan pass).
            stale_cutoff = datetime.datetime.now(datetime.UTC).replace(tzinfo=None) - datetime.timedelta(hours=167)
            IndexCache.query.filter(
                IndexCache.server_alias == server.alias,
                IndexCache.db_name.in_(EXCLUDED_INDEX_DBS),
                IndexCache.last_scanned < stale_cutoff
            ).delete(synchronize_session=False)
            db.session.commit()
            dbs = conn.execute(text("SELECT name, QUOTENAME(name) AS qname FROM sys.databases WHERE database_id > 4 AND state_desc = 'ONLINE' AND name NOT IN ('ReportServer', 'ReportServerTempDB', 'SSISDB')")).mappings().all()

            for db_row in dbs:
                db_name = db_row['name']
                qname = db_row['qname']
                if not db_name or not qname:
                    continue

                if not force:
                    latest_cache = IndexCache.query.filter_by(server_alias=server.alias, db_name=db_name).order_by(IndexCache.last_scanned.desc()).first()
                    if latest_cache:
                        time_since_scan = datetime.datetime.now(datetime.UTC) - latest_cache.last_scanned.replace(tzinfo=datetime.UTC)
                        if time_since_scan.total_seconds() < (167 * 3600):
                            print(f"     [⏭️] Skipping Index Scan for: {db_name} (Cache is active)")
                            continue

                print(f"     [🔎] Scanning Indexes: {db_name} (Throttled Mode)...")
                try:
                    target_query = text(f"""
                    SELECT i.object_id, i.index_id,
                           OBJECT_NAME(i.object_id, DB_ID(:db_name)) AS TableName,
                           i.name AS IndexName
                    FROM {qname}.sys.indexes i WITH (NOLOCK)
                    INNER JOIN {qname}.sys.dm_db_partition_stats ps WITH (NOLOCK)
                            ON i.object_id = ps.object_id AND i.index_id = ps.index_id
                    WHERE i.name IS NOT NULL
                    GROUP BY i.object_id, i.index_id, i.name
                    HAVING SUM(ps.used_page_count) > 1000
                    """)
                    targets = conn.execute(target_query, {'db_name': db_name}).mappings().all()

                    IndexCache.query.filter_by(server_alias=server.alias, db_name=db_name).delete()
                    db.session.commit()

                    current_time = datetime.datetime.now(datetime.UTC)
                    found_fragmentation = False

                    for t in targets:
                        try:
                            scan_query = text("""
                            SELECT ROUND(SUM(avg_fragmentation_in_percent * page_count) * 1.0 / NULLIF(SUM(page_count), 0), 2) AS Fragmentation,
                                   SUM(page_count) AS PageCount
                            FROM sys.dm_db_index_physical_stats(DB_ID(:db_name), :object_id, :index_id, NULL, 'LIMITED')
                            HAVING ROUND(SUM(avg_fragmentation_in_percent * page_count) * 1.0 / NULLIF(SUM(page_count), 0), 2) > 10.0;
                            """)
                            res = conn.execute(scan_query, {
                                'db_name': db_name,
                                'object_id': t['object_id'],
                                'index_id': t['index_id']
                            }).mappings().first()

                            if res:
                                found_fragmentation = True
                                new_idx = IndexCache(
                                    server_alias=server.alias, db_name=db_name,
                                    table_name=t['TableName'], index_name=t['IndexName'],
                                    fragmentation=res['Fragmentation'], page_count=res['PageCount'],
                                    last_scanned=current_time
                                )
                                db.session.add(new_idx)
                                db.session.commit()
                            time.sleep(1.5)
                        except Exception as e:
                            print(f"     [!] Skipped index {t['IndexName']}: {str(e)}")
                            db.session.rollback()
                            continue

                    if not found_fragmentation:
                        clean_marker = IndexCache(
                            server_alias=server.alias, db_name=db_name,
                            table_name="[System_Clean]", index_name="[No_Fragmentation]",
                            fragmentation=0.0, page_count=0, last_scanned=current_time
                        )
                        db.session.add(clean_marker)
                        db.session.commit()

                except Exception as e:
                    print(f"  [!] Error scanning {db_name}: {str(e)}")
                    db.session.rollback()

            return True
    except Exception as e:
        print(f"  [!] Error connecting to {server.alias}: {str(e)}")
        return False

def master_background_scan():
    print(f"\n[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] 🚀 STARTING MASTER BACKGROUND SCANS (TABLES -> INDEXES)...")
    with app.app_context():
        servers = ServerConfig.query.filter_by(is_disabled=False).all()
        for server in servers:
            print(f"  -> Connecting to Server: {server.alias}...")
            engine = get_target_engine(server.alias)
            if not engine: continue

            try:
                platform = str(server.type or 'sqlserver').lower()
                adapter = get_adapter(server.alias)
                if adapter and platform != 'sqlserver':
                    print(f"     [1/2] Updating {platform.upper()} Ghost Table Cache...")
                    store_mysql_table_cache(server.alias, adapter.scan_ghost_tables(engine, dead_cutoff()))
                    print(f"     [2/2] Updating {platform.upper()} Index Cache...")
                    store_mysql_index_cache(server.alias, adapter.scan_indexes(engine))
                else:
                    print(f"     [1/2] Updating Ghost Table Cache...")
                    perform_table_scan(server, engine)
                    print(f"     [2/2] Updating Index Fragmentation Cache...")
                    perform_index_scan(server, engine)
            except Exception as e:
                print(f"  [!] Skipped background scan for {server.alias}: {str(e)}")
                audit('background_scan', alias=server.alias, success=False, detail=str(e))
    print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] ✅ MASTER BACKGROUND SCAN COMPLETE.\n")

# ==========================================
# 🔐 SECURITY DECORATOR
# ==========================================
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('logged_in'):
            return jsonify({"error": "Unauthorized access. Please log in."}), 401
        return f(*args, **kwargs)
    return decorated_function

# ==========================================
# 🌐 ROUTES
# ==========================================
@app.route('/')
def index():
    if '_csrf_token' not in session:
        session['_csrf_token'] = secrets.token_urlsafe(32)
    return render_template('index.html', logged_in=session.get('logged_in', False), csrf_token=session['_csrf_token'])

@app.route('/api/login', methods=['POST'])
def login():
    if rate_limited(LOGIN_ATTEMPTS, client_ip(), 5, 60):
        audit('login_rate_limit', success=False, detail='too many attempts')
        return jsonify({'error': 'Too many login attempts. Try again later.'}), 429
    data = request.get_json(silent=True) or {}
    user_ok = secrets.compare_digest(str(data.get('username', '')), str(ADMIN_USERNAME or ''))
    pass_ok = secrets.compare_digest(str(data.get('password', '')), str(ADMIN_PASSWORD or ''))
    if user_ok and pass_ok:
        token = session.get('_csrf_token')
        session.clear()
        session['logged_in'] = True
        session.permanent = True
        if token:
            session['_csrf_token'] = token
        audit('login', success=True)
        return jsonify({'success': True})
    audit('login', success=False, detail='invalid credentials')
    return jsonify({'error': 'Invalid username or password'}), 401

@app.route('/api/logout', methods=['POST'])
def logout():
    audit('logout', success=True)
    session.clear()
    return jsonify({'success': True})

@app.route('/api/csrf-token')
def get_csrf_token():
    if not session.get('logged_in'):
        return jsonify({'error': 'Not logged in'}), 401
    if '_csrf_token' not in session:
        session['_csrf_token'] = secrets.token_urlsafe(32)
    return jsonify({'token': session['_csrf_token']})

@app.route('/api/databases', methods=['GET'])
@login_required
def get_databases():
    servers = ServerConfig.query.all()
    return jsonify([{"alias": s.alias, "is_disabled": s.is_disabled, "type": (s.type or 'sqlserver')} for s in servers])

@app.route('/api/servers/add', methods=['POST'])
@login_required
def add_server():
    try:
        new_server = request.get_json(silent=True) or {}
        alias = str(new_server.get('alias', '')).strip()
        platform = str(new_server.get('type', 'sqlserver')).strip().lower()
        if not alias or not SAFE_NAME.fullmatch(alias):
            return jsonify({'error': 'Invalid server alias'}), 400
        if platform not in ALLOWED_PLATFORMS:
            return jsonify({'error': 'Unsupported platform'}), 400
        service = normalize_service(platform, new_server.get('service_name'))
        if platform == 'oracle' and not service:
            return jsonify({'error': 'Oracle service name is required'}), 400
        if service is None:
            return jsonify({'error': 'Invalid service name'}), 400
        if MUTATION_WORDS.search(alias) or MUTATION_WORDS.search(str(new_server.get('host', ''))) or MUTATION_WORDS.search(str(new_server.get('user', ''))):
            return jsonify({'error': 'Invalid characters in server fields'}), 400
        if ServerConfig.query.filter_by(alias=alias).first():
            return jsonify({'error': f"Server '{alias}' already exists!"}), 400

        server = ServerConfig(
            alias=alias, host=str(new_server.get('host', '')), port=str(new_server.get('port', '')),
            type=platform, service_name=service, user=str(new_server.get('user', '')),
            password=encrypt_password(new_server.get('password', '')),
            is_disabled=new_server.get('is_disabled', False)
        )
        db.session.add(server)
        db.session.commit()
        audit('server_add', alias=alias, success=True, detail='platform=' + platform)
        return jsonify({"success": True, "message": f"Server '{alias}' added successfully!"})
    except Exception as e:
        db.session.rollback()
        return internal_error('server_add', e)

@app.route('/api/servers/detail', methods=['GET'])
@login_required
def get_server_detail():
    alias = request.args.get('server')
    if not alias: return jsonify({"error": "No server provided"}), 400
    server = ServerConfig.query.filter_by(alias=alias).first()
    if server: 
        return jsonify({"host": server.host, "port": server.port, "user": server.user, "type": server.type, "service_name": server.service_name or '', "is_disabled": server.is_disabled})
    return jsonify({"error": "Server not found"}), 404

@app.route('/api/servers/test', methods=['POST'])
@login_required
def test_server_connection():
    if rate_limited(SCAN_ATTEMPTS, f'test:{client_ip()}', 5, 60):
        audit('server_test_rate_limit', success=False)
        return jsonify({'error': 'Too many connection tests. Wait a moment.'}), 429

    data = request.get_json(silent=True) or {}
    platform = str(data.get('type', 'sqlserver')).strip().lower()
    if platform not in ALLOWED_PLATFORMS:
        return jsonify({'error': 'Unsupported platform'}), 400
    service = normalize_service(platform, data.get('service_name'))
    if platform == 'oracle' and not service:
        return jsonify({'error': 'Oracle service name is required'}), 400
    if service is None:
        return jsonify({'error': 'Invalid service name'}), 400

    host = str(data.get('host', '')).strip()
    port = str(data.get('port', '')).strip()
    user = str(data.get('user', '')).strip()
    if not host or not user:
        return jsonify({'error': 'Host and username are required'}), 400

    password = str(data.get('password', '')).strip()
    if not password:
        alias = str(data.get('alias') or data.get('original_alias') or '').strip()
        stored = get_server(alias)
        if stored:
            password = decrypt_password(stored.password)
    # Empty password stays empty: local/embedded DBs (e.g. MySQL root without
    # password) are legitimate. Connection errors will surface from the driver.

    fake = SimpleNamespace(host=host, port=port, user=user, service_name=service)
    engine = None
    try:
        if platform == 'sqlserver':
            host_str = f'{host},{port}' if port else host
            conn_str = f'DRIVER={{ODBC Driver 17 for SQL Server}};SERVER={host_str};DATABASE=master;UID={user};PWD={password};Encrypt=yes;TrustServerCertificate=yes;Connection Timeout=5;'
            conn_url = URL.create('mssql+pyodbc', query={'odbc_connect': conn_str})
            probe = text('SELECT 1 AS ok;')
        elif platform in ('mysql', 'mariadb'):
            adapter = mysql_adapter if platform == 'mysql' else mariadb
            conn_url = adapter.connect_url(fake, password)
            probe = text('SELECT 1 AS ok;')
        elif platform == 'postgresql':
            conn_url = postgresql.connect_url(fake, password)
            probe = text('SELECT 1 AS ok;')
        else:
            conn_url = oracle.connect_url(fake, password)
            probe = text('SELECT 1 AS ok FROM DUAL;')

        engine = create_engine(conn_url, poolclass=NullPool, pool_pre_ping=True)
        with engine.connect() as conn:
            conn.execute(probe)
        audit('server_test', alias=str(data.get('alias', '')), success=True, detail='platform=' + platform)
        return jsonify({'success': True, 'message': 'Connection OK'})
    except Exception as e:
        detail = redact_detail(f'{type(e).__name__}: {e}')
        audit('server_test', alias=str(data.get('alias', '')), success=False, detail=detail)
        return jsonify({'success': False, 'error': 'Connection failed', 'detail': detail}), 400
    finally:
        if engine is not None:
            try:
                engine.dispose()
            except Exception:
                pass

@app.route('/api/servers/edit', methods=['POST'])
@login_required
def edit_server():
    try:
        data = request.get_json(silent=True) or {}
        original_alias = str(data.get('original_alias', '')).strip()
        new_alias = str(data.get('alias', '')).strip()

        if not original_alias or not new_alias or not SAFE_NAME.fullmatch(new_alias):
            return jsonify({'error': 'Invalid server alias'}), 400
        server = ServerConfig.query.filter_by(alias=original_alias).first()
        if not server:
            return jsonify({'error': 'Server not found'}), 404
        if original_alias != new_alias and ServerConfig.query.filter_by(alias=new_alias).first():
            return jsonify({'error': f"A server named '{new_alias}' already exists!"}), 400
        if MUTATION_WORDS.search(new_alias) or MUTATION_WORDS.search(str(data.get('host', ''))) or MUTATION_WORDS.search(str(data.get('user', ''))):
            return jsonify({'error': 'Invalid characters in server fields'}), 400

        platform = str(data.get('type', server.type or 'sqlserver')).strip().lower()
        if platform not in ALLOWED_PLATFORMS:
            return jsonify({'error': 'Unsupported platform'}), 400
        service = normalize_service(platform, data.get('service_name', server.service_name or ''))
        if platform == 'oracle' and not service:
            return jsonify({'error': 'Oracle service name is required'}), 400
        if service is None:
            return jsonify({'error': 'Invalid service name'}), 400

        if original_alias in target_engines:
            del target_engines[original_alias]

        server.alias = new_alias
        server.host = str(data.get('host', server.host))
        server.port = str(data.get('port', server.port))
        server.user = str(data.get('user', server.user))
        server.type = platform
        server.service_name = service
        server.is_disabled = data.get('is_disabled', server.is_disabled)
        if data.get('password') and str(data.get('password')).strip():
            server.password = encrypt_password(str(data['password']))

        db.session.commit()
        audit('server_edit', alias=new_alias, success=True)
        return jsonify({"success": True, "message": f"Server '{new_alias}' updated!"})
    except Exception as e:
        db.session.rollback()
        return internal_error('server_edit', e)

@app.route('/api/servers/delete', methods=['POST'])
@login_required
def delete_server():
    try:
        alias = str((request.get_json(silent=True) or {}).get('alias', '')).strip()
        server = ServerConfig.query.filter_by(alias=alias).first()
        if server:
            if alias in target_engines: del target_engines[alias]
            IndexCache.query.filter_by(server_alias=alias).delete()
            TableStatsCache.query.filter_by(server_alias=alias).delete()
            db.session.delete(server)
            db.session.commit()
            audit('server_delete', alias=alias, success=True)
            return jsonify({"success": True, "message": "Server deleted successfully."})
        return jsonify({"error": "Server not found"}), 404
    except Exception as e:
        db.session.rollback()
        return internal_error('server_delete', e)

@app.route('/api/metrics', methods=['GET'])
@login_required
def get_metrics():
    server_name = request.args.get('server')
    engine = get_target_engine(server_name)
    
    if not engine:
        return jsonify({"error": "Server not found, invalid connection string, or server is marked as Disabled."}), 404

    platform = get_platform(server_name)
    adapter = get_adapter(server_name)
    if adapter and platform != 'sqlserver':
        try:
            data = adapter.get_metrics(engine, get_server(server_name))
            audit('metrics', alias=server_name, success=True, detail='platform=' + platform)
            return jsonify(data)
        except Exception as e:
            return internal_error('metrics', e, alias=server_name)

    try:
        with engine.connect() as conn:
            alerts = []
            
            drive_query = text("SELECT DISTINCT vs.volume_mount_point AS DriveLetter, CAST(vs.available_bytes AS FLOAT) / CAST(vs.total_bytes AS FLOAT) * 100 AS FreeSpacePercent, CAST(vs.available_bytes / 1048576.0 / 1024.0 AS DECIMAL(10,2)) AS FreeSpaceGB, CAST(vs.total_bytes / 1048576.0 / 1024.0 AS DECIMAL(10,2)) AS TotalSpaceGB FROM sys.master_files AS f CROSS APPLY sys.dm_os_volume_stats(f.database_id, f.file_id) AS vs;")
            all_drives = [{"letter": r['DriveLetter'], "free_percent": round(r['FreeSpacePercent'], 2), "free_gb": float(r['FreeSpaceGB']), "total_gb": float(r['TotalSpaceGB'])} for r in conn.execute(drive_query).mappings()]
            
            db_query = text("WITH BackupCTE AS (SELECT database_name, MAX(backup_finish_date) as LastBackup FROM msdb.dbo.backupset WHERE type = 'D' GROUP BY database_name) SELECT d.name AS DatabaseName, d.state_desc AS Status, ISNULL(SUM(mf.size * 8.0 / 1024), 0) AS Size_in_MB, d.log_reuse_wait_desc AS LogWait, d.is_auto_shrink_on AS IsAutoShrink, CASE WHEN d.name = 'tempdb' THEN 'N/A' WHEN b.LastBackup >= DATEADD(hh, -24, GETDATE()) THEN 'OK' ELSE 'MISSING' END AS BackupStatus FROM sys.databases d LEFT JOIN sys.master_files mf ON d.database_id = mf.database_id LEFT JOIN BackupCTE b ON d.name = b.database_name WHERE d.database_id > 4 GROUP BY d.name, d.state_desc, d.log_reuse_wait_desc, d.is_auto_shrink_on, b.LastBackup;")
            all_databases = [{"name": row['DatabaseName'], "status": row['Status'], "size_mb": round(row['Size_in_MB'], 2), "log_wait": row['LogWait'], "backup_status": row['BackupStatus'], "auto_shrink": True if row['IsAutoShrink'] == 1 else False, "log_used_pct": 0} for row in conn.execute(db_query).mappings()]
            
            ag_query = text("SELECT DB_NAME(drs.database_id) AS DatabaseName, ar.replica_server_name AS SecondaryServer, drs.synchronization_state_desc AS SyncState, CAST(ISNULL(drs.log_send_queue_size, 0) / 1024.0 AS DECIMAL(18,2)) AS LogSendQueueMB, CAST(ISNULL(drs.redo_queue_size, 0) / 1024.0 AS DECIMAL(18,2)) AS RedoQueueMB FROM sys.dm_hadr_database_replica_states drs WITH (nolock) JOIN sys.availability_replicas ar WITH (nolock) ON drs.replica_id = ar.replica_id WHERE drs.is_local = 0;")
            ag_sync = [{"database": r['DatabaseName'], "secondary": r['SecondaryServer'], "state": r['SyncState'], "log_queue_mb": float(r['LogSendQueueMB']), "redo_queue_mb": float(r['RedoQueueMB'])} for r in conn.execute(ag_query).mappings()]
            
            log_query = text("SELECT RTRIM(instance_name) AS DatabaseName, cntr_value AS LogUsedPercent FROM sys.dm_os_performance_counters WHERE counter_name = 'Percent Log Used' AND instance_name NOT IN ('master', 'tempdb', 'model', 'msdb', '_Total');")
            log_usage_dict = {row['DatabaseName']: row['LogUsedPercent'] for row in conn.execute(log_query).mappings()}
            for db in all_databases:
                if db['name'] in log_usage_dict:
                    db['log_used_pct'] = log_usage_dict[db['name']]
                    
            ple_query = text("SELECT cntr_value FROM sys.dm_os_performance_counters WHERE counter_name = 'Page life expectancy' AND object_name LIKE '%Buffer Manager%';")
            ple_row = conn.execute(ple_query).mappings().first()
            if ple_row and ple_row['cntr_value'] < 300:
                alerts.append(f"🚨 CRITICAL: Memory Health (Page Life Expectancy) is dangerously low at {ple_row['cntr_value']} seconds!")
                
            try:
                jobs_query = text("WITH LatestRuns AS (SELECT j.name AS JobName, h.run_status, msdb.dbo.agent_datetime(h.run_date, h.run_time) AS RunDateTime, h.message AS ErrorMessage, ROW_NUMBER() OVER(PARTITION BY j.job_id ORDER BY h.run_date DESC, h.run_time DESC) as rn FROM msdb.dbo.sysjobhistory h WITH (nolock) JOIN msdb.dbo.sysjobs j WITH (nolock) ON h.job_id = j.job_id WHERE h.step_id = 0 AND msdb.dbo.agent_datetime(h.run_date, h.run_time) >= DATEADD(hour, -24, GETDATE())) SELECT JobName, CONVERT(VARCHAR, RunDateTime, 120) AS FailDate, ErrorMessage FROM LatestRuns WHERE rn = 1 AND run_status = 0 ORDER BY RunDateTime DESC;")
                failed_jobs = [{"job_name": r['JobName'], "fail_date": r['FailDate'], "error_message": r['ErrorMessage']} for r in conn.execute(jobs_query).mappings()]
            except Exception:
                failed_jobs = [{"job_name": "Permission Denied", "fail_date": "N/A", "error_message": "Monitoring account lacks EXECUTE on msdb.dbo.agent_datetime. Request GRANT from sysadmin."}]
            
            blocking_query = text("SELECT r.session_id, r.blocking_session_id, DB_NAME(r.database_id) AS DatabaseName, r.total_elapsed_time / 1000 AS SecondsRunning, t.text AS QueryText FROM sys.dm_exec_requests r CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) t WHERE r.session_id > 50 AND r.status NOT IN ('background', 'sleeping') AND (r.blocking_session_id <> 0 OR r.total_elapsed_time > 60000);")
            long_queries = []
            for row in conn.execute(blocking_query).mappings():
                safe_query_text = str(row['QueryText']) if row['QueryText'] else "N/A"
                if len(safe_query_text) > 300: safe_query_text = safe_query_text[:300] + " ... [TRUNCATED]"
                long_queries.append({"session_id": row['session_id'], "database": row['DatabaseName'], "seconds": row['SecondsRunning'], "query_text": safe_query_text})
                
            sysadmin_query = text("SELECT sp.name AS LoginName, sp.type_desc AS LoginType, sp.is_disabled AS IsDisabled FROM sys.server_principals sp JOIN sys.server_role_members srm ON sp.principal_id = srm.member_principal_id JOIN sys.server_principals spr ON srm.role_principal_id = spr.principal_id WHERE spr.name = 'sysadmin' AND sp.name NOT LIKE '##%';")
            sysadmins = [{"login_name": r['LoginName'], "login_type": r['LoginType'], "is_disabled": r['IsDisabled']} for r in conn.execute(sysadmin_query).mappings()]
            
            try:
                restore_query = text("SELECT TOP 50 destination_database_name AS DatabaseName, CONVERT(VARCHAR, restore_date, 120) AS RestoreDate, user_name AS RestoredBy FROM msdb.dbo.restorehistory WHERE restore_date >= DATEADD(day, -7, GETDATE()) ORDER BY restore_date DESC;")
                recent_restores = [{"database": r['DatabaseName'], "restore_date": r['RestoreDate'], "restored_by": r['RestoredBy']} for r in conn.execute(restore_query).mappings()]
            except Exception:
                recent_restores = [{"database": "Permission Denied", "restore_date": "N/A", "restored_by": "N/A"}]
            
            cpu_query = text("SELECT TOP (1) record.value('(./Record/SchedulerMonitorEvent/SystemHealth/ProcessUtilization)[1]', 'int') AS SQL_CPU, record.value('(./Record/SchedulerMonitorEvent/SystemHealth/SystemIdle)[1]', 'int') AS SystemIdle_CPU FROM (SELECT CAST(record AS xml) AS record FROM sys.dm_os_ring_buffers WITH (NOLOCK) WHERE ring_buffer_type = N'RING_BUFFER_SCHEDULER_MONITOR' AND record LIKE '%<SystemHealth>%') AS x ORDER BY record.value('(./Record/@id)[1]', 'int') DESC;")
            cpu_row = conn.execute(cpu_query).mappings().first()
            cpu_stats = {"sql_cpu": int(cpu_row['SQL_CPU']) if cpu_row else 0, "idle_cpu": int(cpu_row['SystemIdle_CPU']) if cpu_row else 0}
            if cpu_stats["sql_cpu"] > 90: alerts.append(f"🚨 CRITICAL: SQL Server CPU is dangerously high at {cpu_stats['sql_cpu']}%!")
            
            wait_query = text("WITH Waits AS (SELECT wait_type, CAST(wait_time_ms / 1000.0 AS DECIMAL(12,2)) AS WaitTime_Sec, CAST((wait_time_ms * 100.0) / SUM(wait_time_ms) OVER() AS DECIMAL(5,2)) AS Percentage FROM sys.dm_os_wait_stats WITH (NOLOCK) WHERE wait_type NOT IN ('CLR_SEMAPHORE', 'LAZYWRITER_SLEEP', 'RESOURCE_QUEUE', 'SLEEP_TASK', 'SLEEP_SYSTEMTASK', 'SQLTRACE_BUFFER_FLUSH', 'WAITFOR', 'LOGMGR_QUEUE', 'CHECKPOINT_QUEUE', 'REQUEST_FOR_DEADLOCK_SEARCH', 'XE_TIMER_EVENT', 'BROKER_TO_FLUSH', 'BROKER_TASK_STOP', 'CLR_MANUAL_EVENT', 'CLR_AUTO_EVENT', 'DISPATCHER_QUEUE_SEMAPHORE', 'FT_IFTS_SCHEDULER_IDLE_WAIT', 'XE_DISPATCHER_WAIT', 'XE_DISPATCHER_JOIN', 'DIRTY_PAGE_POLL', 'SP_SERVER_DIAGNOSTICS_SLEEP', 'HADR_FILESTREAM_IOMGR_IOCOMPLETION', 'QDS_PERSIST_TASK_MAIN_LOOP_SLEEP', 'QDS_ASYNC_QUEUE', 'VDI_CLIENT_OTHER') AND wait_time_ms > 0) SELECT TOP 5 wait_type, WaitTime_Sec, Percentage FROM Waits ORDER BY WaitTime_Sec DESC;")
            wait_stats = [{"wait_type": r['wait_type'], "wait_time_sec": float(r['WaitTime_Sec']), "percentage": float(r['Percentage'])} for r in conn.execute(wait_query).mappings()]
            
            tempdb_query = text("SELECT CAST(SUM(user_object_reserved_page_count) * 8.0 / 1024 AS DECIMAL(10,2)) AS UserObjects_MB, CAST(SUM(internal_object_reserved_page_count) * 8.0 / 1024 AS DECIMAL(10,2)) AS InternalObjects_MB, CAST(SUM(version_store_reserved_page_count) * 8.0 / 1024 AS DECIMAL(10,2)) AS VersionStore_MB, CAST(SUM(unallocated_extent_page_count) * 8.0 / 1024 AS DECIMAL(10,2)) AS FreeSpace_MB FROM tempdb.sys.dm_db_file_space_usage WITH (NOLOCK);")
            t_row = conn.execute(tempdb_query).mappings().first()
            contention_row = conn.execute(text("SELECT COUNT(*) AS Active_Tasks FROM sys.dm_os_waiting_tasks WITH (NOLOCK) WHERE resource_description LIKE '2:%' AND wait_type LIKE 'PAGE%LATCH%';")).mappings().first()
            tempdb_health = {"user_mb": float(t_row['UserObjects_MB']) if t_row else 0, "internal_mb": float(t_row['InternalObjects_MB']) if t_row else 0, "version_mb": float(t_row['VersionStore_MB']) if t_row else 0, "free_mb": float(t_row['FreeSpace_MB']) if t_row else 0, "contention_tasks": int(contention_row['Active_Tasks']) if contention_row else 0}
            if tempdb_health["contention_tasks"] > 10: alerts.append(f"⚠️ WARNING: TempDB Contention! {tempdb_health['contention_tasks']} tasks are bottlenecked waiting for allocations.")
            
            suspect_pages = [{"db_name": r['DBName'], "file_id": r['file_id'], "page_id": r['page_id'], "event_type": r['event_type'], "errors": r['error_count']} for r in conn.execute(text("SELECT DB_NAME(database_id) as DBName, file_id, page_id, event_type, error_count FROM msdb.dbo.suspect_pages WITH (NOLOCK) WHERE event_type IN (1, 2, 3);")).mappings()]
            if len(suspect_pages) > 0: alerts.append(f"🚨 CRITICAL: Database corruption detected! Found {len(suspect_pages)} corrupted pages.")
            
            uptime_query = text("SELECT sqlserver_start_time, DATEDIFF(DAY, sqlserver_start_time, GETDATE()) AS UptimeDays, @@VERSION AS Version FROM sys.dm_os_sys_info WITH (NOLOCK);")
            u_row = conn.execute(uptime_query).mappings().first()
            server_info = {"start_time": u_row['sqlserver_start_time'].strftime('%Y-%m-%d %H:%M') if u_row and u_row['sqlserver_start_time'] else 'Unknown', "uptime_days": u_row['UptimeDays'] if u_row else 0, "version": u_row['Version'].split('\n')[0] if u_row else 'Unknown'}
            
            conn_query = text("SELECT DB_NAME(dbid) as DatabaseName, COUNT(dbid) as ConnectionCount, loginame as LoginName FROM sys.sysprocesses WITH (NOLOCK) WHERE dbid > 4 GROUP BY dbid, loginame ORDER BY ConnectionCount DESC;")
            active_connections = [{"database": r['DatabaseName'], "count": r['ConnectionCount'], "login": r['LoginName']} for r in conn.execute(conn_query).mappings() if r['DatabaseName']]
            
            missing_idx_query = text("SELECT TOP 5 DB_NAME(mid.database_id) AS DatabaseName, mid.statement AS TableName, CAST(migs.avg_user_impact AS DECIMAL(5,2)) AS ImprovementPercent, 'CREATE INDEX IX_Suggested ON ' + mid.statement + ' (' + ISNULL(mid.equality_columns, '') + CASE WHEN mid.equality_columns IS NOT NULL AND mid.inequality_columns IS NOT NULL THEN ', ' ELSE '' END + ISNULL(mid.inequality_columns, '') + ')' + ISNULL(' INCLUDE (' + mid.included_columns + ')', '') AS CreateIndexStatement FROM sys.dm_db_missing_index_group_stats migs WITH (NOLOCK) INNER JOIN sys.dm_db_missing_index_groups mig WITH (NOLOCK) ON migs.group_handle = mig.index_group_handle INNER JOIN sys.dm_db_missing_index_details mid WITH (NOLOCK) ON mig.index_handle = mid.index_handle WHERE migs.avg_user_impact > 50.0 ORDER BY migs.avg_user_impact DESC;")
            missing_indexes = [{"database": r['DatabaseName'], "table": r['TableName'], "impact": float(r['ImprovementPercent']), "script": r['CreateIndexStatement']} for r in conn.execute(missing_idx_query).mappings()]
            
            ram_usage = []
            
            try:
                running_jobs_query = text("SELECT j.name AS JobName, ja.start_execution_date AS StartTime, DATEDIFF(MINUTE, ja.start_execution_date, GETDATE()) AS MinutesRunning FROM msdb.dbo.sysjobactivity ja WITH (NOLOCK) JOIN msdb.dbo.sysjobs j WITH (NOLOCK) ON ja.job_id = j.job_id WHERE ja.start_execution_date IS NOT NULL AND ja.stop_execution_date IS NULL AND ja.session_id = (SELECT TOP 1 session_id FROM msdb.dbo.syssessions ORDER BY agent_start_date DESC);")
                running_jobs = [{"job_name": r['JobName'], "start_time": r['StartTime'].strftime('%Y-%m-%d %H:%M:%S') if r['StartTime'] else '', "minutes_running": int(r['MinutesRunning']) if r['MinutesRunning'] else 0} for r in conn.execute(running_jobs_query).mappings()]
            except Exception:
                running_jobs = [{"job_name": "Permission Denied", "start_time": "N/A", "minutes_running": 0}]
            
            io_query = text("""
            WITH IOLatency AS (
                SELECT DB_NAME(vfs.database_id) AS DatabaseName, LEFT(mf.physical_name, 2) AS Drive, 
                SUM(CAST(vfs.io_stall_read_ms AS BIGINT)) AS TotalReadStall, SUM(CAST(vfs.num_of_reads AS BIGINT)) AS TotalReads, 
                SUM(CAST(vfs.io_stall_write_ms AS BIGINT)) AS TotalWriteStall, SUM(CAST(vfs.num_of_writes AS BIGINT)) AS TotalWrites 
                FROM sys.dm_io_virtual_file_stats(NULL, NULL) AS vfs JOIN sys.master_files AS mf WITH (NOLOCK) ON vfs.database_id = mf.database_id AND vfs.file_id = mf.file_id 
                GROUP BY DB_NAME(vfs.database_id), LEFT(mf.physical_name, 2)
            ) 
            SELECT TOP 10 DatabaseName, Drive, CASE WHEN TotalReads = 0 THEN 0 ELSE (TotalReadStall / TotalReads) END AS ReadLatency_ms, CASE WHEN TotalWrites = 0 THEN 0 ELSE (TotalWriteStall / TotalWrites) END AS WriteLatency_ms FROM IOLatency ORDER BY ((CASE WHEN TotalReads = 0 THEN 0 ELSE (TotalReadStall / TotalReads) END) + (CASE WHEN TotalWrites = 0 THEN 0 ELSE (TotalWriteStall / TotalWrites) END)) DESC;
            """)
            io_latency = [{"database": r['DatabaseName'], "drive": r['Drive'], "read_ms": int(r['ReadLatency_ms']), "write_ms": int(r['WriteLatency_ms'])} for r in conn.execute(io_query).mappings() if r['DatabaseName']]

            try:
                error_logs = [{"log_date": r[0].strftime('%Y-%m-%d %H:%M:%S') if r[0] else '', "process": r[1], "message": r[2]} for r in conn.execute(text("DECLARE @ts DATETIME = DATEADD(hh, -4, GETDATE()); EXEC xp_readerrorlog 0, 1, N'Error', NULL, @ts;")).fetchall()][:10]
            except Exception:
                error_logs = [{"log_date": "N/A", "process": "Access Denied", "message": "Monitoring account requires VIEW SERVER STATE or SecurityAdmin to read error logs."}]
                
            try:
                brute_force_logs = [{"log_date": r[0].strftime('%Y-%m-%d %H:%M:%S') if r[0] else '', "process": r[1], "message": r[2]} for r in conn.execute(text("DECLARE @ts DATETIME = DATEADD(hh, -4, GETDATE()); EXEC xp_readerrorlog 0, 1, N'Login failed', NULL, @ts;")).fetchall()][:10]
                if len(brute_force_logs) > 5: alerts.append(f"⚠️ SECURITY WARNING: Detected multiple 'Login failed' errors in the last 4 hours. Check for misconfigured apps or brute-force attempts.")
            except Exception:
                brute_force_logs = []

            # --- 🛡️ LIVE DATABASE PURGE METRICS (WITH SYSTEM DB EXCLUSIONS) ---
            db_purge_live_query = text("""
            WITH AggregateUsage AS (
                SELECT 
                    database_id, 
                    MAX(last_user_seek) AS MaxSeek, 
                    MAX(last_user_scan) AS MaxScan, 
                    MAX(last_user_lookup) AS MaxLookup, 
                    MAX(last_user_update) AS MaxUpdate
                FROM sys.dm_db_index_usage_stats 
                GROUP BY database_id
            )
            SELECT 
                d.name AS DatabaseName,
                ISNULL(CONVERT(VARCHAR, u.MaxUpdate, 120), 'Never') AS LastWrite,
                ISNULL(CONVERT(VARCHAR, (SELECT MAX(v) FROM (VALUES (u.MaxSeek), (u.MaxScan), (u.MaxLookup)) AS value(v)), 120), 'Never') AS LastRead,
                CASE 
                    WHEN (u.MaxUpdate IS NULL OR u.MaxUpdate <= :cutoff) 
                     AND (u.MaxScan IS NULL OR u.MaxScan <= :cutoff) 
                     AND (u.MaxSeek IS NULL OR u.MaxSeek <= :cutoff) 
                     AND (u.MaxLookup IS NULL OR u.MaxLookup <= :cutoff) 
                    THEN 'SAFE TO RENAME/DETACH'
                    ELSE 'ACTIVE: DB has activity'
                END AS ActionPlan
            FROM sys.databases d
            LEFT JOIN AggregateUsage u ON d.database_id = u.database_id
            WHERE d.database_id > 4 AND d.state_desc = 'ONLINE' AND d.name NOT IN ('ReportServer', 'ReportServerTempDB', 'SSISDB')
            ORDER BY ActionPlan DESC, d.name;
            """)
            db_purge_stats = [{"database": r['DatabaseName'], "last_read": r['LastRead'], "last_write": r['LastWrite'], "action_plan": r['ActionPlan']} for r in conn.execute(db_purge_live_query, {'cutoff': dead_cutoff()}).mappings()]


            # --- HEALTH METRICS ---
            
            # 1. TempDB File Space Usage
            conn.execute(text("USE [tempdb];"))
            tempdb_files_query = text("SELECT name AS FileName, physical_name AS PhysicalName, CAST((size * 8.0) / 1024 AS DECIMAL(10,2)) AS TotalSizeMB, CAST((FILEPROPERTY(name, 'SpaceUsed') * 8.0) / 1024 AS DECIMAL(10,2)) AS UsedSizeMB FROM sys.database_files;")
            tempdb_files = [{"file_name": r['FileName'], "total_mb": float(r['TotalSizeMB']), "used_mb": float(r['UsedSizeMB']), "free_mb": float(r['TotalSizeMB']) - float(r['UsedSizeMB'])} for r in conn.execute(tempdb_files_query).mappings()]
            conn.execute(text("USE [master];"))

            # 2. Virtual Log Files (VLFs)
            vlfs = []
            try:
                vlf_query = text("SELECT DB_NAME(database_id) AS DatabaseName, COUNT(*) AS Total_VLF_Count, SUM(CASE WHEN vlf_active = 1 THEN 1 ELSE 0 END) AS Active_VLF_Count FROM sys.dm_db_log_info(NULL) GROUP BY database_id ORDER BY Total_VLF_Count DESC;")
                vlfs = [{"database": r['DatabaseName'], "total": int(r['Total_VLF_Count']), "active": int(r['Active_VLF_Count'])} for r in conn.execute(vlf_query).mappings()]
            except Exception as e:
                pass

            # 3. High-Impact Memory Clerks
            clerks_query = text("SELECT TOP 5 type AS ClerkName, CAST(pages_kb / 1024.0 AS DECIMAL(10, 2)) AS Allocated_MB FROM sys.dm_os_memory_clerks ORDER BY pages_kb DESC;")
            memory_clerks = [{"clerk_name": r['ClerkName'], "allocated_mb": float(r['Allocated_MB'])} for r in conn.execute(clerks_query).mappings()]

            # 4. Ad-Hoc Plan Cache Bloat
            plan_query = text("SELECT COUNT(*) AS TotalPlans, ISNULL(SUM(CAST(size_in_bytes AS BIGINT)) / 1024 / 1024, 0) AS TotalMB, ISNULL(SUM(CASE WHEN usecounts = 1 THEN 1 ELSE 0 END), 0) AS SingleUsePlans, ISNULL(SUM(CASE WHEN usecounts = 1 THEN CAST(size_in_bytes AS BIGINT) ELSE 0 END) / 1024 / 1024, 0) AS WastedMB FROM sys.dm_exec_cached_plans WHERE objtype = 'Adhoc';")
            p_row = conn.execute(plan_query).mappings().first()
            plan_cache = {"total_plans": int(p_row['TotalPlans']), "total_mb": float(p_row['TotalMB']), "single_use_plans": int(p_row['SingleUsePlans']), "wasted_mb": float(p_row['WastedMB'])} if p_row else None


            # --- FETCH GHOST TABLES CACHE TIME ---
            cached_tables = TableStatsCache.query.filter_by(server_alias=server_name).order_by(TableStatsCache.last_scanned.desc()).all()
            table_stats = []
            table_cache_time = "Never"
            
            if cached_tables:
                time_diff = datetime.datetime.now(datetime.UTC) - cached_tables[0].last_scanned.replace(tzinfo=datetime.UTC)
                hours_ago = int(time_diff.total_seconds() / 3600)
                if hours_ago < 1: table_cache_time = "Just now"
                elif hours_ago < 24: table_cache_time = f"{hours_ago} hour(s) ago"
                else: table_cache_time = f"{hours_ago // 24} day(s) ago"
                
                for ts in cached_tables:
                    table_stats.append({
                        "database": ts.db_name, "schema": ts.schema_name, "table": ts.table_name,
                        "rows": ts.total_rows, "status": ts.cleanup_status, "last_update": ts.last_update,
                        "last_scan": ts.last_scan, "last_seek": ts.last_seek
                    })
            
            # --- FETCH INDEX CACHE TIME ---
            cached_indexes = IndexCache.query.filter_by(server_alias=server_name).order_by(IndexCache.last_scanned.desc()).first()
            index_cache_time = "Never"
            if cached_indexes:
                time_diff = datetime.datetime.now(datetime.UTC) - cached_indexes.last_scanned.replace(tzinfo=datetime.UTC)
                hours_ago = int(time_diff.total_seconds() / 3600)
                if hours_ago < 1: index_cache_time = "Just now"
                elif hours_ago < 24: index_cache_time = f"{hours_ago} hour(s) ago"
                else: index_cache_time = f"{hours_ago // 24} day(s) ago"

            if len(alerts) == 0: alerts.append("✅ System is entirely healthy. No active alerts.")

            return jsonify({
                "server_level_alerts": alerts, "server_info": server_info, "drives": all_drives,
                "databases": all_databases, "long_queries": long_queries, "ag_sync": ag_sync,
                "failed_jobs": failed_jobs, "sysadmins": sysadmins, "recent_restores": recent_restores,
                "cpu_stats": cpu_stats, "wait_stats": wait_stats, "tempdb_health": tempdb_health,
                "suspect_pages": suspect_pages, "active_connections": active_connections, 
                "missing_indexes": missing_indexes, "error_logs": error_logs, "ram_usage": ram_usage, 
                "running_jobs": running_jobs, "io_latency": io_latency, "brute_force": brute_force_logs,
                "table_usage_stats": table_stats, "table_cache_time": table_cache_time,
                "db_purge_stats": db_purge_stats,
                "tempdb_files": tempdb_files, "vlfs": vlfs, "memory_clerks": memory_clerks, "plan_cache": plan_cache,
                "index_cache_time": index_cache_time,
                "capabilities": {
                    'databases': True, 'drives': True, 'cpu': True, 'wait_stats': True,
                    'ram_usage': True, 'memory_clerks': True, 'plan_cache': True, 'io_latency': True,
                    'running_jobs': True, 'failed_jobs': True, 'ag_sync': True, 'vlf': True,
                    'tempdb': True, 'suspect_pages': True, 'error_logs': True, 'brute_force': True,
                    'restore_history': True, 'missing_indexes': True, 'ghost_tables': True,
                    'indexes': True, 'security': True
                }
            })

    except Exception as e:
        return internal_error('metrics', e, alias=server_name)

@app.route('/api/tables/refresh_cache', methods=['POST'])
@login_required
def refresh_table_cache():
    data = request.get_json(silent=True) or {}
    server_alias = str(data.get('server', '')).strip()
    is_global = data.get('is_global', False)
    current = data.get('current', '?')
    total = data.get('total', '?')

    if not server_alias:
        return jsonify({"error": "No server specified"}), 400
    if rate_limited(SCAN_ATTEMPTS, f'tables:{client_ip()}:{server_alias}', 2, 60):
        audit('table_scan_rate_limit', alias=server_alias, success=False)
        return jsonify({'error': 'Scan requested too often. Wait a moment.'}), 429

    server = ServerConfig.query.filter_by(alias=server_alias).first()
    engine = get_target_engine(server_alias)
    if not server or not engine:
        return jsonify({"error": "Server connection invalid"}), 400

    platform = get_platform(server_alias)
    adapter = get_adapter(server_alias)
    if adapter and platform != 'sqlserver':
        try:
            rows = adapter.scan_ghost_tables(engine, dead_cutoff())
            store_mysql_table_cache(server_alias, rows)
            audit('table_scan', alias=server_alias, success=True, detail='platform=' + platform)
            return jsonify({'success': True, 'message': f'{platform.upper()} ghost table cache updated ({len(rows)} tables).'})
        except Exception as e:
            return internal_error('table_scan', e, alias=server_alias)

    now = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    if is_global:
        print(f"\n[{now}] [Update Global Cache] [{current}/{total}] 👻 Syncing Ghost Tables for: {server_alias}...")
    else:
        print(f"\n[{now}] [Targeted Scan] 👻 Syncing Ghost Tables for: {server_alias}...")

    ok = perform_table_scan(server, engine, force=True)
    if not ok:
        audit('table_scan', alias=server_alias, success=False, detail='scan failed: server unreachable or query error')
        return jsonify({'error': 'Ghost Table scan FAILED: could not query the server. Check connectivity, then retry.'}), 502
    audit('table_scan', alias=server_alias, success=True)
    print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] ✅ Completed Ghost Table Scan for {server_alias}.")
    return jsonify({"success": True})


@app.route('/api/indexes/refresh_cache', methods=['POST'])
@login_required
def refresh_index_cache():
    data = request.get_json(silent=True) or {}
    server_alias = str(data.get('server', '')).strip()
    is_global = data.get('is_global', False)
    current = data.get('current', '?')
    total = data.get('total', '?')

    if not server_alias:
        return jsonify({"error": "No server specified"}), 400
    if rate_limited(SCAN_ATTEMPTS, f'indexes:{client_ip()}:{server_alias}', 2, 60):
        audit('index_scan_rate_limit', alias=server_alias, success=False)
        return jsonify({'error': 'Scan requested too often. Wait a moment.'}), 429

    server = ServerConfig.query.filter_by(alias=server_alias).first()
    engine = get_target_engine(server_alias)
    if not server or not engine:
        return jsonify({"error": "Server connection invalid"}), 400

    platform = get_platform(server_alias)
    adapter = get_adapter(server_alias)
    if adapter and platform != 'sqlserver':
        try:
            rows = adapter.scan_indexes(engine)
            store_mysql_index_cache(server_alias, rows)
            audit('index_scan', alias=server_alias, success=True, detail='platform=' + platform)
            return jsonify({'success': True, 'message': f'{platform.upper()} index cache updated ({len(rows)} indexes).'})
        except Exception as e:
            return internal_error('index_scan', e, alias=server_alias)

    now = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    if is_global:
        print(f"\n[{now}] [Update Global Cache] [{current}/{total}] ⚡ Syncing Indexes for: {server_alias}...")
    else:
        print(f"\n[{now}] [Targeted Scan] ⚡ Syncing Indexes for: {server_alias}...")

    ok = perform_index_scan(server, engine, force=True)
    if not ok:
        audit('index_scan', alias=server_alias, success=False, detail='scan failed: server unreachable or query error')
        return jsonify({'error': 'Index scan FAILED: could not query the server. Check connectivity, then retry.'}), 502
    audit('index_scan', alias=server_alias, success=True)
    print(f"[{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] ✅ Completed Index Scan for {server_alias}.")
    return jsonify({"success": True})

# ---------- FETCH TABLES ----------
@app.route('/api/tables', methods=['GET'])
@login_required
def get_tables():
    server_name = request.args.get('server')
    db_name = request.args.get('db')

    platform = get_platform(server_name)
    adapter = get_adapter(server_name)
    engine = get_target_engine(server_name, db_name if platform == 'postgresql' else None)
    if not engine: return jsonify({"error": "Server not found"}), 404

    if adapter and platform != 'sqlserver':
        tables = adapter.list_tables(engine, db_name)
        if tables is None: return jsonify({'error': 'Invalid database'}), 400
        audit('tables_list', alias=server_name, db=db_name, success=True, detail='platform=' + platform)
        return jsonify({'tables': tables})

    qdb = mssql_quote_db(engine, db_name)
    if not qdb: return jsonify({"error": "Invalid database"}), 400

    try:
        with engine.connect() as conn:
            tables = [row['name'] for row in conn.execute(text(f"SELECT name FROM {qdb}.sys.tables WHERE is_ms_shipped = 0 ORDER BY name;")).mappings()]
            audit('tables_list', alias=server_name, db=db_name, success=True)
            return jsonify({"tables": tables})
    except Exception as e:
        return internal_error('tables_list', e, alias=server_name, db=db_name)

# ---------- CACHED INDEX CHECKING ----------
@app.route('/api/indexes', methods=['GET'])
@login_required
def get_indexes():
    server_name = request.args.get('server')
    db_name = request.args.get('db')
    table_name = request.args.get('table', 'all')

    platform = get_platform(server_name)
    adapter = get_adapter(server_name)
    engine = get_target_engine(server_name, db_name if platform == 'postgresql' else None)
    if not engine: return jsonify({"error": "Server not found"}), 404

    table_specific = bool(table_name and table_name != 'all')
    base_q = IndexCache.query.filter_by(server_alias=server_name, db_name=db_name)
    cached_results = base_q.filter_by(table_name=table_name).all() if table_specific else base_q.all()
    if cached_results:
        indexes = [{"table": r.table_name, "index": r.index_name, "fragmentation": r.fragmentation, "pages": r.page_count} for r in cached_results if r.table_name != "[System_Clean]"]
        return jsonify({"indexes": indexes, "cached": True})

    if table_specific and base_q.first():
        # The whole DB was already scanned; this table simply has no
        # fragmented (>10%) large indexes. Treat as a cache hit instead of
        # live-scanning the same DB again on every table switch.
        return jsonify({"indexes": [], "cached": True})

    if adapter and platform != 'sqlserver':
        rows = adapter.get_indexes(engine, db_name, table_name)
        if rows is None:
            return jsonify({'error': 'Invalid database or table'}), 400
        indexes = [{"table": r['table'], "index": r['index'], "fragmentation": r['fragmentation'], "pages": r['pages']} for r in rows]
        if not table_specific:
            try: store_index_cache_db(server_name, db_name, indexes)
            except Exception: db.session.rollback()
        audit('indexes_scan', alias=server_name, db=db_name, success=True, detail='platform=' + platform)
        return jsonify({"indexes": indexes, "cached": False})

    qdb = mssql_quote_db(engine, db_name)
    if not qdb: return jsonify({"error": "Invalid database"}), 400
    if table_name and table_name != 'all':
        _, qtable = mssql_quote_table(engine, db_name, table_name)
        if not qtable: return jsonify({"error": "Invalid table"}), 400

    try:
        table_filter = " AND OBJECT_NAME(i.object_id, DB_ID(:db_name)) = :t_name " if table_name and table_name != 'all' else ""
        index_query = text(f"""
        WITH LargeIndexes AS (
            SELECT i.object_id, i.index_id, i.name AS IndexName, SUM(ps.used_page_count) AS TotalPages
            FROM {qdb}.sys.indexes i WITH (NOLOCK)
            INNER JOIN {qdb}.sys.dm_db_partition_stats ps WITH (NOLOCK)
                    ON i.object_id = ps.object_id AND i.index_id = ps.index_id
            WHERE i.name IS NOT NULL {table_filter}
            GROUP BY i.object_id, i.index_id, i.name
            HAVING SUM(ps.used_page_count) > 1000
        )
        SELECT OBJECT_NAME(li.object_id, DB_ID(:db_name)) AS TableName,
               li.IndexName,
               ROUND(SUM(ips.avg_fragmentation_in_percent * ips.page_count) * 1.0 / NULLIF(SUM(ips.page_count), 0), 2) AS Fragmentation,
               SUM(ips.page_count) AS PageCount
        FROM LargeIndexes li
        CROSS APPLY sys.dm_db_index_physical_stats(DB_ID(:db_name), li.object_id, li.index_id, NULL, 'LIMITED') ips
        GROUP BY li.object_id, li.index_id, li.IndexName
        HAVING ROUND(SUM(ips.avg_fragmentation_in_percent * ips.page_count) * 1.0 / NULLIF(SUM(ips.page_count), 0), 2) > 10.0
        ORDER BY Fragmentation DESC;
        """)
        params = {'db_name': db_name}
        if table_name and table_name != 'all':
            params['t_name'] = table_name
        with engine.connect() as conn:
            indexes = []
            for row in conn.execute(index_query, params).mappings():
                indexes.append({"table": row['TableName'], "index": row['IndexName'], "fragmentation": row['Fragmentation'], "pages": row['PageCount']})
        if not table_specific:
            try: store_index_cache_db(server_name, db_name, indexes)
            except Exception: db.session.rollback()
        audit('indexes_scan', alias=server_name, db=db_name, success=True)
        return jsonify({"indexes": indexes, "cached": False})
    except Exception as e:
        return internal_error('indexes_scan', e, alias=server_name, db=db_name)

# ---------- POST-RESTORE SECURITY VALIDATOR ----------
@app.route('/api/security', methods=['GET'])
@login_required
def get_security():
    server_name = request.args.get('server')
    db_name = request.args.get('db')

    platform = get_platform(server_name)
    adapter = get_adapter(server_name)
    engine = get_target_engine(server_name, db_name if platform == 'postgresql' else None)
    if not engine: return jsonify({"error": "Server not found"}), 404

    if adapter and platform != 'sqlserver':
        data = adapter.get_security(engine, db_name)
        if data is None:
            return jsonify({'error': 'Invalid database'}), 400
        audit('security_scan', alias=server_name, db=db_name, success=True, detail='platform=' + platform)
        return jsonify(data)

    qdb = mssql_quote_db(engine, db_name)
    if not qdb: return jsonify({"error": "Invalid database"}), 400

    try:
        with engine.connect() as conn:
            orphaned = [{"user": r['UserName'], "type": r['UserType']} for r in conn.execute(text(f"""
                SELECT dp.name AS UserName, dp.type_desc AS UserType
                FROM {qdb}.sys.database_principals dp
                LEFT JOIN sys.server_principals sp ON dp.sid = sp.sid
                WHERE sp.sid IS NULL AND dp.type IN ('S', 'U', 'G') AND dp.principal_id > 4
                  AND dp.name NOT IN ('dbo', 'guest', 'sys', 'INFORMATION_SCHEMA');
            """)).mappings()]
            owners = [{"user": r['UserName'], "type": r['UserType']} for r in conn.execute(text(f"""
                SELECT dp.name AS UserName, dp.type_desc AS UserType
                FROM {qdb}.sys.database_role_members drm
                JOIN {qdb}.sys.database_principals dp ON drm.member_principal_id = dp.principal_id
                JOIN {qdb}.sys.database_principals rp ON drm.role_principal_id = rp.principal_id
                WHERE rp.name = 'db_owner' AND dp.name <> 'dbo';
            """)).mappings()]
        audit('security_scan', alias=server_name, db=db_name, success=True)
        return jsonify({"orphaned": orphaned, "owners": owners})
    except Exception as e:
        return internal_error('security_scan', e, alias=server_name, db=db_name)

# ==========================================
# 🚀 INITIALIZATION & MIGRATION
# ==========================================
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        try:
            db.session.execute(text("ALTER TABLE server_config ADD COLUMN is_disabled BOOLEAN DEFAULT 0"))
            db.session.commit()
            print("✅ Successfully migrated database: Added is_disabled column.")
        except Exception:
            db.session.rollback()

        try:
            db.session.execute(text("ALTER TABLE server_config ADD COLUMN service_name VARCHAR(255)"))
            db.session.commit()
            print("✅ Successfully migrated database: Added service_name column.")
        except Exception:
            db.session.rollback()

    if os.path.exists('config.json'):
        try:
            with open('config.json', 'r') as f:
                old_configs = json.load(f)
            for alias, c in old_configs.items():
                if not ServerConfig.query.filter_by(alias=alias).first():
                    server = ServerConfig(alias=alias, host=c.get("host"), port=c.get("port"), type=c.get("type", "sqlserver"), service_name=c.get("service_name"), user=c.get("user"), password=c.get("password"))
                    db.session.add(server)
            db.session.commit()
            os.rename('config.json', 'config.json.backup_migrated')
            print("✅ Successfully migrated config.json to SQLite database.")
        except Exception as e:
            print(f"Migration error: {e}")

    scheduler = BackgroundScheduler()
    scheduler.add_job(func=master_background_scan, trigger="interval", days=7, next_run_time=datetime.datetime.now())
    scheduler.start()

    # Comment out or delete the old Flask dev server
    # app.run(host='0.0.0.0', port=5000, threaded=True)
        
    # Use Waitress for production instead
    from waitress import serve
    print(f"Starting production server on http://{BIND_HOST}:{BIND_PORT}")
    # threads: a single index refresh scan can run ~10 min; default 4 threads
    # starves /api/metrics and every other UI request during that window.
    serve(app, host=BIND_HOST, port=BIND_PORT, threads=16, channel_timeout=600)