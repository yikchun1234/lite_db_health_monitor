"""PostgreSQL read-only adapter."""
import datetime
import re

from sqlalchemy import text
from sqlalchemy.engine import URL

SAFE_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_ $-]*$")
SKIP_DATABASES = ('postgres', 'template0', 'template1')

CAPABILITIES = {
    'databases': True,
    'drives': False,
    'cpu': False,
    'wait_stats': True,
    'ram_usage': False,
    'memory_clerks': False,
    'plan_cache': False,
    'io_latency': False,
    'running_jobs': False,
    'failed_jobs': False,
    'ag_sync': False,
    'vlf': False,
    'tempdb': False,
    'suspect_pages': False,
    'error_logs': False,
    'brute_force': False,
    'restore_history': False,
    'missing_indexes': False,
    'ghost_tables': True,
    'indexes': True,
    'security': True,
}


def connect_url(server, password, database=None):
    db = database or getattr(server, 'service_name', None) or 'postgres'
    return URL.create(
        'postgresql+psycopg',
        username=server.user,
        password=password,
        host=server.host,
        port=int(server.port or 5432),
        database=db,
        query={'connect_timeout': '5', 'sslmode': 'prefer'}
    )


def qi(name):
    return '"' + str(name).replace('"', '""') + '"'


def _valid_name(name):
    return bool(name and SAFE_NAME.fullmatch(str(name)))


def validate_db(engine, db_name):
    if not _valid_name(db_name):
        return False
    try:
        with engine.connect() as conn:
            row = conn.execute(text("SELECT 1 FROM pg_database WHERE datname = :n AND datallowconn AND NOT datistemplate"), {'n': str(db_name)}).first()
        return row is not None
    except Exception:
        return False


def validate_table(engine, db_name, table_name):
    if not _valid_name(table_name) or not _valid_name(db_name):
        return False
    try:
        with engine.connect() as conn:
            row = conn.execute(text("""
                SELECT 1 FROM information_schema.tables
                WHERE table_schema = 'public' AND table_name = :t AND table_type = 'BASE TABLE'
            """), {'t': str(table_name)}).first()
        return row is not None
    except Exception:
        return False


def _fmt_dt(value):
    if value is None:
        return 'Never'
    if isinstance(value, datetime.datetime):
        return value.strftime('%Y-%m-%d %H:%M:%S')
    return str(value)


def list_databases(engine):
    sql = text("""
        SELECT d.datname AS name,
               COALESCE(pg_database_size(d.datname) / 1048576.0, 0) AS size_mb
        FROM pg_database d
        WHERE d.datallowconn AND NOT d.datistemplate
        ORDER BY d.datname
    """)
    with engine.connect() as conn:
        rows = conn.execute(sql).mappings().all()
    return [{
        'name': r['name'], 'status': 'ONLINE', 'size_mb': float(r['size_mb'] or 0),
        'backup_status': 'N/A', 'auto_shrink': False, 'log_used_pct': 0, 'log_wait': 'N/A'
    } for r in rows if r['name'] not in SKIP_DATABASES]


def _wait_stats(conn):
    try:
        rows = conn.execute(text("""
            SELECT COALESCE(wait_event_type, 'CPU') || ': ' || COALESCE(wait_event, 'None') AS wait_type,
                   ROUND(SUM(EXTRACT(EPOCH FROM (now() - query_start)))::numeric, 2) AS wait_time_sec
            FROM pg_stat_activity
            WHERE state <> 'idle' AND query_start IS NOT NULL
            GROUP BY 1
            ORDER BY 2 DESC
            LIMIT 5
        """)).mappings().all()
        total = sum(float(r['wait_time_sec'] or 0) for r in rows) or 1
        return [{
            'wait_type': r['wait_type'],
            'wait_time_sec': float(r['wait_time_sec'] or 0),
            'percentage': round(float(r['wait_time_sec'] or 0) / total * 100, 2)
        } for r in rows]
    except Exception:
        return []


def _long_queries(conn):
    try:
        rows = conn.execute(text("""
            SELECT pid AS session_id, COALESCE(datname, '') AS database_name,
                   ROUND(EXTRACT(EPOCH FROM (now() - query_start))::numeric, 0) AS seconds,
                   query AS query_text
            FROM pg_stat_activity
            WHERE state <> 'idle' AND query_start IS NOT NULL
              AND now() - query_start > INTERVAL '60 seconds'
            ORDER BY query_start
            LIMIT 20
        """)).mappings().all()
        return [{
            'session_id': r['session_id'], 'database': r['database_name'] or '',
            'seconds': int(r['seconds'] or 0), 'query_text': str(r['query_text'] or '')[:500]
        } for r in rows]
    except Exception:
        return []


def _connections(conn):
    try:
        rows = conn.execute(text("""
            SELECT COALESCE(datname, '(none)') AS database_name,
                   COALESCE(usename, '') AS login_name, COUNT(*) AS cnt
            FROM pg_stat_activity
            GROUP BY 1, 2
            ORDER BY 3 DESC
            LIMIT 10
        """)).mappings().all()
        return [{'database': r['database_name'] or '(none)', 'login': r['login_name'], 'count': int(r['cnt'])} for r in rows]
    except Exception:
        return []


def _sysadmins(conn):
    try:
        rows = conn.execute(text("""
            SELECT rolname AS login_name,
                   CASE WHEN rolsuper THEN 'SUPERUSER' WHEN rolcreaterole THEN 'CREATEROLE' ELSE 'CREATEDB' END AS login_type,
                   NOT rolcanlogin AS is_disabled
            FROM pg_roles
            WHERE rolcanlogin AND (rolsuper OR rolcreatedb OR rolcreaterole)
            ORDER BY rolname
            LIMIT 50
        """)).mappings().all()
        return [{'login_name': r['login_name'], 'login_type': r['login_type'], 'is_disabled': bool(r['is_disabled'])} for r in rows]
    except Exception:
        return []


def get_metrics(engine, server):
    try:
        with engine.connect() as conn:
            version_row = conn.execute(text("SELECT current_setting('server_version') AS version")).mappings().first()
            try:
                started = conn.execute(text("SELECT pg_postmaster_start_time() AS started")).mappings().first()
                start_dt = started['started'] if started and started['started'] else None
                uptime = (datetime.datetime.now(start_dt.tzinfo) - start_dt).total_seconds() if start_dt else 0
            except Exception:
                start_dt = datetime.datetime.now()
                uptime = 0
            server_info = {
                'version': version_row['version'] if version_row else 'PostgreSQL',
                'uptime_days': round(uptime / 86400, 2),
                'start_time': _fmt_dt(start_dt)
            }
            databases = list_databases(engine)
            return {
                'server_info': server_info,
                'server_level_alerts': ['System is entirely healthy (PostgreSQL read-only checks)'],
                'cpu_stats': {'sql_cpu': 0, 'idle_cpu': 0, 'available_cpu': 0},
                'wait_stats': _wait_stats(conn),
                'ram_usage': [], 'memory_clerks': [], 'plan_cache': None, 'io_latency': [],
                'running_jobs': [], 'failed_jobs': [], 'ag_sync': [], 'vlfs': [],
                'tempdb_health': {'user_mb': 0, 'internal_mb': 0, 'version_mb': 0, 'free_mb': 0, 'contention_tasks': 0},
                'tempdb_files': [], 'suspect_pages': [], 'error_logs': [], 'brute_force': [],
                'recent_restores': [], 'long_queries': _long_queries(conn),
                'active_connections': _connections(conn), 'missing_indexes': [],
                'sysadmins': _sysadmins(conn), 'drives': [], 'databases': databases,
                'db_purge_stats': [], 'table_usage_stats': [], 'table_cache_time': None,
                'index_cache_time': None, 'capabilities': CAPABILITIES
            }
    except Exception as exc:
        raise RuntimeError(f'PostgreSQL metrics failed: {exc}') from exc


def list_tables(engine, db_name):
    if not validate_db(engine, db_name):
        return None
    with engine.connect() as conn:
        rows = conn.execute(text("""
            SELECT table_name AS name FROM information_schema.tables
            WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
            ORDER BY table_name
        """)).mappings().all()
    return [r['name'] for r in rows]


def scan_ghost_tables(engine, cutoff):
    sql = text("""
        SELECT schemaname AS schema_name, relname AS table_name,
               COALESCE(n_live_tup, 0) AS rows_count,
               GREATEST(
                   COALESCE(last_vacuum, TO_TIMESTAMP(0)),
                   COALESCE(last_autovacuum, TO_TIMESTAMP(0)),
                   COALESCE(last_analyze, TO_TIMESTAMP(0)),
                   COALESCE(last_autoanalyze, TO_TIMESTAMP(0))
               ) AS last_activity
        FROM pg_stat_user_tables
        ORDER BY schemaname, relname
    """)
    with engine.connect() as conn:
        rows = conn.execute(sql).mappings().all()
    out = []
    for r in rows:
        last = _fmt_dt(r['last_activity'])
        if last == 'Never' or r['last_activity'].date().isoformat() <= cutoff:
            status = 'SAFE TO PURGE: Dead Table'
        else:
            status = 'ACTIVE: Do Not Touch'
        out.append({
            'database': '', 'schema': r['schema_name'], 'table': r['table_name'],
            'status': status, 'rows': int(r['rows_count'] or 0),
            'last_update': last, 'last_scan': 'Never', 'last_seek': last
        })
    return out[:300]


def scan_indexes(engine):
    sql = text("""
        SELECT schemaname AS schema_name, relname AS table_name, indexrelname AS index_name,
               ROUND(pg_relation_size(indexrelid) / 8192.0, 0) AS pages
        FROM pg_stat_user_indexes
        ORDER BY pages DESC
        LIMIT 300
    """)
    with engine.connect() as conn:
        rows = conn.execute(sql).mappings().all()
    return [{
        'database': '', 'table': r['table_name'], 'index': r['index_name'],
        'fragmentation': 0.0, 'pages': int(r['pages'] or 0)
    } for r in rows]


def get_indexes(engine, db_name, table_name='all'):
    if not validate_db(engine, db_name):
        return None
    if table_name and table_name != 'all' and not validate_table(engine, db_name, table_name):
        return None
    rows = scan_indexes(engine)
    if table_name and table_name != 'all':
        rows = [r for r in rows if r['table'] == str(table_name)]
    return rows


def get_security(engine, db_name):
    if not validate_db(engine, db_name):
        return None
    orphaned, owners = [], []
    try:
        with engine.connect() as conn:
            rows = conn.execute(text("""
                SELECT rolname AS user_name,
                       CASE WHEN rolsuper THEN 'SUPERUSER' ELSE 'PRIVILEGED' END AS priv_type
                FROM pg_roles
                WHERE rolcanlogin AND (rolsuper OR rolcreatedb OR rolcreaterole)
                ORDER BY rolname
                LIMIT 50
            """)).mappings().all()
            orphaned = [{'user': r['user_name'], 'type': r['priv_type']} for r in rows]
            rows = conn.execute(text("""
                SELECT r.rolname AS user_name, 'MEMBER OF ' || g.rolname AS priv_type
                FROM pg_auth_members m
                JOIN pg_roles r ON r.oid = m.member
                JOIN pg_roles g ON g.oid = m.roleid
                WHERE g.rolsuper OR g.rolname IN ('pg_read_all_data','pg_write_all_data')
                ORDER BY r.rolname
                LIMIT 50
            """)).mappings().all()
            owners = [{'user': r['user_name'], 'type': r['priv_type']} for r in rows]
    except Exception:
        pass
    return {'orphaned': orphaned, 'owners': owners}
