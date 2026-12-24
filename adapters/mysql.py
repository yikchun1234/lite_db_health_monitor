"""MySQL read-only adapter for Lite DB Health Monitor.

All functions here are deliberately side-effect free: they only SELECT from
information_schema / performance_schema and return the normalized JSON shape
that templates/index.html already consumes.
"""
import datetime
import re

from sqlalchemy import text
from sqlalchemy.engine import URL

SAFE_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_ $-]*$")
SKIP_SCHEMAS = ('mysql', 'information_schema', 'performance_schema', 'sys')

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


def connect_url(server, password):
    port = int(server.port or 3306)
    return URL.create(
        'mysql+pymysql',
        username=server.user,
        password=password,
        host=server.host,
        port=port,
        database='mysql',
        query={'charset': 'utf8mb4', 'connect_timeout': '5'}
    )


def qi(name):
    return '`' + str(name).replace('`', '``') + '`'


def _validate(engine, kind, name):
    if not name or not SAFE_NAME.fullmatch(str(name)):
        return False
    sql = text("SELECT SCHEMA_NAME AS n FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = :n") \
        if kind == 'db' else None
    if kind == 'table':
        return False  # table validation needs a db; handled in validate_table()
    try:
        with engine.connect() as conn:
            return conn.execute(sql, {'n': str(name)}).first() is not None
    except Exception:
        return False


def validate_db(engine, db_name):
    return _validate(engine, 'db', db_name)


def validate_table(engine, db_name, table_name):
    if not validate_db(engine, db_name) or not table_name or not SAFE_NAME.fullmatch(str(table_name)):
        return False
    try:
        with engine.connect() as conn:
            row = conn.execute(text(
                "SELECT TABLE_NAME FROM information_schema.TABLES "
                "WHERE TABLE_SCHEMA = :d AND TABLE_NAME = :t AND TABLE_TYPE = 'BASE TABLE'"
            ), {'d': str(db_name), 't': str(table_name)}).first()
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
        SELECT s.SCHEMA_NAME AS name,
               COALESCE(SUM(t.DATA_LENGTH + t.INDEX_LENGTH) / 1024 / 1024, 0) AS size_mb
        FROM information_schema.SCHEMATA s
        LEFT JOIN information_schema.TABLES t ON t.TABLE_SCHEMA = s.SCHEMA_NAME
        WHERE s.SCHEMA_NAME NOT IN ('mysql','information_schema','performance_schema','sys')
        GROUP BY s.SCHEMA_NAME
        ORDER BY s.SCHEMA_NAME
    """)
    with engine.connect() as conn:
        rows = conn.execute(sql).mappings().all()
    return [{
        'name': r['name'], 'status': 'ONLINE', 'size_mb': float(r['size_mb'] or 0),
        'backup_status': 'N/A', 'auto_shrink': False, 'log_used_pct': 0, 'log_wait': 'N/A'
    } for r in rows]


def _wait_stats(conn):
    try:
        rows = conn.execute(text("""
            SELECT EVENT_NAME AS wait_type,
                   ROUND(SUM_TIMER_WAIT / 1000000000000, 2) AS wait_time_sec
            FROM performance_schema.events_waits_summary_global_by_event_name
            WHERE SUM_TIMER_WAIT > 0 AND EVENT_NAME <> 'idle'
            ORDER BY SUM_TIMER_WAIT DESC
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
            SELECT ID AS session_id, DB AS database_name, TIME AS seconds, INFO AS query_text
            FROM information_schema.PROCESSLIST
            WHERE TIME > 60 AND COMMAND <> 'Sleep' AND INFO IS NOT NULL
            ORDER BY TIME DESC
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
            SELECT COALESCE(DB, '') AS database_name, USER AS login_name, COUNT(*) AS cnt
            FROM information_schema.PROCESSLIST
            GROUP BY COALESCE(DB, ''), USER
            ORDER BY cnt DESC
            LIMIT 10
        """)).mappings().all()
        return [{'database': r['database_name'] or '(none)', 'login': r['login_name'], 'count': int(r['cnt'])} for r in rows]
    except Exception:
        return []


def _sysadmins(conn):
    try:
        rows = conn.execute(text("""
            SELECT GRANTEE AS login_name, PRIVILEGE_TYPE AS login_type
            FROM information_schema.USER_PRIVILEGES
            WHERE PRIVILEGE_TYPE IN ('ALL PRIVILEGES','SUPER','GRANT OPTION')
            LIMIT 50
        """)).mappings().all()
        return [{'login_name': r['login_name'], 'login_type': r['login_type'], 'is_disabled': False} for r in rows]
    except Exception:
        return []


def get_metrics(engine, server):
    alerts = []
    try:
        with engine.connect() as conn:
            version_row = conn.execute(text("SELECT VERSION() AS version")).mappings().first()
            try:
                uptime_row = conn.execute(text("SHOW GLOBAL STATUS LIKE 'Uptime'")).mappings().first()
                uptime = int(uptime_row['Value']) if uptime_row else 0
            except Exception:
                uptime = 0
            started = datetime.datetime.now() - datetime.timedelta(seconds=uptime)
            server_info = {
                'version': version_row['version'] if version_row else 'MySQL',
                'uptime_days': round(uptime / 86400, 2),
                'start_time': started.strftime('%Y-%m-%d %H:%M:%S')
            }
            databases = list_databases(engine)
            return {
                'server_info': server_info,
                'server_level_alerts': alerts if alerts else ['System is entirely healthy (MySQL read-only checks)'],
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
        raise RuntimeError(f'MySQL metrics failed: {exc}') from exc


def list_tables(engine, db_name):
    if not validate_db(engine, db_name):
        return None
    sql = text("""
        SELECT TABLE_NAME AS name FROM information_schema.TABLES
        WHERE TABLE_SCHEMA = :d AND TABLE_TYPE = 'BASE TABLE'
        ORDER BY TABLE_NAME
    """)
    with engine.connect() as conn:
        return [r['name'] for r in conn.execute(sql, {'d': str(db_name)}).mappings()]


def scan_ghost_tables(engine, cutoff):
    sql = text("""
        SELECT TABLE_SCHEMA AS database_name, TABLE_NAME AS table_name,
               COALESCE(TABLE_ROWS, 0) AS rows_count,
               UPDATE_TIME AS update_time, CREATE_TIME AS create_time
        FROM information_schema.TABLES
        WHERE TABLE_TYPE = 'BASE TABLE'
          AND TABLE_SCHEMA NOT IN ('mysql','information_schema','performance_schema','sys')
        ORDER BY TABLE_SCHEMA, TABLE_NAME
    """)
    with engine.connect() as conn:
        rows = conn.execute(sql).mappings().all()
    out = []
    for r in rows:
        upd = _fmt_dt(r['update_time'])
        created = _fmt_dt(r['create_time'])
        if upd == 'Never' or (r['update_time'] and r['update_time'].date().isoformat() <= cutoff):
            status = 'SAFE TO PURGE: Dead Table'
        else:
            status = 'ACTIVE: Do Not Touch'
        out.append({
            'database': r['database_name'], 'schema': r['database_name'], 'table': r['table_name'],
            'status': status, 'rows': int(r['rows_count'] or 0),
            'last_update': upd, 'last_scan': 'Never', 'last_seek': created
        })
    return out[:300]


def scan_indexes(engine):
    sql = text("""
        SELECT t.TABLE_SCHEMA AS database_name, t.TABLE_NAME AS table_name,
               s.INDEX_NAME AS index_name,
               ROUND(t.DATA_FREE / GREATEST(t.DATA_FREE + t.DATA_LENGTH + t.INDEX_LENGTH, 1) * 100, 2) AS fragmentation,
               ROUND((t.DATA_LENGTH + t.INDEX_LENGTH) / 16384, 0) AS pages
        FROM information_schema.TABLES t
        JOIN information_schema.STATISTICS s
          ON s.TABLE_SCHEMA = t.TABLE_SCHEMA AND s.TABLE_NAME = t.TABLE_NAME
        WHERE t.TABLE_TYPE = 'BASE TABLE'
          AND t.TABLE_SCHEMA NOT IN ('mysql','information_schema','performance_schema','sys')
          AND t.DATA_FREE > 0 AND s.INDEX_NAME <> 'PRIMARY'
        GROUP BY t.TABLE_SCHEMA, t.TABLE_NAME, s.INDEX_NAME, t.DATA_FREE, t.DATA_LENGTH, t.INDEX_LENGTH
        ORDER BY fragmentation DESC
        LIMIT 300
    """)
    with engine.connect() as conn:
        rows = conn.execute(sql).mappings().all()
    return [{
        'database': r['database_name'], 'table': r['table_name'], 'index': r['index_name'],
        'fragmentation': float(r['fragmentation'] or 0), 'pages': int(r['pages'] or 0)
    } for r in rows]


def get_indexes(engine, db_name, table_name='all'):
    if not validate_db(engine, db_name):
        return None
    if table_name and table_name != 'all' and not validate_table(engine, db_name, table_name):
        return None
    rows = scan_indexes(engine)
    rows = [r for r in rows if r['database'] == str(db_name)]
    if table_name and table_name != 'all':
        rows = [r for r in rows if r['table'] == str(table_name)]
    return rows


def get_security(engine, db_name):
    if not validate_db(engine, db_name):
        return None
    orphaned = []
    owners = []
    try:
        with engine.connect() as conn:
            rows = conn.execute(text("""
                SELECT GRANTEE AS user_name, PRIVILEGE_TYPE AS priv_type
                FROM information_schema.USER_PRIVILEGES
                WHERE PRIVILEGE_TYPE IN ('ALL PRIVILEGES','SUPER','GRANT OPTION')
                LIMIT 50
            """)).mappings().all()
            orphaned = [{'user': r['user_name'], 'type': r['priv_type']} for r in rows]
            rows = conn.execute(text("""
                SELECT GRANTEE AS user_name, PRIVILEGE_TYPE AS priv_type
                FROM information_schema.SCHEMA_PRIVILEGES
                WHERE TABLE_SCHEMA = :d AND PRIVILEGE_TYPE = 'ALL PRIVILEGES'
                LIMIT 50
            """), {'d': str(db_name)}).mappings().all()
            owners = [{'user': r['user_name'], 'type': r['priv_type']} for r in rows]
    except Exception:
        pass
    return {'orphaned': orphaned, 'owners': owners}
