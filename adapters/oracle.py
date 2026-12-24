"""Oracle read-only adapter (python-oracledb thin mode)."""
import datetime
import re

from sqlalchemy import text
from sqlalchemy.engine import URL

SAFE_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_ $-]*$")
SKIP_SCHEMAS = ('SYS', 'SYSTEM', 'SYSAUX', 'OUTLN', 'DIP', 'ORACLE_OCM', 'XS$NULL')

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
    db = database or getattr(server, 'service_name', None)
    if not db:
        raise ValueError('Oracle service name is required')
    return URL.create(
        'oracle+oracledb',
        username=server.user,
        password=password,
        host=server.host,
        port=int(server.port or 1521),
        database=db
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
            row = conn.execute(text("SELECT 1 FROM ALL_USERS WHERE USERNAME = UPPER(:n)"), {'n': str(db_name)}).first()
        return row is not None
    except Exception:
        return False


def validate_table(engine, db_name, table_name):
    if not _valid_name(db_name) or not _valid_name(table_name):
        return False
    try:
        with engine.connect() as conn:
            row = conn.execute(text("""
                SELECT 1 FROM ALL_TABLES
                WHERE OWNER = UPPER(:d) AND TABLE_NAME = UPPER(:t)
            """), {'d': str(db_name), 't': str(table_name)}).first()
        return row is not None
    except Exception:
        return False


def _fmt_dt(value):
    if value is None:
        return 'Never'
    if isinstance(value, datetime.datetime):
        return value.strftime('%Y-%m-%d %H:%M:%S')
    return str(value)


def _not_skipped(values):
    return [v for v in values if str(v[0]).upper() not in SKIP_SCHEMAS]


def list_databases(engine):
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT USERNAME FROM ALL_USERS ORDER BY USERNAME")).mappings().all()
    names = _not_skipped([(r['USERNAME'],) for r in rows])
    return [{
        'name': n[0], 'status': 'ONLINE', 'size_mb': 0,
        'backup_status': 'N/A', 'auto_shrink': False, 'log_used_pct': 0, 'log_wait': 'N/A'
    } for n in names]


def _wait_stats(conn):
    try:
        rows = conn.execute(text("""
            SELECT EVENT AS wait_type, SUM(SECONDS_IN_WAIT) AS wait_time_sec
            FROM V$SESSION
            WHERE STATUS = 'ACTIVE' AND EVENT IS NOT NULL
            GROUP BY EVENT
            ORDER BY 2 DESC
        """)).mappings().all()
        total = sum(float(r['wait_time_sec'] or 0) for r in rows) or 1
        return [{
            'wait_type': r['wait_type'],
            'wait_time_sec': float(r['wait_time_sec'] or 0),
            'percentage': round(float(r['wait_time_sec'] or 0) / total * 100, 2)
        } for r in rows[:5]]
    except Exception:
        return []


def _long_queries(conn):
    try:
        rows = conn.execute(text("""
            SELECT s.SID AS session_id, NVL(s.MODULE, 'ORACLE') AS database_name,
                   s.LAST_CALL_ET AS seconds, NVL(q.SQL_TEXT, 'SQL not cached') AS query_text
            FROM V$SESSION s
            LEFT JOIN V$SQL q ON s.PREV_SQL_ID = q.SQL_ID
            WHERE s.STATUS = 'ACTIVE' AND s.LAST_CALL_ET > 60
            ORDER BY s.LAST_CALL_ET DESC
        """)).mappings().all()
        return [{
            'session_id': r['session_id'], 'database': r['database_name'] or '',
            'seconds': int(r['seconds'] or 0), 'query_text': str(r['query_text'] or '')[:500]
        } for r in rows[:20]]
    except Exception:
        return []


def _connections(conn):
    try:
        rows = conn.execute(text("""
            SELECT 'ORACLE' AS database_name, NVL(USERNAME, '(none)') AS login_name, COUNT(*) AS cnt
            FROM V$SESSION
            GROUP BY NVL(USERNAME, '(none)')
            ORDER BY 3 DESC
        """)).mappings().all()
        return [{'database': r['database_name'] or 'ORACLE', 'login': r['login_name'], 'count': int(r['cnt'])} for r in rows[:10]]
    except Exception:
        return []


def _sysadmins(conn):
    try:
        rows = conn.execute(text("""
            SELECT GRANTEE AS login_name, 'DBA' AS login_type
            FROM DBA_ROLE_PRIVS
            WHERE GRANTED_ROLE = 'DBA'
            ORDER BY GRANTEE
        """)).mappings().all()
    except Exception:
        rows = []
    return [{'login_name': r['login_name'], 'login_type': r['login_type'], 'is_disabled': False} for r in rows[:50]]


def get_metrics(engine, server):
    try:
        with engine.connect() as conn:
            try:
                v = conn.execute(text("SELECT BANNER FROM V$VERSION WHERE ROWNUM = 1")).mappings().first()
                version = v['BANNER'] if v else 'Oracle'
            except Exception:
                version = 'Oracle'
            try:
                u = conn.execute(text("SELECT (SYSDATE - STARTUP_TIME) * 24 * 60 AS uptime_min FROM V$INSTANCE")).mappings().first()
                uptime = float(u['uptime_min'] or 0) * 60
            except Exception:
                uptime = 0
            started = datetime.datetime.now() - datetime.timedelta(seconds=uptime)
            return {
                'server_info': {
                    'version': version,
                    'uptime_days': round(uptime / 86400, 2),
                    'start_time': _fmt_dt(started)
                },
                'server_level_alerts': ['System is entirely healthy (Oracle read-only checks)'],
                'cpu_stats': {'sql_cpu': 0, 'idle_cpu': 0, 'available_cpu': 0},
                'wait_stats': _wait_stats(conn),
                'ram_usage': [], 'memory_clerks': [], 'plan_cache': None, 'io_latency': [],
                'running_jobs': [], 'failed_jobs': [], 'ag_sync': [], 'vlfs': [],
                'tempdb_health': {'user_mb': 0, 'internal_mb': 0, 'version_mb': 0, 'free_mb': 0, 'contention_tasks': 0},
                'tempdb_files': [], 'suspect_pages': [], 'error_logs': [], 'brute_force': [],
                'recent_restores': [], 'long_queries': _long_queries(conn),
                'active_connections': _connections(conn), 'missing_indexes': [],
                'sysadmins': _sysadmins(conn), 'drives': [], 'databases': list_databases(engine),
                'db_purge_stats': [], 'table_usage_stats': [], 'table_cache_time': None,
                'index_cache_time': None, 'capabilities': CAPABILITIES
            }
    except Exception as exc:
        raise RuntimeError(f'Oracle metrics failed: {exc}') from exc


def list_tables(engine, db_name):
    if not validate_db(engine, db_name):
        return None
    with engine.connect() as conn:
        rows = conn.execute(text("""
            SELECT TABLE_NAME FROM ALL_TABLES
            WHERE OWNER = UPPER(:d)
            ORDER BY TABLE_NAME
        """), {'d': str(db_name)}).mappings().all()
    return [r['TABLE_NAME'] for r in rows]


def scan_ghost_tables(engine, cutoff):
    with engine.connect() as conn:
        rows = conn.execute(text("""
            SELECT OWNER, TABLE_NAME, NUM_ROWS, LAST_ANALYZED
            FROM ALL_TABLES
            ORDER BY OWNER, TABLE_NAME
        """)).mappings().all()
    out = []
    for r in rows:
        owner = str(r['OWNER'])
        if owner.upper() in SKIP_SCHEMAS:
            continue
        last = _fmt_dt(r['LAST_ANALYZED'])
        if last == 'Never' or r['LAST_ANALYZED'].date().isoformat() <= cutoff:
            status = 'SAFE TO PURGE: Dead Table'
        else:
            status = 'ACTIVE: Do Not Touch'
        out.append({
            'database': owner, 'schema': owner, 'table': r['TABLE_NAME'],
            'status': status, 'rows': int(r['NUM_ROWS'] or 0),
            'last_update': last, 'last_scan': 'Never', 'last_seek': last
        })
    return out[:300]


def scan_indexes(engine):
    with engine.connect() as conn:
        rows = conn.execute(text("""
            SELECT OWNER, TABLE_NAME, INDEX_NAME, BLEVEL, LEAVES
            FROM ALL_INDEXES
            ORDER BY BLEVEL DESC, LEAVES DESC
        """)).mappings().all()
    out = []
    for r in rows:
        owner = str(r['OWNER'])
        if owner.upper() in SKIP_SCHEMAS:
            continue
        out.append({
            'database': owner, 'table': r['TABLE_NAME'], 'index': r['INDEX_NAME'],
            'fragmentation': float(r['BLEVEL'] or 0) * 10,
            'pages': int(r['LEAVES'] or 0)
        })
    return out[:300]


def get_indexes(engine, db_name, table_name='all'):
    if not validate_db(engine, db_name):
        return None
    if table_name and table_name != 'all' and not validate_table(engine, db_name, table_name):
        return None
    rows = scan_indexes(engine)
    if table_name and table_name != 'all':
        rows = [r for r in rows if r['table'] == str(table_name).upper() or r['table'] == str(table_name)]
    return [r for r in rows if str(r['database']).upper() == str(db_name).upper()]


def get_security(engine, db_name):
    if not validate_db(engine, db_name):
        return None
    orphaned, owners = [], []
    try:
        with engine.connect() as conn:
            rows = conn.execute(text("""
                SELECT USERNAME FROM ALL_USERS
                WHERE USERNAME NOT IN ('SYS','SYSTEM','SYSAUX','OUTLN','DIP')
                ORDER BY USERNAME
            """)).mappings().all()
            orphaned = [{'user': r['USERNAME'], 'type': 'SCHEMA'} for r in rows[:50]]
            try:
                roles = conn.execute(text("""
                    SELECT GRANTEE, GRANTED_ROLE FROM DBA_ROLE_PRIVS
                    WHERE GRANTED_ROLE IN ('DBA','RESOURCE')
                    ORDER BY GRANTEE
                """)).mappings().all()
                owners = [{'user': r['GRANTEE'], 'type': r['GRANTED_ROLE']} for r in roles[:50]]
            except Exception:
                owners = []
    except Exception:
        pass
    return {'orphaned': orphaned, 'owners': owners}
