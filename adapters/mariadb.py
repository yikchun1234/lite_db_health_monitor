"""MariaDB uses the MySQL-compatible adapter.

Kept as a separate module so the platform registry remains explicit and a
future MariaDB-specific difference has a clear place to live.
"""
from .mysql import (  # noqa: F401
    CAPABILITIES,
    connect_url,
    get_indexes,
    get_metrics,
    get_security,
    list_databases,
    list_tables,
    qi,
    scan_ghost_tables,
    scan_indexes,
    validate_db,
    validate_table,
)
