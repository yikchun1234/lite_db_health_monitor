"""Database platform adapters.

Each adapter is stateless and never imports app.py, so a failure in one
adapter cannot affect another platform.
"""
from . import mysql, mariadb, postgresql, oracle

ADAPTERS = {
    'mysql': mysql,
    'mariadb': mariadb,
    'postgresql': postgresql,
    'oracle': oracle,
}

__all__ = ['ADAPTERS', 'mysql', 'mariadb', 'postgresql', 'oracle']
