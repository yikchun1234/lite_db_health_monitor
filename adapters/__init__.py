"""Database platform adapters.

Each adapter exposes the same normalized interface and never imports app.py,
so a failure in one adapter cannot affect another platform.
"""
from . import mysql

ADAPTERS = {
    'mysql': mysql,
}

__all__ = ['ADAPTERS', 'mysql']
