"""Shared adapter contract.

Adapters are plain modules/functions rather than classes so they can stay
stateless and import-safe. Every adapter must provide these callables:

    connect_url(server, password)
    list_databases(engine)
    get_metrics(engine, server)
    list_tables(engine, db_name)          -> None when identifier invalid
    get_indexes(engine, db_name, table)   -> None when identifier invalid
    get_security(engine, db_name)         -> None when identifier invalid
    scan_ghost_tables(engine, cutoff)
    scan_indexes(engine)
    CAPABILITIES: dict[str, bool]
"""
from abc import ABC, abstractmethod


class BaseAdapter(ABC):
    CAPABILITIES = {}

    @abstractmethod
    def connect_url(self, server, password):
        pass

    @abstractmethod
    def get_metrics(self, engine, server):
        pass
