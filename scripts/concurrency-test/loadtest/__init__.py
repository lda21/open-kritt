"""Controlled live concurrency test for an open-kritt engine (stdlib only).

Steps the engine through fixed host-wide concurrency levels over work the
operator already created, then optionally verifies adaptive mode. Reads the
database with SELECT statements only, changes only live concurrency settings
in the engine runtime file and always restores them.
"""

__all__ = ["__version__"]
__version__ = "1.0.0"
