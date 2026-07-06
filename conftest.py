"""Pytest bootstrap: make the engine package and top-level packages importable."""
import os
import sys

_ROOT = os.path.dirname(__file__)
for _p in (_ROOT, os.path.join(_ROOT, "engine")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
