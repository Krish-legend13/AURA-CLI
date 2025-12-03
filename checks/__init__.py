"""Checks package - simple extensible check modules.

Each check module must expose a `run_check()` function that returns a dict:
  {
    'id': 'check_identifier',
    'title': 'Human readable title',
    'severity': 'CRITICAL'|'WARNING'|'INFO',
    'description': 'What was found',
    'recommendation': 'How to remediate'
  }

This package is intentionally small and meant to be extended with more
checks mirroring Lynis-style tests.
"""

__all__ = []
