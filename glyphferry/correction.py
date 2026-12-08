"""Top-level alias module for source correction deltas.

The implementation lives in :mod:`glyphferry.session.correction`; this shim
allows ``from glyphferry.correction import ...`` as an alternative path.
"""

from glyphferry.session.correction import *  # noqa: F401,F403
from glyphferry.session.correction import __all__ as _correction_all

__all__ = _correction_all
