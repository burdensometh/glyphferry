"""Delta-vocabulary alias module for :mod:`glyphferry.session.correction`.

The correction delta format and its implementation live in
:mod:`glyphferry.session.correction`; this module re-exports the public API
under delta-oriented names for callers that think of the artifact as a delta.
"""

from glyphferry.session.correction import *  # noqa: F401,F403
from glyphferry.session.correction import __all__ as _correction_all

__all__ = _correction_all
