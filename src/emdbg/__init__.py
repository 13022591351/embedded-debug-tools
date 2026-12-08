# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

"""
.. include:: ../../README.md
"""

from importlib.metadata import version, PackageNotFoundError
try:
    __version__ = version("emdbg")
except PackageNotFoundError:
    __version__ = "0.0.0"


import importlib

from . import logger
from . import utils

_LAZY_SUBMODULES = ("analyze", "bench", "debug", "io", "mcp", "patch", "power", "serial")

__all__ = ["analyze", "bench", "debug", "io", "logger", "mcp", "patch", "power", "serial", "utils"]


def __getattr__(name: str):
    if name in _LAZY_SUBMODULES:
        mod = importlib.import_module(f".{name}", __name__)
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__():
    return sorted(set(globals().keys()) | set(_LAZY_SUBMODULES))

# Silence warnings about path import order when calling modules directly
import sys
if not sys.warnoptions:
    import warnings
    warnings.filterwarnings('ignore', category=RuntimeWarning, module='runpy')
