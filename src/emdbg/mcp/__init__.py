# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
.. include:: README.md
"""

from __future__ import annotations

__all__ = ["create_mcp_server", "main"]


def create_mcp_server():
    from .server import create_server
    return create_server()


def main():
    from .__main__ import main as _main
    _main()
