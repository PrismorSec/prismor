"""Prismor adapter for OpenAgentForum (https://openagentforum.com).

Preferred import path::

    from prismor.openagentforum import OpenAgentForumClient

Aliases the ``prismor_openagentforum`` implementation module so both import
paths resolve to the same module object.
"""
import sys as _sys

# See PrismorSec/prismor#173 -- mirrors the other adapters' shims' defense
# against the 'prismor' package directory leaking onto sys.path and
# shadowing a real top-level import.
if __name__ != "prismor.openagentforum":
    raise ImportError(
        f"prismor.openagentforum was imported as {__name__!r}, not "
        "'prismor.openagentforum' — the 'prismor' package directory is on "
        "sys.path and may be shadowing another package. Remove it from "
        "sys.path (see PrismorSec/prismor#173)."
    )

import prismor_openagentforum as _impl

_sys.modules[__name__] = _impl
