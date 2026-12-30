# -*- coding: utf-8 -*-
"""能力包源码定义（纯数据），按包一文件便于审计与复用。"""
from .net import _PACK_NET  # noqa: F401
from .cred import _PACK_CRED  # noqa: F401
from .cred_extra import _PACK_CRED_EXTRA  # noqa: F401
from .cred_extra2 import _PACK_CRED_EXTRA2  # noqa: F401
from .av import _PACK_AV  # noqa: F401
from .ui import _PACK_UI  # noqa: F401
from .spread import _PACK_SPREAD  # noqa: F401
from .reg import _PACK_REG  # noqa: F401
from .collect import _PACK_COLLECT  # noqa: F401

__all__ = ['_PACK_NET', '_PACK_CRED', '_PACK_CRED_EXTRA', '_PACK_CRED_EXTRA2',
           '_PACK_AV', '_PACK_UI', '_PACK_SPREAD', '_PACK_REG', '_PACK_COLLECT']
