"""Registry of native checks + per-check metadata used for the coverage matrix."""
from __future__ import annotations

from .injection import SqlInjectionCheck, ReflectedXssCheck
from .access_control import CsrfCheck, IdorCheck, OpenRedirectCheck, ProtectedAreaCheck
from .auth import AuthCheck
from .crypto import CryptoCheck
from .misconfig import SecurityHeadersCheck, SensitiveFilesCheck
from .components import ComponentsCheck
from .ssrf import SsrfCheck
from .disclosure import DisclosureCheck


def native_checks():
    """Instantiate all native checks in execution order (passive first)."""
    return [
        SecurityHeadersCheck(),
        CryptoCheck(),
        ComponentsCheck(),
        DisclosureCheck(),
        CsrfCheck(),
        IdorCheck(),
        SsrfCheck(),
        SensitiveFilesCheck(),
        ProtectedAreaCheck(),
        OpenRedirectCheck(),
        SqlInjectionCheck(),
        ReflectedXssCheck(),
        AuthCheck(),
    ]
