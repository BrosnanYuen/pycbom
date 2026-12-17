"""High-level convenience API for pycbom."""

from __future__ import annotations

import asyncio
from typing import Any

from .cbom.audit import audit, check_compliance
from .cbom.diff import diff_cboms
from .cbom.validate import validate_cbom
from .models import ScanConfig, ScanResult
from .scanner import Scanner, enrich_cbom, scan_to_cbom, scan_to_json


async def scan_async(target: str, **config_kwargs: Any) -> ScanResult:
    cfg = ScanConfig(**{k: v for k, v in config_kwargs.items() if k in ScanConfig.__dataclass_fields__})
    return await asyncio.to_thread(Scanner(cfg).scan_path, target)


def compliance_check(bom_or_result: Any, policy: str = "quantum_safe") -> dict[str, Any]:
    return check_compliance(bom_or_result, policy=policy)


class _ComplianceModule:
    check = staticmethod(compliance_check)


compliance = _ComplianceModule()

__all__ = [
    "Scanner", "ScanConfig", "ScanResult", "scan_to_cbom", "scan_to_json",
    "scan_async", "validate_cbom", "audit", "compliance", "enrich_cbom", "diff_cboms",
]
