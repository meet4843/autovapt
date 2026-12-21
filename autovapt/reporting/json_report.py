"""Machine-readable JSON report (for pipelines / re-import / diffing)."""
from __future__ import annotations

import json
import os

from .. import __version__, __owasp_edition__


def generate_json(result, config, path):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    data = {
        "tool": "AutoVAPT",
        "version": __version__,
        "owasp_edition": __owasp_edition__,
        "scan_id": result.scan_id,
        "target": result.target,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "authenticated": result.authenticated,
        "engines_used": result.engines_used,
        "discovery": result.profile.summary() if result.profile else {},
        "coverage_matrix": result.coverage,
        "findings": [f.to_dict() for f in result.findings_sorted()],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return path
