from __future__ import annotations

from typing import Any, Dict, List

from .rules import finding

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OSX-084", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))
