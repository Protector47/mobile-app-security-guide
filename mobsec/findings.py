"""Finding type shared by all checkers."""
from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True)
class Finding:
    rule: str        # checker rule ID, e.g. AND-DEBUGGABLE
    control: str     # control ID in controls/controls.yaml
    severity: str    # info | low | medium | high | critical
    file: str
    message: str
    element: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def at_or_above(findings, threshold: str):
    floor = SEVERITY_ORDER[threshold]
    return [f for f in findings if SEVERITY_ORDER[f.severity] >= floor]
