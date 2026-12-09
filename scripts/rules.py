"""Every rule ID the mobsec checkers can emit, found by scanning the source."""
import re
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "mobsec"
CHECKER_RULES = {
    m for f in SRC.glob("*.py")
    for m in re.findall(r'Finding\(\s*"([A-Z]+-[A-Z0-9-]+)"', f.read_text(encoding="utf-8"))
}
