"""Rules the checker emits must point at controls that list them."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PAIR = re.compile(r'Finding\(\s*"([A-Z]+-[A-Z0-9-]+)",\s*"([A-Z]+-\d{2})"')


def load():
    return {c["id"]: c for c in yaml.safe_load((ROOT / "controls/controls.yaml").read_text())["controls"]}


def test_every_emitted_control_exists_and_lists_the_rule():
    controls = load()
    pairs = {m for f in (ROOT / "mobsec").glob("*.py") for m in PAIR.findall(f.read_text())}
    assert len(pairs) >= 20
    for rule, ctrl in pairs:
        assert ctrl in controls, f"{rule} points at unknown control {ctrl}"
        assert rule in (controls[ctrl].get("check") or []), f"{ctrl} does not list {rule}"


def test_catalog_size_and_families():
    controls = load()
    assert len(controls) >= 45
    fams = {cid.split("-")[0] for cid in controls}
    assert fams == {"ARC", "STOR", "CRYP", "AUTH", "NET", "PLAT", "CODE", "RES", "PRIV", "REL"}
