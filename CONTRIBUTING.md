# Contributing

Fixes, new controls, new checker rules and better test fixtures are welcome. Keep changes small and reviewable.

## Adding or changing a control

1. Edit `controls/controls.yaml`. Use the next free ID in the right family (`ARC`, `STOR`, `CRYP`, `AUTH`, `NET`, `PLAT`, `CODE`, `RES`, `PRIV`, `REL`).
2. Every control needs `title`, `severity`, `scope` (`android`, `ios`, `any`), `rationale`, `implement` and `verify`.
3. `verify` must be something a reviewer can run or click through on their own app. "Ensure X is configured" is not a verify step.
4. `refs` take OWASP MASVS v2 IDs like `MASVS-STORAGE-1`.

## Adding a checker rule

- Put it in `mobsec/android.py` or `mobsec/ios.py` with a rule ID like `AND-...`, `NSC-...` or `IOS-...`.
- Point it at a control, and add the rule ID to that control's `check` list. The validator fails if a rule is not mapped.
- Add a failing fixture and a passing case in `tests/`. Standard library only inside `mobsec/`.
- Never add DTD or entity processing to the XML parsing.

## Before opening a PR

```bash
pip install -r requirements.txt
python -m pytest -q
python scripts/validate_catalog.py
python scripts/check_links.py
python -m mobsec examples
```

## Scope

This repo is for people who build and ship mobile apps. Material that explains how to break into apps you do not own, bypass someone else's protections, or repackage third party apps will not be merged.

## Style

Short sentences. Concrete steps. No marketing language. Do not use em or en dashes.
