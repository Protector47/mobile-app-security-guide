"""Minimal SARIF 2.1.0 output so results show up in GitHub code scanning."""
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_sarif(findings, version: str) -> dict:
    rules = {}
    for f in findings:
        rules.setdefault(f.rule, {
            "id": f.rule,
            "shortDescription": {"text": f.rule},
            "properties": {"control": f.control},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "mobsec",
                "version": version,
                "informationUri": "https://github.com/Protector47/mobile-app-security-guide",
                "rules": list(rules.values()),
            }},
            "results": [{
                "ruleId": f.rule,
                "level": LEVEL[f.severity],
                "message": {"text": f"[{f.control}] {f.message}" + (f" ({f.element})" if f.element else "")},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}}}],
            } for f in findings],
        }],
    }
