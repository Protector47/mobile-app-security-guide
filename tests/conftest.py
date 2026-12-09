from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"


@pytest.fixture
def read():
    def _read(rel):
        return (ROOT / rel).read_bytes()
    return _read


def rules(findings):
    return {f.rule for f in findings}


def manifest(app_attrs="", body="", target=34, extra=""):
    return f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="t">
  <uses-sdk android:targetSdkVersion="{target}" />
  {extra}
  <application android:allowBackup="false" {app_attrs}>{body}</application>
</manifest>""".encode()
