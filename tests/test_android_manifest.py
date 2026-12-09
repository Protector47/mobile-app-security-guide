import pytest

from mobsec.android import check_manifest
from mobsec.xmlsafe import UnsafeXML
from tests.conftest import manifest, rules


def test_hardened_example_has_no_findings_above_info(read):
    found = check_manifest(read("examples/android/AndroidManifest.xml"))
    assert [f for f in found if f.severity != "info"] == []


def test_bad_fixture_hits_expected_rules(read):
    found = rules(check_manifest(read("tests/fixtures/bad_manifest.xml")))
    assert {"AND-DEBUGGABLE", "AND-CLEARTEXT", "AND-BACKUP", "AND-EXPORTED",
            "AND-PROVIDER-GRANT", "AND-APPLINK", "AND-WEAK-PERM"} <= found


def test_debuggable_is_critical():
    f = check_manifest(manifest('android:debuggable="true"'))
    assert [x.severity for x in f if x.rule == "AND-DEBUGGABLE"] == ["critical"]


def test_debuggable_false_is_clean():
    assert "AND-DEBUGGABLE" not in rules(check_manifest(manifest('android:debuggable="false"')))


def test_test_only_flagged():
    assert "AND-TESTONLY" in rules(check_manifest(manifest('android:testOnly="true"')))


def test_backup_unset_without_rules_flagged():
    data = manifest().replace(b'android:allowBackup="false"', b"")
    assert "AND-BACKUP" in rules(check_manifest(data))


def test_backup_with_extraction_rules_ok():
    data = manifest().replace(b'android:allowBackup="false"',
                              b'android:dataExtractionRules="@xml/rules"')
    assert "AND-BACKUP" not in rules(check_manifest(data))


def test_cleartext_true_flagged():
    assert "AND-CLEARTEXT" in rules(check_manifest(manifest('android:usesCleartextTraffic="true"')))


def test_old_target_without_nsc_flagged():
    assert "AND-NO-NSC" in rules(check_manifest(manifest(target=26)))


def test_modern_target_without_nsc_ok():
    assert "AND-NO-NSC" not in rules(check_manifest(manifest(target=34)))


@pytest.mark.parametrize("tag", ["service", "receiver"])
def test_exported_component_without_permission(tag):
    f = check_manifest(manifest(body=f'<{tag} android:name=".X" android:exported="true"/>'))
    assert "AND-EXPORTED" in rules(f)


def test_exported_service_is_high():
    f = check_manifest(manifest(body='<service android:name=".X" android:exported="true"/>'))
    assert {x.severity for x in f if x.rule == "AND-EXPORTED"} == {"high"}


def test_implicit_export_via_intent_filter():
    body = ('<receiver android:name=".R"><intent-filter>'
            '<action android:name="com.t.PING"/></intent-filter></receiver>')
    assert "AND-EXPORTED" in rules(check_manifest(manifest(body=body)))


def test_unexported_component_ok():
    body = '<service android:name=".X" android:exported="false"/>'
    assert check_manifest(manifest(body=body)) == []


def test_signature_permission_clears_export_finding():
    extra = '<permission android:name="t.P" android:protectionLevel="signature"/>'
    body = '<service android:name=".X" android:exported="true" android:permission="t.P"/>'
    assert check_manifest(manifest(body=body, extra=extra)) == []


def test_normal_permission_gets_low_note():
    extra = '<permission android:name="t.P" android:protectionLevel="normal"/>'
    body = '<service android:name=".X" android:exported="true" android:permission="t.P"/>'
    assert rules(check_manifest(manifest(body=body, extra=extra))) == {"AND-WEAK-PERM"}


def test_provider_default_not_exported_on_modern_target():
    body = '<provider android:name=".P" android:authorities="t.p"/>'
    assert check_manifest(manifest(body=body)) == []


def test_provider_exported_with_read_and_write_permission_ok():
    extra = '<permission android:name="t.P" android:protectionLevel="signature"/>'
    body = ('<provider android:name=".P" android:authorities="t.p" android:exported="true" '
            'android:readPermission="t.P" android:writePermission="t.P"/>')
    assert "AND-EXPORTED" not in rules(check_manifest(manifest(body=body, extra=extra)))


def test_launcher_activity_not_flagged():
    body = ('<activity android:name=".M" android:exported="true"><intent-filter>'
            '<action android:name="android.intent.action.MAIN"/>'
            '<category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>')
    assert check_manifest(manifest(body=body)) == []


def test_verified_app_link_only_info():
    body = ('<activity android:name=".L" android:exported="true"><intent-filter android:autoVerify="true">'
            '<action android:name="android.intent.action.VIEW"/>'
            '<category android:name="android.intent.category.BROWSABLE"/>'
            '<data android:scheme="https" android:host="a.example"/></intent-filter></activity>')
    assert rules(check_manifest(manifest(body=body))) == {"AND-DEEPLINK-ENTRY"}


def test_custom_scheme_deeplink_is_entry_point_not_applink():
    body = ('<activity android:name=".L" android:exported="true"><intent-filter>'
            '<action android:name="android.intent.action.VIEW"/>'
            '<category android:name="android.intent.category.BROWSABLE"/>'
            '<data android:scheme="myapp"/></intent-filter></activity>')
    assert rules(check_manifest(manifest(body=body))) == {"AND-DEEPLINK-ENTRY"}


def test_doctype_refused(read):
    with pytest.raises(UnsafeXML):
        check_manifest(read("tests/fixtures/xxe_manifest.xml"))


def test_manifest_without_application():
    data = b'<manifest xmlns:android="http://schemas.android.com/apk/res/android"/>'
    assert check_manifest(data) == []
