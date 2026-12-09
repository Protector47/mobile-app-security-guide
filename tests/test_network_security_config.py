from datetime import date

from mobsec.android import check_network_security_config as check
from tests.conftest import rules

TODAY = date(2026, 12, 9)


def nsc(inner):
    return f"<network-security-config>{inner}</network-security-config>".encode()


def test_example_is_clean(read):
    assert check(read("examples/android/network_security_config.xml"), today=TODAY) == []


def test_bad_fixture(read):
    found = rules(check(read("tests/fixtures/bad_nsc.xml"), today=TODAY))
    assert found == {"NSC-CLEARTEXT", "NSC-USER-CA", "NSC-PIN-BACKUP", "NSC-PIN-EXPIRED", "NSC-PIN-NOEXP"}


def test_user_ca_in_debug_overrides_ok():
    data = nsc('<debug-overrides><trust-anchors><certificates src="user"/></trust-anchors></debug-overrides>')
    assert check(data, today=TODAY) == []


def test_user_ca_in_domain_config_flagged():
    data = nsc('<domain-config><domain>a.example</domain><trust-anchors>'
               '<certificates src="user"/></trust-anchors></domain-config>')
    assert rules(check(data, today=TODAY)) == {"NSC-USER-CA"}


def test_nested_domain_config_checked():
    data = nsc('<domain-config><domain>a.example</domain>'
               '<domain-config cleartextTrafficPermitted="true"><domain>b.a.example</domain>'
               '</domain-config></domain-config>')
    assert rules(check(data, today=TODAY)) == {"NSC-CLEARTEXT"}


def test_pin_expiration_in_future_ok():
    data = nsc('<domain-config><domain>a</domain><pin-set expiration="2027-01-01">'
               '<pin digest="SHA-256">x</pin><pin digest="SHA-256">y</pin></pin-set></domain-config>')
    assert check(data, today=TODAY) == []


def test_bad_expiration_format():
    data = nsc('<domain-config><domain>a</domain><pin-set expiration="31/12/2027">'
               '<pin digest="SHA-256">x</pin><pin digest="SHA-256">y</pin></pin-set></domain-config>')
    assert rules(check(data, today=TODAY)) == {"NSC-PIN-BADDATE"}


def test_cleartext_false_explicit_ok():
    assert check(nsc('<base-config cleartextTrafficPermitted="false"/>'), today=TODAY) == []
