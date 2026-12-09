import plistlib

import pytest

from mobsec.ios import check_info_plist
from tests.conftest import rules


def plist(d):
    return plistlib.dumps(d)


def test_example_is_clean(read):
    assert check_info_plist(read("examples/ios/Info.plist")) == []


def test_bad_fixture(read):
    found = rules(check_info_plist(read("tests/fixtures/bad_Info.plist")))
    assert found == {"IOS-ATS-ARBITRARY", "IOS-ATS-SCOPED", "IOS-ATS-HTTP", "IOS-ATS-TLS",
                     "IOS-ATS-PFS", "IOS-URL-SCHEME", "IOS-FILE-SHARING"}


def test_arbitrary_loads_high():
    f = check_info_plist(plist({"NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True}}))
    assert [(x.rule, x.severity) for x in f] == [("IOS-ATS-ARBITRARY", "high")]


def test_http_exception_without_subdomains_is_medium():
    d = {"NSAppTransportSecurity": {"NSExceptionDomains": {
        "a.example": {"NSExceptionAllowsInsecureHTTPLoads": True}}}}
    assert [(x.rule, x.severity) for x in check_info_plist(plist(d))] == [("IOS-ATS-HTTP", "medium")]


def test_tls12_exception_ok():
    d = {"NSAppTransportSecurity": {"NSExceptionDomains": {
        "a.example": {"NSExceptionMinimumTLSVersion": "TLSv1.2"}}}}
    assert check_info_plist(plist(d)) == []


@pytest.mark.parametrize("v", ["TLSv1.0", "TLSv1.1"])
def test_weak_tls_flagged(v):
    d = {"NSAppTransportSecurity": {"NSExceptionDomains": {"a": {"NSExceptionMinimumTLSVersion": v}}}}
    assert rules(check_info_plist(plist(d))) == {"IOS-ATS-TLS"}


def test_local_networking_is_info():
    f = check_info_plist(plist({"NSAppTransportSecurity": {"NSAllowsLocalNetworking": True}}))
    assert [x.severity for x in f] == ["info"]


def test_binary_plist_supported():
    data = plistlib.dumps({"UIFileSharingEnabled": True}, fmt=plistlib.FMT_BINARY)
    assert rules(check_info_plist(data)) == {"IOS-FILE-SHARING"}


def test_entity_refused():
    data = b'<?xml version="1.0"?><!DOCTYPE plist [<!ENTITY x "y">]><plist><dict/></plist>'
    with pytest.raises(ValueError):
        check_info_plist(data)


def test_empty_plist_clean():
    assert check_info_plist(plist({})) == []
