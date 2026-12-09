"""iOS Info.plist checks: App Transport Security, URL schemes, file sharing.

Controls: NET-01, NET-02, PLAT-03, STOR-05.
"""
import plistlib

from .findings import Finding

WEAK_TLS = {"TLSv1.0", "TLSv1.1"}


def check_info_plist(data: bytes, path: str = "Info.plist"):
    if b"<!ENTITY" in data.upper():
        raise ValueError("ENTITY declarations are not allowed")
    plist = plistlib.loads(data)
    out = []
    ats = plist.get("NSAppTransportSecurity") or {}

    if ats.get("NSAllowsArbitraryLoads") is True:
        out.append(Finding("IOS-ATS-ARBITRARY", "NET-01", "high", path,
                           "NSAllowsArbitraryLoads is true. ATS is off for all connections.",
                           "NSAppTransportSecurity"))
    for key in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia"):
        if ats.get(key) is True:
            out.append(Finding("IOS-ATS-SCOPED", "NET-01", "medium", path,
                               f"{key} is true. Confirm the content really cannot be served over HTTPS.",
                               key))
    if ats.get("NSAllowsLocalNetworking") is True:
        out.append(Finding("IOS-ATS-LOCAL", "NET-01", "info", path,
                           "NSAllowsLocalNetworking is true. Fine for local device features, "
                           "confirm it is needed.", "NSAllowsLocalNetworking"))

    for domain, cfg in (ats.get("NSExceptionDomains") or {}).items():
        if not isinstance(cfg, dict):
            continue
        if cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True:
            sev = "high" if cfg.get("NSIncludesSubdomains") else "medium"
            out.append(Finding("IOS-ATS-HTTP", "NET-01", sev, path,
                               f"Plain HTTP allowed for {domain}"
                               + (" and all subdomains." if cfg.get("NSIncludesSubdomains") else "."),
                               domain))
        tls = cfg.get("NSExceptionMinimumTLSVersion")
        if tls in WEAK_TLS:
            out.append(Finding("IOS-ATS-TLS", "NET-02", "high", path,
                               f"Minimum TLS for {domain} lowered to {tls}.", domain))
        if cfg.get("NSExceptionRequiresForwardSecrecy") is False:
            out.append(Finding("IOS-ATS-PFS", "NET-02", "low", path,
                               f"Forward secrecy requirement disabled for {domain}.", domain))

    for entry in plist.get("CFBundleURLTypes") or []:
        for scheme in entry.get("CFBundleURLSchemes") or []:
            out.append(Finding("IOS-URL-SCHEME", "PLAT-03", "info", path,
                               f"Custom URL scheme {scheme}:// is registered. Any app can claim it. "
                               "Use Universal Links for anything that carries auth or triggers actions.",
                               scheme))

    if plist.get("UIFileSharingEnabled") is True:
        out.append(Finding("IOS-FILE-SHARING", "STOR-05", "medium", path,
                           "UIFileSharingEnabled is true. The Documents folder is visible in Finder "
                           "and the Files app. Keep sensitive files out of Documents.",
                           "UIFileSharingEnabled"))
    return out
