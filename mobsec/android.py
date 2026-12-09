"""AndroidManifest.xml and network security config checks.

Controls: PLAT-01, PLAT-02, PLAT-03, STOR-04, NET-01, NET-03, NET-04, REL-02, REL-03.
"""
from datetime import date

from .findings import Finding
from .xmlsafe import parse_xml

A = "{http://schemas.android.com/apk/res/android}"
COMPONENTS = ("activity", "activity-alias", "service", "receiver", "provider")
TRUE = {"true"}


def _attr(el, name):
    return (el.get(A + name) or "").strip()


def _is_true(el, name):
    return _attr(el, name).lower() in TRUE


def _target_sdk(root):
    sdk = root.find("uses-sdk")
    if sdk is not None and _attr(sdk, "targetSdkVersion").isdigit():
        return int(_attr(sdk, "targetSdkVersion"))
    return None


def _signature_permissions(root):
    perms = set()
    for p in root.findall("permission"):
        level = _attr(p, "protectionLevel").lower()
        if "signature" in level:
            perms.add(_attr(p, "name"))
    return perms


def check_manifest(data: bytes, path: str = "AndroidManifest.xml"):
    root = parse_xml(data)
    out = []
    app = root.find("application")
    if app is None:
        return out
    target = _target_sdk(root)

    if _is_true(app, "debuggable"):
        out.append(Finding("AND-DEBUGGABLE", "REL-02", "critical", path,
                           "android:debuggable is true. Let the build type set it and never ship it on.",
                           "application"))
    if _is_true(app, "testOnly"):
        out.append(Finding("AND-TESTONLY", "REL-02", "high", path,
                           "android:testOnly is true in the manifest.", "application"))

    backup = _attr(app, "allowBackup").lower()
    has_rules = bool(_attr(app, "dataExtractionRules") or _attr(app, "fullBackupContent"))
    if backup != "false" and not has_rules:
        msg = ("android:allowBackup is true or unset with no dataExtractionRules or "
               "fullBackupContent. App private files, including tokens, go into backups.")
        out.append(Finding("AND-BACKUP", "STOR-04", "medium", path, msg, "application"))

    if _is_true(app, "usesCleartextTraffic"):
        out.append(Finding("AND-CLEARTEXT", "NET-01", "high", path,
                           "android:usesCleartextTraffic is true. Plain HTTP is allowed app wide.",
                           "application"))

    if not _attr(app, "networkSecurityConfig") and (target is None or target < 28):
        out.append(Finding("AND-NO-NSC", "NET-01", "low", path,
                           "No networkSecurityConfig and targetSdk below 28 (or unknown). "
                           "Cleartext is allowed by default on these targets.", "application"))

    sig_perms = _signature_permissions(root)
    for tag in COMPONENTS:
        for comp in app.findall(tag):
            name = _attr(comp, "name") or tag
            exported_attr = _attr(comp, "exported").lower()
            has_filter = comp.find("intent-filter") is not None
            if tag == "provider":
                exported = exported_attr == "true" or (exported_attr == "" and target is not None and target < 17)
            else:
                exported = exported_attr == "true" or (exported_attr == "" and has_filter)
            if not exported:
                continue
            perm = _attr(comp, "permission")
            if tag == "provider":
                perm = perm or (_attr(comp, "readPermission") and _attr(comp, "writePermission"))
            if _is_launcher(comp):
                continue
            if tag in ("activity", "activity-alias") and _is_browsable(comp):
                out.append(Finding("AND-DEEPLINK-ENTRY", "PLAT-03", "info", path,
                                   "Exported deep link entry point. Treat every extra and URI parameter "
                                   "as untrusted input and never act on it without user confirmation.", name))
                if _has_browsable_http(comp) and not _autoverify(comp):
                    out.append(Finding("AND-APPLINK", "PLAT-03", "medium", path,
                                       "BROWSABLE http(s) intent filter without android:autoVerify. "
                                       "Other apps can claim the same links.", name))
                continue
            if not perm:
                sev = "high" if tag in ("provider", "service") else "medium"
                ctrl = "PLAT-02" if tag == "provider" else "PLAT-01"
                out.append(Finding("AND-EXPORTED", ctrl, sev, path,
                                   f"Exported {tag} with no permission. Any app on the device can reach it. "
                                   "Set exported=false or require a signature permission.", name))
            elif perm not in sig_perms and not perm.startswith("android.permission."):
                out.append(Finding("AND-WEAK-PERM", "PLAT-01", "low", path,
                                   f"Exported {tag} uses permission {perm} that is not declared here with "
                                   "protectionLevel signature. Check where it is defined.", name))
            if tag == "provider" and _is_true(comp, "grantUriPermissions"):
                out.append(Finding("AND-PROVIDER-GRANT", "PLAT-02", "medium", path,
                                   "Exported provider with grantUriPermissions. Scope it with "
                                   "grant-uri-permission paths or use FileProvider unexported.", name))
    return out


def _is_launcher(comp):
    for f in comp.findall("intent-filter"):
        actions = {_attr(a, "name") for a in f.findall("action")}
        cats = {_attr(c, "name") for c in f.findall("category")}
        if actions == {"android.intent.action.MAIN"} and "android.intent.category.LAUNCHER" in cats:
            return len(comp.findall("intent-filter")) == 1
    return False


def _is_browsable(comp):
    return any("android.intent.category.BROWSABLE" in {_attr(c, "name") for c in f.findall("category")}
               for f in comp.findall("intent-filter"))


def _has_browsable_http(comp):
    for f in comp.findall("intent-filter"):
        cats = {_attr(c, "name") for c in f.findall("category")}
        schemes = {_attr(d, "scheme") for d in f.findall("data")}
        if "android.intent.category.BROWSABLE" in cats and schemes & {"http", "https"}:
            return True
    return False


def _autoverify(comp):
    return any(_is_true(f, "autoVerify") for f in comp.findall("intent-filter")
               if {_attr(d, "scheme") for d in f.findall("data")} & {"http", "https"})


def check_network_security_config(data: bytes, path: str = "network_security_config.xml", today=None):
    root = parse_xml(data)
    today = today or date.today()
    out = []

    def cleartext(el, where):
        if (el.get("cleartextTrafficPermitted") or "").lower() == "true":
            out.append(Finding("NSC-CLEARTEXT", "NET-01", "high", path,
                               f"cleartextTrafficPermitted=true in {where}.", where))

    def user_anchors(el, where):
        anchors = el.find("trust-anchors")
        if anchors is None:
            return
        for c in anchors.findall("certificates"):
            if (c.get("src") or "") == "user":
                out.append(Finding("NSC-USER-CA", "NET-03", "high", path,
                                   f"User installed CAs trusted in {where}. Move this to debug-overrides.",
                                   where))

    base = root.find("base-config")
    if base is not None:
        cleartext(base, "base-config")
        user_anchors(base, "base-config")

    for dc in root.iter("domain-config"):
        domains = ",".join((d.text or "").strip() for d in dc.findall("domain")) or "domain-config"
        cleartext(dc, f"domain-config {domains}")
        user_anchors(dc, f"domain-config {domains}")
        pins = dc.find("pin-set")
        if pins is not None:
            count = len(pins.findall("pin"))
            if count < 2:
                out.append(Finding("NSC-PIN-BACKUP", "NET-04", "medium", path,
                                   f"pin-set for {domains} has {count} pin. Add a backup pin or a key "
                                   "rotation will break every installed app.", domains))
            exp = pins.get("expiration")
            if not exp:
                out.append(Finding("NSC-PIN-NOEXP", "NET-04", "low", path,
                                   f"pin-set for {domains} has no expiration.", domains))
            else:
                try:
                    if date.fromisoformat(exp) < today:
                        out.append(Finding("NSC-PIN-EXPIRED", "NET-04", "medium", path,
                                           f"pin-set for {domains} expired on {exp}. Pinning is off.",
                                           domains))
                except ValueError:
                    out.append(Finding("NSC-PIN-BADDATE", "NET-04", "low", path,
                                       f"pin-set expiration {exp!r} is not YYYY-MM-DD.", domains))
    return out
