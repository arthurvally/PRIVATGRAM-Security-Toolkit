"""Versioned, conservative rules: declarations/indicators, never a safety score."""
import re

RULESET_VERSION = "2027.01-1"
SENSITIVE = {
    "CAMERA": "camera", "RECORD_AUDIO": "microphone", "ACCESS_FINE_LOCATION": "precise location",
    "ACCESS_COARSE_LOCATION": "approximate location", "ACCESS_BACKGROUND_LOCATION": "background location",
    "READ_CONTACTS": "contacts", "WRITE_CONTACTS": "contacts", "READ_CALENDAR": "calendar",
    "WRITE_CALENDAR": "calendar", "READ_SMS": "SMS", "SEND_SMS": "SMS",
    "READ_CALL_LOG": "call history", "READ_PHONE_STATE": "phone state",
    "READ_MEDIA_IMAGES": "photos", "READ_MEDIA_VIDEO": "videos", "READ_MEDIA_AUDIO": "audio",
    "READ_EXTERNAL_STORAGE": "shared storage", "MANAGE_EXTERNAL_STORAGE": "shared storage",
    "BODY_SENSORS": "body sensors", "ACTIVITY_RECOGNITION": "activity recognition",
}
# Small, explicitly incomplete package-prefix inventory; these libraries can
# serve legitimate functionality. A package name does not prove tracking.
SDK_PREFIXES = {
    "com.google.firebase.analytics": "Firebase Analytics",
    "com.google.android.gms.ads": "Google Mobile Ads",
    "com.facebook.appevents": "Meta App Events",
    "com.adjust.sdk": "Adjust SDK",
    "com.appsflyer": "AppsFlyer SDK",
}
PKG = re.compile(r"^\s*[PC]\s+d\s+(?:\d+\s+){3}([A-Za-z0-9_.$]+)\s*$")


def sdk_indicators(text: str) -> list[dict]:
    # apkanalyzer emits P/C records with state and three count columns.
    # Ignore member rows; if no recognizable package/class records, avoid
    # treating incompatible tool output as an empty inventory.
    names = set()
    for line in text.splitlines():
        match = PKG.fullmatch(line)
        if match:
            names.add(match.group(1))
    if not names:
        from .android import ScanError
        raise ScanError("SDK package inventory format unrecognized")
    return [{"prefix": prefix, "label": label, "basis": "defined_dex_name_prefix",
             "source": "bundled_prefix_inventory", "confidence": "indicator_only"}
            for prefix, label in sorted(SDK_PREFIXES.items())
            if any(name == prefix or name.startswith(prefix + ".") for name in names)]


def evaluate(manifest: dict, indicators: list[dict]) -> list[dict]:
    def observation(rule, control, kind, evidence, message):
        return {"rule_id": rule, "owasp_control": control, "status": "review",
                "evidence_kind": kind, "evidence": evidence, "message": message}
    result = []
    for decl in manifest["permissions"]:
        name = decl["name"]
        prefix = "android.permission."
        if name.startswith(prefix) and name[len(prefix):] in SENSITIVE:
            result.append(observation("PST-PRIV-001", "MASVS-PRIVACY-1", "manifest_declaration", decl,
                "Review whether access to " + SENSITIVE[name[len(prefix):]] + " is necessary; declaration does not prove use."))
    for indicator in indicators:
        result.append(observation("PST-PRIV-002", "MASVS-PRIVACY-1", "sdk_prefix_indicator", indicator,
                                  "Review this SDK's purpose, consent and data practices; presence does not prove tracking."))
    if manifest["cleartext_explicit"] is True:
        result.append(observation("PST-NET-001", "MASVS-NETWORK-1", "manifest_declaration",
            {"usesCleartextTraffic": True, "networkSecurityConfig": manifest["network_security_config_declared"]},
            "Review network configuration; this declaration does not prove cleartext connections."))
    if manifest["debuggable_explicit"] is True:
        result.append(observation("PST-BUILD-001", None, "manifest_declaration", {"debuggable": True},
                                  "Debug build indicator; review intended distribution context."))
    return result
