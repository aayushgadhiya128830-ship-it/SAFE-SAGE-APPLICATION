#!/usr/bin/env python3
"""Security-configuration regression checks for both apps (manifest, backup, network, secrets, logging).
Merged-manifest properties (library permissions) need Gradle and are checked in CI by the android job."""
import os, re, sys, glob
ROOT = os.environ.get("SS_ROOT", os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
APPS = {"user": "SS User", "admin": "SS Admin"}
EXPECTED_PERMS = {"android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE"}   # a new permission must be a conscious decision
DOMAINS = ("root", "file", "database", "sharedpref", "external")
bad = 0
def err(app, msg):
    global bad; bad += 1; print(f"FAIL [{app}] {msg}")
def ok(app, msg): print(f"ok   [{app}] {msg}")

for app, d in APPS.items():
    base = f"{ROOT}/Safe_Sage/{d}/app/src/main"; man = open(base + "/AndroidManifest.xml", encoding="utf-8").read()
    def attr(name):
        m = re.search(rf'android:{name}="([^"]*)"', man); return m.group(1) if m else None
    before = bad
    if attr("allowBackup") != "false": err(app, "android:allowBackup must be false")
    if attr("usesCleartextTraffic") != "false": err(app, "android:usesCleartextTraffic must be false")
    if "debuggable" in man: err(app, "android:debuggable must not be set in the manifest")
    if bad == before: ok(app, "allowBackup=false, cleartext traffic disabled, not debuggable")
    before = bad
    nsc = attr("networkSecurityConfig"); nsc_path = f"{base}/res/xml/{nsc.split('/')[-1]}.xml" if nsc else None
    if not nsc or not os.path.exists(nsc_path): err(app, "networkSecurityConfig missing")
    else:
        x = open(nsc_path).read()
        if 'cleartextTrafficPermitted="false"' not in x or 'cleartextTrafficPermitted="true"' in x or 'src="user"' in x: err(app, "network security config allows cleartext or user CAs")
    if bad == before: ok(app, "network security config: https only, system CAs only")
    before = bad
    for key, sections in (("dataExtractionRules", ["cloud-backup", "device-transfer"]), ("fullBackupContent", [None])):
        ref = attr(key); path = f"{base}/res/xml/{ref.split('/')[-1]}.xml" if ref else None
        if not ref or not os.path.exists(path): err(app, f"{key} missing"); continue
        x = open(path).read()
        if "<include" in x: err(app, f"{key} must not include anything")
        for sec in sections:
            block = x if sec is None else (re.search(rf"<{sec}>(.*?)</{sec}>", x, re.S) or [None, ""])[1]
            missing = [dm for dm in DOMAINS if f'domain="{dm}"' not in block]
            if missing: err(app, f"{key}{'/' + sec if sec else ''} does not exclude: {missing}")
    if bad == before: ok(app, "backup and device transfer exclude every data domain")
    perms = set(re.findall(r'<uses-permission android:name="([^"]+)"', man))
    if perms != EXPECTED_PERMS: err(app, f"permissions changed: {sorted(perms ^ EXPECTED_PERMS)} (update EXPECTED_PERMS and the Play Data Safety answers on purpose)")
    else: ok(app, f"permissions are exactly {sorted(p.split('.')[-1] for p in perms)}")
    exported = re.findall(r'<(?:activity|service|receiver|provider)\b[^>]*?android:exported="true"[^>]*?>', man, re.S)
    names = [re.search(r'android:name="([^"]+)"', e).group(1) for e in exported]
    if names != [".activities.MainActivity"]: err(app, f"unexpected exported components: {names}")
    else: ok(app, "only the launcher activity is exported")
    q = re.search(r"<queries>(.*?)</queries>", man, re.S)
    if q and re.sub(r'<package android:name="[a-zA-Z0-9_.]+"\s*/>|\s|<!--.*?-->', "", q.group(1), flags=re.S): err(app, "<queries> may contain only <package> entries")
    if app == "user":
        code = re.search(r"LIST = Arrays\.asList\((.*?)\);", open(f"{base}/java/com/safesage/user/security/RemoteApps.java").read(), re.S)
        in_code = sorted(re.findall(r'"([^"]+)"', code.group(1))) if code else []
        in_man = sorted(re.findall(r'<package android:name="([^"]+)"', q.group(1))) if q else []
        if in_code != in_man: err(app, f"RemoteApps.LIST and manifest <queries> differ: {sorted(set(in_code) ^ set(in_man))}")
        else: ok(app, f"{len(in_code)} remote-access package names match between code and manifest")
    if "QUERY_ALL_PACKAGES" in man: err(app, "QUERY_ALL_PACKAGES is restricted by Google Play and must not be used")
    if "FLAG_SECURE" not in open(glob.glob(f"{base}/java/**/base/BaseActivity.java", recursive=True)[0]).read(): err(app, "BaseActivity must support FLAG_SECURE")
    else: ok(app, "FLAG_SECURE available in BaseActivity")
    java = glob.glob(f"{base}/java/**/*.java", recursive=True); before = bad
    for f in java:
        t = open(f, encoding="utf-8").read(); rel = os.path.relpath(f, base)
        for pat, what in ((r"\bLog\.[divwe]\(", "Log call"), (r"printStackTrace\(", "printStackTrace"), (r"System\.out\.", "System.out"),
                          (r"sk-ant-|AIza[0-9A-Za-z_-]{30,}|-----BEGIN (RSA |EC )?PRIVATE KEY", "secret-looking string")):
            if re.search(pat, t): err(app, f"{what} in {rel}")
        # detecting a pasted http:// link is fine; BUILDING or OPENING one is not
        if "/risk/" not in rel and re.search(r'"http://"\s*\+|new URL\(\s*"http://|=\s*"http://|URI\.create\(\s*"http://', t): err(app, f'cleartext URL built or opened in {rel}')
    if bad == before: ok(app, f"{len(java)} source files: no logging, no secrets, no cleartext URLs")
print("\nSECURITY CONFIG CHECK FAILED" if bad else "\nok: security configuration intact")
sys.exit(1 if bad else 0)
