import os, re, sys, subprocess, glob, shutil, xml.dom.minidom as md
ROOT = os.environ.get("SS_ROOT", os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
OUT = ROOT + "/Safe_Sage"; APPS = {"user": "SS User", "admin": "SS Admin"}
ANDROID_JAR = os.environ.get("SS_ANDROID_JAR", "/home/claude/tools/android33.jar"); STUBS = ROOT + "/tools/verify/stubs"
BUILD = os.environ.get("SS_BUILD", "/tmp/ss_build")
errors = 0
def err(m):
    global errors; errors += 1; print("ERROR:", m)
def collect(res):
    r = {k: set() for k in ["layout","drawable","mipmap","menu","xml","color","string","dimen","style","id","attr","styleable","array","plurals"]}; sa = {}
    for d in os.listdir(res):
        p = os.path.join(res, d)
        if not os.path.isdir(p): continue
        t = d.split("-")[0]
        if t in ("layout","drawable","mipmap","menu","xml","color"):
            for fn in os.listdir(p): r[t].add(fn.split(".")[0])
        if t == "values":
            for fn in os.listdir(p):
                tree = md.parse(os.path.join(p, fn))
                for node in tree.documentElement.childNodes:
                    if node.nodeType != 1: continue
                    name = node.getAttribute("name"); tag = node.tagName
                    if tag in ("color","string","dimen"): r[tag].add(name)
                    elif tag == "style": r["style"].add(name.replace(".", "_"))
                    elif tag == "declare-styleable":
                        r["styleable"].add(name); sa[name] = [a.getAttribute("name") for a in node.getElementsByTagName("attr")]
                        for a in sa[name]: r["attr"].add(a)
    return r, sa
def scan_xml(res, r):
    for root, _, files in os.walk(res):
        for fn in files:
            if not fn.endswith(".xml"): continue
            p = os.path.join(root, fn)
            try: txt = open(p, encoding="utf-8").read(); md.parseString(txt.encode("utf-8"))
            except Exception as e: err(f"XML parse {p}: {e}"); continue
            for m in re.finditer(r"@\+id/([A-Za-z0-9_]+)", txt): r["id"].add(m.group(1))
    for root, _, files in os.walk(res):
        for fn in files:
            if not fn.endswith(".xml"): continue
            p = os.path.join(root, fn); txt = open(p, encoding="utf-8").read()
            for m in re.finditer(r"@(drawable|color|style|string|dimen|layout|menu|mipmap|xml|id)/([A-Za-z0-9_.]+)", txt):
                typ, name = m.group(1), (m.group(2).replace(".", "_") if m.group(1) == "style" else m.group(2))
                if typ == "style" and re.match(r"(Theme|Widget|TextAppearance)_(MaterialComponents|AppCompat|Material3)", name): continue
                if name not in r[typ]: err(f"{p}: unresolved @{typ}/{name}")
def gen_R(app, r, sa):
    n = [1]
    def nxt(): n[0] += 1; return 0x7f000000 + n[0]
    L = [f"package com.safesage.{app};", "public final class R {"]
    for t in ["layout","drawable","mipmap","menu","xml","color","string","dimen","style","id","attr","array","plurals"]:
        L.append(f"  public static final class {t} {{")
        for name in sorted(r[t]): L.append(f"    public static final int {name} = {nxt()};")
        L.append("  }")
    L.append("  public static final class styleable {")
    for s, attrs in sa.items():
        L.append(f"    public static final int[] {s} = new int[]{{" + ",".join(str(nxt()) for _ in attrs) + "};")
        for i, a in enumerate(attrs): L.append(f"    public static final int {s}_{a} = {i};")
    L.append("  }"); L.append("}"); return "\n".join(L)
for app, d in APPS.items():
    print(f"\n===== {app} =====")
    proj = os.path.join(OUT, d, "app/src/main"); res = os.path.join(proj, "res")
    r, sa = collect(res); scan_xml(res, r)
    jdir = os.path.join(proj, "java/com/safesage", app)
    for root, _, files in os.walk(res):
        for fn in files:
            if not fn.endswith(".xml"): continue
            for m in re.finditer(r"<(com\.safesage\.[A-Za-z0-9_.]+)", open(os.path.join(root, fn), encoding="utf-8").read()):
                if not os.path.exists(os.path.normpath(os.path.join(jdir, "..", "..", "..", m.group(1).replace(".", "/") + ".java"))): err(f"{fn}: custom view {m.group(1)} not found")
    man = open(os.path.join(proj, "AndroidManifest.xml")).read()
    try: md.parseString(man.encode())
    except Exception as e: err(f"manifest XML: {e}")
    for m in re.finditer(r'android:name="(\.[A-Za-z0-9_.]+)"', man):
        if not os.path.exists(os.path.join(jdir, m.group(1)[1:].replace(".", "/") + ".java")): err(f"manifest class {m.group(1)} missing")
    work = f"{BUILD}/{app}"; shutil.rmtree(work, ignore_errors=True); os.makedirs(work + "/src/com/safesage/" + app); os.makedirs(work + "/out")
    open(f"{work}/src/com/safesage/{app}/R.java", "w").write(gen_R(app, r, sa))
    srcs = [f"{work}/src/com/safesage/{app}/R.java"] + glob.glob(jdir + "/**/*.java", recursive=True)
    td = os.path.join(OUT, d, "app/src/test/java")
    srcs += [p for p in glob.glob(td + "/**/*Test.java", recursive=True) if not os.path.basename(p).startswith("Example")]
    srcs += glob.glob(STUBS + "/**/*.java", recursive=True)
    p = subprocess.run(["javac", "--release", "8", "-Xlint:all", "-Xlint:-options", "-Xlint:-serial", "-Xlint:-rawtypes", "-Xlint:-deprecation", "-cp", ANDROID_JAR, "-d", work + "/out"] + srcs, capture_output=True, text=True)
    ours = [l for l in (p.stdout + p.stderr).splitlines() if "/stubs/" not in l and "JAVA_TOOL" not in l]
    if p.returncode != 0 or any("error:" in l for l in ours): err(f"javac failed for {app}"); print("\n".join(ours)[:6000])
    else:
        warns = [l for l in ours if 'warning:' in l]
        print(f"javac OK ({len(srcs)} files), {len(warns)} warnings")
        for w in warns[:5]: print("   ", w.replace(OUT + "/", ""))
attrs = set(open(ROOT + "/tools/verify/android_attrs.txt").read().split()); APP_OK = {"menu","skeuDanger","eacTitle","eacSubtitle"}
for f in glob.glob(OUT + "/*/app/src/main/res/**/*.xml", recursive=True):
    t = open(f, encoding="utf-8").read()
    for m in re.finditer(r'\bandroid:([A-Za-z0-9_]+)=', t):
        if m.group(1) not in attrs: err(f"unknown android attr {m.group(1)} in {os.path.relpath(f, OUT)}")
    for m in re.finditer(r'\bapp:([A-Za-z0-9_]+)=', t):
        if m.group(1) not in APP_OK: err(f"unknown app attr {m.group(1)} in {os.path.relpath(f, OUT)}")
print("\nTOTAL ERRORS:", errors); sys.exit(1 if errors else 0)
