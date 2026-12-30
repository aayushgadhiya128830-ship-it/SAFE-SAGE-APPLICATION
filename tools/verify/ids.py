import os, re, glob
ROOT = os.environ.get("SS_ROOT", os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
OUT = ROOT + "/Safe_Sage"; bad = 0
for app, d in {"user": "SS User", "admin": "SS Admin"}.items():
    main = f"{OUT}/{d}/app/src/main"; res = main + "/res"
    def layout_ids(name, seen=None):
        seen = seen or set()
        if name in seen: return set()
        seen.add(name); p = f"{res}/layout/{name}.xml"
        if not os.path.exists(p): return set()
        t = open(p, encoding="utf-8").read(); ids = set(re.findall(r"@\+id/(\w+)", t))
        for inc in re.findall(r'<include[^>]*layout="@layout/(\w+)"', t): ids |= layout_ids(inc, seen)
        if "EmergencyActionCard" in t: ids |= layout_ids("view_emergency_card", seen)
        if "StateView" in t: ids |= layout_ids("view_state", seen)
        return ids
    allmenu = set()
    for m in glob.glob(res + "/menu/*.xml"): allmenu |= set(re.findall(r"@\+id/(\w+)", open(m).read()))
    for jf in glob.glob(f"{main}/java/**/*.java", recursive=True):
        t = open(jf, encoding="utf-8").read(); used = set(re.findall(r"(?<!android\.)R\.id\.(\w+)", t))
        if not used or "class BaseFragment" in t: continue
        avail = set(allmenu)
        for l in set(re.findall(r"R\.layout\.(\w+)", t)): avail |= layout_ids(l)
        if "extends ListFragment" in t: avail |= layout_ids("fragment_list")
        missing = used - avail - {"container", "bottomNav"}
        if missing: bad += 1; print(f"[{app}] {os.path.relpath(jf, main)} -> ids not in its layouts: {sorted(missing)}")
print("id-check problems:", bad)
