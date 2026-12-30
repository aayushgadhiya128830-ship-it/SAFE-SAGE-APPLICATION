import os, re
ROOT = os.environ.get("SS_ROOT", "/home/claude/work/Project_Sem_6_MC") + "/Safe_Sage"
APPS = {"user": "SS User", "admin": "SS Admin"}
def jpath(app, rel): return f"{ROOT}/{APPS[app]}/app/src/main/java/com/safesage/{app}/{rel}"
def rpath(app, rel): return f"{ROOT}/{APPS[app]}/app/src/main/res/{rel}"
def tpath(app, rel): return f"{ROOT}/{APPS[app]}/app/src/test/java/com/safesage/{app}/{rel}"
def mpath(app): return f"{ROOT}/{APPS[app]}/app/src/main/AndroidManifest.xml"
def write(path, text):
    path = os.path.abspath(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f: f.write(text)
def read(path): return open(path, encoding="utf-8").read()
def replace_in(path, old, new, count=1):
    s = read(path)
    if old not in s: raise SystemExit(f"PATTERN NOT FOUND in {path}:\n{old[:120]}")
    write(path, s.replace(old, new, count))
