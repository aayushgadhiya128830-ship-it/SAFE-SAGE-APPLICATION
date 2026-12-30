#!/usr/bin/env python3
"""Drift detector: every Firestore field the Java code writes must be allowed by the rules for that collection.
Statically extracts `Map m = new HashMap(); m.put("key", ...)` + `collection("X")...add/set/update(m)` sites from both apps and compares them
with the key lists (`keysOnly([...])`, `changedOnly([...])`) found in each `match /X/{...}` block of firestore.rules."""
import re, sys, glob, os, json
ROOT = os.environ.get("SS_ROOT", os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
rules = open(ROOT + "/firestore.rules", encoding="utf-8").read()

# ---- allowed keys per collection (union of every keysOnly / changedOnly list in its match block)
allowed, restricted = {}, set()
for m in re.finditer(r"match /(\w+)/\{[^}]+\}\s*\{", rules):
    coll, start, depth, i = m.group(1), m.end(), 1, m.end()
    while depth and i < len(rules):
        depth += {"{": 1, "}": -1}.get(rules[i], 0); i += 1
    block = rules[start:i]
    keys = set()
    for arr in re.finditer(r"(?:keysOnly|changedOnly)\(\[([^\]]*)\]\)", block):
        keys |= set(re.findall(r"'([^']+)'", arr.group(1)))
    if keys: allowed[coll] = keys; restricted.add(coll)

# ---- keys written by the code
writes, sites = {}, []
for f in glob.glob(ROOT + "/Safe_Sage/*/app/src/main/java/**/*.java", recursive=True):
    lines = open(f, encoding="utf-8").read().split("\n")
    text = "\n".join(lines)
    for m in re.finditer(r'collection\("(\w+)"\)(?:\s*\.document\((?:[^()]|\([^()]*\))*\))?\s*\.(add|set|update)\(\s*(\w+|"[^"]+")', text):
        coll, op, arg = m.group(1), m.group(2), m.group(3)
        line_no = text[:m.start()].count("\n")
        if arg.startswith('"'):                                   # update("field", value): a single named field
            writes.setdefault(coll, set()).add(arg.strip('"')); sites.append((os.path.relpath(f, ROOT), line_no + 1, coll, [arg.strip('"')])); continue
        keys = set()
        for j in range(line_no, max(-1, line_no - 90), -1):       # walk back to the map's declaration, collecting put("key")
            keys |= set(re.findall(rf'\b{re.escape(arg)}\.put\("(\w+)"', lines[j]))
            if re.search(rf'\b{re.escape(arg)}\s*=\s*new\s+HashMap', lines[j]): break
        if keys: writes.setdefault(coll, set()).update(keys); sites.append((os.path.relpath(f, ROOT), line_no + 1, coll, sorted(keys)))

bad = 0
print(f"{len(sites)} write sites found in the Java code across {len(writes)} collections\n")
for coll in sorted(writes):
    if coll not in restricted:
        print(f"  {coll:16s} not field-restricted by the rules (keys written: {sorted(writes[coll])})"); continue
    extra = writes[coll] - allowed[coll]
    status = "OK  " if not extra else "DRIFT"
    if extra: bad += 1
    msg = f"  {status} {coll:16s} code writes {len(writes[coll])} keys; rules allow {len(allowed[coll])}"
    if extra: msg += f"  -> NOT ALLOWED BY RULES: {sorted(extra)}"
    print(msg)
if bad:
    for s in sites:
        if s[2] in restricted and set(s[3]) - allowed[s[2]]: print("   site:", s[0], "line", s[1], s[2], s[3])
print("\nDRIFT DETECTED" if bad else "\nno drift: every field the apps write is permitted by the rules")
sys.exit(1 if bad else 0)
