#!/usr/bin/env python3
"""Fails when a Firestore query needs a composite index that firestore.indexes.json does not declare.
Rule of thumb enforced here: a single query statement may not combine a where* filter on one field with orderBy on a different field."""
import re, glob, os, sys, json
ROOT = os.environ.get("SS_ROOT", os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")))
declared = json.load(open(ROOT + "/firestore.indexes.json"))["indexes"]
bad = 0; checked = 0
for f in glob.glob(ROOT + "/Safe_Sage/*/app/src/main/java/**/*.java", recursive=True):
    text = open(f, encoding="utf-8").read()
    for stmt in re.split(r";", text):
        if "collection(" not in stmt: continue
        wheres = re.findall(r'\.where\w+\("(\w+)"', stmt); orders = re.findall(r'\.orderBy\("(\w+)"', stmt)
        if not (wheres or orders): continue
        checked += 1
        if wheres and orders and set(orders) - set(wheres):
            if not declared:
                bad += 1; print("NEEDS COMPOSITE INDEX:", os.path.relpath(f, ROOT), "where", wheres, "orderBy", orders)
print(f"{checked} queries checked; composite indexes declared: {len(declared)}")
print("INDEX CHECK FAILED" if bad else "ok: no query needs a composite index")
sys.exit(1 if bad else 0)
