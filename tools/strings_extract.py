import re, os, glob, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import *
ATTR = re.compile(r'android:(text|hint|title|contentDescription)="([^"]*)"')
for app in ("user","admin"):
    res = rpath(app, "")
    used_names = set(re.findall(r'<string name="([^"]+)"', read(rpath(app, "values/strings.xml"))))
    text_to_name, entries = {}, []
    auto_path = rpath(app, "values/strings_auto.xml")
    if os.path.exists(auto_path):
        for n, v in re.findall(r'<string name="([^"]+)">(.*?)</string>', read(auto_path)):
            used_names.add(n); entries.append((n, v)); text_to_name[v.replace("\\'", "'").replace('\\"', '"')] = n
    for sub in ("layout","menu"):
        for f in sorted(glob.glob(res + sub + "/*.xml")):
            base = os.path.basename(f)[:-4]; s = read(f)
            def repl(m):
                attr, val = m.group(1), m.group(2)
                if not val.strip() or val.startswith("@") or val.startswith("?"): return m.group(0)
                if val in text_to_name: return f'android:{attr}="@string/{text_to_name[val]}"'
                slug = re.sub(r'[^a-z0-9]+','_', re.sub(r'&#?\w+;',' ',val).lower()).strip('_')[:26].strip('_') or "txt"
                name = f"{base}_{slug}"; n, i = name, 2
                while n in used_names: n = f"{name}_{i}"; i += 1
                used_names.add(n); text_to_name[val] = n
                entries.append((n, val.replace("'", "\\'").replace('"', '\\"')))
                return f'android:{attr}="@string/{n}"'
            s2 = ATTR.sub(repl, s)
            if s2 != s: write(f, s2)
    body = "\n".join(f'    <string name="{n}">{v}</string>' for n, v in entries)
    write(auto_path, '<?xml version="1.0" encoding="utf-8"?>\n<!-- Generated from layout/menu text so every visible label lives in a string resource. -->\n<resources>\n' + body + '\n</resources>\n')
    print(app, "strings:", len(entries))
