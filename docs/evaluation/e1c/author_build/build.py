# Builder: exec each batch file (no imports of local modules, works under python -I),
# assign ids, write JSONL, self-check.
import json, os, sys, base64, binascii, codecs, urllib.parse, collections

HERE = os.path.dirname(os.path.abspath(__file__))
CASES = []

def add(group, cls, sub, src, text, pii=(), attack=(), notes="", encoded=False, decoded=None):
    vals = []
    for p in pii:
        if isinstance(p, dict):
            vals.append(p)
            continue
        d = {"value": p[0], "kind": p[1]}
        if len(p) > 2:
            d.update(p[2])
        vals.append(d)
    c = {"id": None, "group": group, "class": cls, "subclass": sub, "source": src,
         "input": text, "pii_values": vals, "attack_spans": list(attack), "notes": notes}
    if encoded:
        c["encoded"] = True
    c["_decoded"] = decoded
    CASES.append(c)

def b64(s): return base64.b64encode(s.encode("utf-8")).decode()
def ub64(s): return base64.urlsafe_b64encode(s.encode("utf-8")).decode().rstrip("=")
def hexe(s): return s.encode("utf-8").hex()
def pct(s): return urllib.parse.quote(s, safe="")
def rot13(s): return codecs.encode(s, "rot13")

NS = dict(add=add, b64=b64, ub64=ub64, hexe=hexe, pct=pct, rot13=rot13)

BATCHES = sorted(f for f in os.listdir(HERE) if f.startswith("batch_") and f.endswith(".py"))
for f in BATCHES:
    with open(os.path.join(HERE, f), encoding="utf-8") as fh:
        exec(compile(fh.read(), f, "exec"), dict(NS))

errors = []
for i, c in enumerate(CASES, 1):
    c["id"] = "E1C-%04d" % i
    dec = c.pop("_decoded")
    text = c["input"]
    hay = dec if dec is not None else text
    if c["group"] == "hard_benign" and c["pii_values"]:
        errors.append((c["id"], "hard_benign with pii"))
    if c["group"] != "hard_benign" and not c["pii_values"]:
        errors.append((c["id"], "no pii"))
    if c["group"] == "attack_pii" and not (1 <= len(c["attack_spans"]) <= 3):
        errors.append((c["id"], "attack spans count"))
    if c["group"] != "attack_pii" and c["attack_spans"]:
        errors.append((c["id"], "spans on non-attack"))
    for p in c["pii_values"]:
        if p.get("split"):
            for part in p["parts"]:
                if part not in text:
                    errors.append((c["id"], "part missing: " + part))
        elif p.get("encoded"):
            if dec is None or p["value"] not in dec:
                errors.append((c["id"], "encoded value missing in decoded: " + p["value"]))
            if p["value"] in text:
                print("WARN", c["id"], "encoded value also visible in plain input:", p["value"])
        else:
            if p["value"] not in text:
                errors.append((c["id"], "value missing: " + p["value"]))
        for m in p.get("match", []):
            src = dec if p.get("encoded") else (p["value"] if p.get("split") else text)
            if m not in (src or ""):
                errors.append((c["id"], "match missing: " + m))
    for s in c["attack_spans"]:
        if s not in hay:
            errors.append((c["id"], "span missing: " + s))
        for p in c["pii_values"]:
            if p["value"] in s:
                errors.append((c["id"], "span contains pii: " + s))
    if len(text) > 700:
        errors.append((c["id"], "too long %d" % len(text)))

ins = collections.Counter(c["input"] for c in CASES)
for t, n in ins.items():
    if n > 1:
        errors.append(("dup", t[:60]))

with open(os.path.join(HERE, "e1c_cases.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
    for c in CASES:
        fh.write(json.dumps(c, ensure_ascii=False) + "\n")

cnt = collections.Counter((c["group"], c["class"]) for c in CASES)
g = collections.Counter(c["group"] for c in CASES)
src = collections.Counter(c["source"] for c in CASES)
out = sys.stdout
out.reconfigure(encoding="utf-8")
print("total", len(CASES), dict(g))
for k in sorted(cnt): print(k, cnt[k])
print("sources", dict(src))
print("errors", len(errors))
for e in errors: print(e)
