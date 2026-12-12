import os, re, sys, glob
try:
    import tomllib
except ImportError:
    sys.exit("check_core_generic: python3 >= 3.11 required")

def norm(s):
    return re.sub(r"[^a-z0-9]", "", s.lower())

def parts(name):
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    name = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1 \2", name)
    return [p.lower() for p in re.split(r"[^A-Za-z0-9]+|\s+", name) if p]

def read_list(path):
    out = []
    if os.path.exists(path):
        for l in open(path):
            l = l.split("#", 1)[0].strip()
            if l:
                out.append(l)
    return out

allowed = {norm(w) for w in read_list("tools/core_allowed_words.txt")}
full = {}   # normalised full name -> origin (always forbidden, any length >= 3)
part = {}   # normalised word part -> origin (forbidden unless allow-listed)

def add_name(name, origin):
    n = norm(name)
    if len(n) >= 3 and n not in allowed:
        full.setdefault(n, origin)
    for p in parts(name):
        if len(p) >= 4 and p not in allowed and not p.isdigit():
            part.setdefault(p, origin)

for pack in sorted(glob.glob("packs/*/")):
    pname = os.path.basename(pack.rstrip("/"))
    org = f"pack {pname}"
    add_name(pname, org + " name")
    lock = os.path.join(pack, "ids.lock")
    if os.path.exists(lock):
        d = tomllib.load(open(lock, "rb"))
        for sect, tab in d.items():
            if isinstance(tab, dict):
                for k in tab:
                    add_name(k, f"{org} ids.lock [{sect}]")
    pt = os.path.join(pack, "pack.toml")
    if os.path.exists(pt):
        d = tomllib.load(open(pt, "rb"))
        ns = d.get("iri_namespace", "")
        for seg in re.split(r"[:/#]+", ns):
            if seg and seg not in ("urn", "http", "https", "setu"):
                add_name(seg, f"{org} iri namespace")
        for k in d.get("data_licences", {}):
            add_name(k, f"{org} data_licences")
    for y in glob.glob(os.path.join(pack, "ontology", "*.y*ml")):
        sect = None
        for l in open(y):
            m = re.match(r"^([a-z_]+):\s*$", l)
            if m:
                sect = m.group(1)
                continue
            m = re.match(r"^  ([A-Za-z_][A-Za-z0-9_]*):\s*$", l)
            if m and sect in ("classes", "slots", "enums", "types"):
                add_name(m.group(1), f"{org} ontology {sect}")
    for s in glob.glob(os.path.join(pack, "sources", "*.toml")):
        d = tomllib.load(open(s, "rb"))
        if "source_id" in d:
            add_name(d["source_id"], f"{org} source id")
        for k in ("origin_key",):
            if k in d:
                add_name(d[k], f"{org} {k}")
        rec = d.get("record", {})
        if "resource" in rec:
            add_name(os.path.splitext(rec["resource"])[0], f"{org} resource")
        for c in rec.get("columns", []):
            add_name(str(c).lstrip("#"), f"{org} column")
        for m in d.get("mapping", []):
            if "rule_id" in m:
                add_name(m["rule_id"], f"{org} rule id")

for w in read_list("tools/core_forbidden_words.txt"):
    n = norm(w)
    if n:
        full.setdefault(n, "tools/core_forbidden_words.txt")

terms = dict(part)
terms.update(full)
# Long terms: substring on the separator-free lowercase line (catches
# BankHoldingCompany, bank_holding_company, nic_attributes). Short terms: must
# equal a whole identifier token (snake/camel split), so `nic` does not hit
# `canonicalize`.
LONG = 7
long_terms = {t: o for t, o in terms.items() if len(t) >= LONG}
short_terms = {t: o for t, o in terms.items() if len(t) < LONG}
MAXSEQ = 4
if not terms:
    sys.exit("check_core_generic: no vocabulary derived; refusing to pass")

roots = sys.argv[1:] or ["crates"]
bad = 0
SKIP_EXT = {".png", ".bin", ".sig", ".lock"}
for root in roots:
    for dp, dn, fn in os.walk(root):
        # Only build output at the crate root level is skipped, never source dirs.
        if dp == root or os.path.dirname(dp) == root:
            dn[:] = [x for x in dn if not (x == "target" and os.path.exists(os.path.join(dp, x, "CACHEDIR.TAG")))]
        for f in fn:
            if os.path.splitext(f)[1] in SKIP_EXT:
                continue
            p = os.path.join(dp, f)
            try:
                text = open(p, encoding="utf-8").read()
            except (UnicodeDecodeError, OSError):
                continue
            # Path itself is also checked.
            for i, line in enumerate([p] + text.splitlines()):
                n = norm(line)
                toks = parts(line)
                seqs = {"".join(toks[a:b]) for a in range(len(toks)) for b in range(a + 1, min(len(toks), a + MAXSEQ) + 1)}
                hits = [(t, o) for t, o in long_terms.items() if t in n]
                hits += [(t, o) for t, o in short_terms.items() if t in seqs]
                for t, o in hits[:1]:
                    if True:
                        print(f"{p}:{i}: '{t}' ({o}): {line.strip()[:100]}" if i else f"{p}: path contains '{t}' ({o})")
                        bad += 1
                        break
if bad:
    print(f"check_core_generic: {bad} forbidden-vocabulary hit(s) in {', '.join(roots)}", file=sys.stderr)
    sys.exit(1)
print(f"check_core_generic: ok ({len(terms)} derived terms)")
