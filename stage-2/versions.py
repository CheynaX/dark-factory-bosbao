import re

def _is_number(s):
    return len(s) <= 9 and (s == "0" or (s.isascii() and s.isdigit() and not s.startswith("0")))

def _valid_number(s):
    if not s or len(s) > 9: return False
    if not s.isdigit(): return False
    if s != "0" and s.startswith("0"): return False
    return True

# ---------- plain ----------
_PLAIN_RE = re.compile(r'^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$')
def parse_plain(v):
    m = _PLAIN_RE.match(v)
    if not m: return None
    return tuple(int(x) for x in m.groups())

def cmp_plain(a, b):
    return (a > b) - (a < b)

# ---------- wren ----------
_WREN_CORE = r'(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})'
_WREN_ID = r'[0-9A-Za-z-]+'
_WREN_RE = re.compile(r'^' + _WREN_CORE + r'(?:-(' + _WREN_ID + r'(?:\.' + _WREN_ID + r')*))?(?:\+(' + _WREN_ID + r'(?:\.' + _WREN_ID + r')*))?$')

def parse_wren(v):
    m = _WREN_RE.match(v)
    if not m: return None
    major, minor, patch, pre, build = m.groups()
    pre_ids = None
    if pre is not None:
        pre_ids = []
        for ident in pre.split('.'):
            if ident.isdigit():
                if not _valid_number(ident): return None
                pre_ids.append(("n", int(ident)))
            else:
                pre_ids.append(("a", ident))
    if build is not None:
        for ident in build.split('.'):
            if ident.isdigit() and not _valid_number(ident):
                # build metadata: numeric identifiers must be "numbers"? Spec defines
                # the number constraint under pre-release; build uses identifier grammar.
                # To be safe, allow any digit ident in build (semver-like). But spec says
                # "A pre-release identifier made only of digits is numeric and must be a number."
                pass
    return (int(major), int(minor), int(patch), pre_ids)

def _wren_pre_cmp(a, b):
    # a, b are lists or None
    if a is None and b is None: return 0
    if a is None: return 1   # no prerelease is newer
    if b is None: return -1
    n = max(len(a), len(b))
    for i in range(n):
        if i >= len(a): return -1  # a shorter all-equal prefix is older
        if i >= len(b): return 1
        ka, va = a[i]; kb, vb = b[i]
        if ka == kb and va == vb: continue
        if ka == "n" and kb == "n":
            return (va > vb) - (va < vb)
        if ka == "a" and kb == "a":
            return (va > vb) - (va < vb)
        # numeric is newer than alphanumeric (per spec text)
        return 1 if ka == "n" else -1
    return 0

def cmp_wren(a, b):
    c = cmp_plain(a[:3], b[:3])
    if c: return c
    return _wren_pre_cmp(a[3], b[3])

# ---------- heron ----------
_HERON_RE = re.compile(r'^(?:(0|[1-9][0-9]{0,8})!)?([0-9]+(?:\.[0-9]+){0,4})(?:(a|b|rc)(\d+)|\.(post|dev)(\d+))?$')
_SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}

def parse_heron(v):
    m = _HERON_RE.match(v)
    if not m: return None
    epoch_s, release_s, s1, n1, s2, n2 = m.groups()
    epoch = int(epoch_s) if epoch_s else 0
    parts = release_s.split('.')
    for p in parts:
        if not _valid_number(p): return None
    rel = tuple(int(p) for p in parts)
    if s1 is not None:
        if not _valid_number(n1): return None
        kind = s1; num = int(n1)
    elif s2 is not None:
        if not _valid_number(n2): return None
        kind = s2; num = int(n2)
    else:
        kind = None; num = 0
    return (epoch, rel, kind, num)

def cmp_heron(a, b):
    if a[0] != b[0]: return (a[0] > b[0]) - (a[0] < b[0])
    ra, rb = a[1], b[1]
    n = max(len(ra), len(rb))
    pa = ra + (0,) * (n - len(ra))
    pb = rb + (0,) * (n - len(rb))
    if pa != pb: return (pa > pb) - (pa < pb)
    ka = _SUFFIX_RANK[a[2]]; kb = _SUFFIX_RANK[b[2]]
    if ka != kb: return (ka > kb) - (ka < kb)
    return (a[3] > b[3]) - (a[3] < b[3])

# ---------- crane ----------
def _crane_part_runs(s):
    # Split into alternating: non-digit run (maybe empty), digit run (maybe empty), ...
    runs = []
    i = 0
    while i < len(s):
        j = i
        while j < len(s) and not s[j].isdigit(): j += 1
        runs.append(("t", s[i:j]))
        k = j
        while k < len(s) and s[k].isdigit(): k += 1
        runs.append(("d", s[j:k]))
        i = k
    if not runs:
        runs = [("t", ""), ("d", "")]
    return runs

def _nondigit_cmp(a, b):
    # compare char by char; ~ < end-of-run < letters ... actually letters-all considered.
    # Spec-order: ~ older than end, end older than any letter; letters older than '.', older than '+'.
    # Within letters, string order. What about '.' vs '+' vs letter at same position: handled by rank.
    def rank(ch):
        # ch is a character or None for end
        if ch == "~": return 0
        if ch is None: return 1
        if ch.isalpha(): return 2
        if ch == ".": return 3
        if ch == "+": return 4
        return 5
    i = 0
    while True:
        ca = a[i] if i < len(a) else None
        cb = b[i] if i < len(b) else None
        if ca is None and cb is None: return 0
        ra, rb = rank(ca), rank(cb)
        if ra != rb: return (ra > rb) - (ra < rb)
        # same rank: if letters, compare chars
        if ca is not None and cb is not None and ca != cb:
            return (ca > cb) - (ca < cb)
        i += 1

def cmp_crane_part(a, b):
    ra = _crane_part_runs(a); rb = _crane_part_runs(b)
    # pad shorter with empty runs? Spec: split into alternating runs and compare in turn.
    # Missing runs are effectively empty.
    n = max(len(ra), len(rb))
    for i in range(n):
        ta, va = ra[i] if i < len(ra) else ("t", "")
        tb, vb = rb[i] if i < len(rb) else ("t", "")
        # runs alternate t,d,t,d so kinds align by index parity
        if ta == "d":
            na = int(va) if va else 0
            nb = int(vb) if vb else 0
            if na != nb: return (na > nb) - (na < nb)
        else:
            c = _nondigit_cmp(va, vb)
            if c: return c
    return 0

def parse_crane(v):
    epoch = 0
    rest = v
    if ":" in v:
        ep, rest2 = v.split(":", 1)
        if not _valid_number(ep): return None
        epoch = int(ep); rest = rest2
    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
    else:
        upstream, revision = rest, "0"
    if not upstream or not upstream[0].isdigit(): return None
    allowed = set("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.+~")
    if any(ch not in allowed for ch in upstream): return None
    if any(ch not in allowed for ch in revision): return None
    if not revision: return None
    # digit runs at most 9 digits
    for part in (upstream, revision):
        for run in re.findall(r'\d+', part):
            if len(run) > 9: return None
    return (epoch, upstream, revision)

def cmp_crane(a, b):
    if a[0] != b[0]: return (a[0] > b[0]) - (a[0] < b[0])
    c = cmp_crane_part(a[1], b[1])
    if c: return c
    return cmp_crane_part(a[2], b[2])

# ---------- dispatch ----------
_PARSERS = {"plain": parse_plain, "wren": parse_wren, "heron": parse_heron, "crane": parse_crane}
_COMPS = {"plain": cmp_plain, "wren": cmp_wren, "heron": cmp_heron, "crane": cmp_crane}

def ecosystem_of(rec):
    return rec.get("ecosystem", "plain") if isinstance(rec, dict) else "plain"

def valid_version_for(eco, ver):
    if not isinstance(ver, str) or len(ver) == 0 or len(ver) > 64: return False
    p = _PARSERS.get(eco)
    if p is None: return False
    return p(ver) is not None

def cmp_versions(eco, a, b):
    p = _PARSERS[eco]
    pa = p(a); pb = p(b)
    return _COMPS[eco](pa, pb)

def parse_version(eco, ver):
    return _PARSERS[eco](ver)
