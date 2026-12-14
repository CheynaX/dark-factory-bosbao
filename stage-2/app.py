import json, os, re, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from versions import valid_version_for, cmp_versions, parse_version

STATE_FILE = os.environ.get("STATE_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "state.json"))
LOCK = threading.RLock()

PKG_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,63}$')
ID_RE = re.compile(r'^[A-Za-z0-9_.:-]{1,64}$')
ECOSYSTEMS = ("plain", "wren", "heron", "crane")

def is_int(x): return isinstance(x, int) and not isinstance(x, bool)

def fix_by(sev, opened):
    if sev >= 90: return opened + 7
    if sev >= 70: return opened + 30
    if sev >= 40: return opened + 90
    return opened + 180

def normalize_state(st):
    # stage-1 states lack these keys / ecosystem fields
    for k, v in (("yanks", []), ("freezes", [])):
        st.setdefault(k, v)
    for r in st.get("releases", []):
        r.setdefault("ecosystem", "plain")
    for adv in st.get("advisories", {}).values():
        adv.setdefault("ecosystem", "plain")
    for sc in st.get("scans", {}).values():
        for p in sc.get("packages", []):
            p.setdefault("ecosystem", "plain")
    for e in st.get("exposures", {}).values():
        e.setdefault("ecosystem", "plain")
    for plan in st.get("plans", {}).values():
        for u in plan.get("upgrades", []):
            u.setdefault("ecosystem", "plain")
    return st

def empty_state():
    return {
        "teams": {}, "deployments": {},
        "feed_token": None, "scanner_token": None, "ops_token": None,
        "team_tokens": {}, "tokens_used": [],
        "releases": [], "advisories": {},
        "scans": {}, "changes": {},
        "exposures": {}, "plans": {},
        "yanks": [], "freezes": [],
        "max_day": 0, "idem": {},
    }

STATE = empty_state()

def save():
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(STATE, f)
        f.flush(); os.fsync(f.fileno())
    os.replace(tmp, STATE_FILE)
    try:
        dfd = os.open(os.path.dirname(os.path.abspath(STATE_FILE)), os.O_DIRECTORY)
        os.fsync(dfd); os.close(dfd)
    except Exception: pass

def load():
    global STATE
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE) as f: STATE = normalize_state(json.load(f))
            return
        except Exception: STATE = empty_state()

class Err(Exception):
    def __init__(self, status, code, msg=""): self.status=status; self.code=code; self.msg=msg or code

def err_body(code, msg): return json.dumps({"error": {"code": code, "message": msg}}).encode()

def caller_for(token):
    if token is None: return None
    if token == STATE.get("feed_token") and token: return ("feed", None)
    if token == STATE.get("scanner_token") and token: return ("scanner", None)
    if token == STATE.get("ops_token") and token: return ("ops", None)
    for tid, t in STATE.get("team_tokens", {}).items():
        if t == token: return ("team", tid)
    return None

def eco_of(rec): return rec.get("ecosystem", "plain")

def in_range(eco, ver, rng):
    if rng.get("introduced") is not None and cmp_versions(eco, ver, rng["introduced"]) < 0: return False
    if rng.get("fixed") is not None and cmp_versions(eco, ver, rng["fixed"]) >= 0: return False
    return True

def released(pkg_key, ver, eco):
    # pkg_key: (ecosystem, package)
    for r in STATE["releases"]:
        if r["ecosystem"] == eco and r["package"] == pkg_key and cmp_versions(eco, r["version"], ver) == 0:
            return r
    return None

def yanked_keys():
    out = set()
    for y in STATE.get("yanks", []):
        out.add((y["ecosystem"], y["package"], y["version"]))
    return out

def exposed_advisories(eco, pkg, ver):
    out = []
    for aid, adv in STATE["advisories"].items():
        if adv.get("ecosystem", "plain") == eco and adv["package"] == pkg and any(in_range(eco, ver, r) for r in adv["ranges"]):
            out.append(aid)
    return out

def recompute_exposures(dep_id, day):
    scan = STATE["scans"].get(dep_id)
    current = {}
    if scan:
        for p in scan["packages"]:
            current[(eco_of(p), p["package"])] = p["version"]
    now_open = set()
    for (eco, pkg), ver in current.items():
        for aid in exposed_advisories(eco, pkg, ver):
            now_open.add((dep_id, aid))
    prefix = dep_id + "\x00"
    for key in list(STATE["exposures"].keys()):
        if key.startswith(prefix):
            if (dep_id, STATE["exposures"][key]["advisory_id"]) not in now_open:
                del STATE["exposures"][key]
    for (d, aid) in now_open:
        key = d + "\x00" + aid
        if key not in STATE["exposures"]:
            adv = STATE["advisories"][aid]
            eco = adv.get("ecosystem", "plain")
            STATE["exposures"][key] = {"deployment_id": d, "advisory_id": aid,
                "ecosystem": eco, "package": adv["package"], "version": current[(eco, adv["package"])],
                "opened_day": day, "fix_by": fix_by(adv["severity"], day)}
        else:
            # keep version current as latest scan wrote it
            adv = STATE["advisories"][aid]
            eco = adv.get("ecosystem", "plain")
            STATE["exposures"][key]["version"] = current[(eco, adv["package"])]

def open_for_advisory(aid, day):
    adv = STATE["advisories"][aid]
    eco = adv.get("ecosystem", "plain")
    for dep_id, scan in STATE["scans"].items():
        for p in scan["packages"]:
            if eco_of(p) == eco and p["package"] == adv["package"] and any(in_range(eco, p["version"], r) for r in adv["ranges"]):
                key = dep_id + "\x00" + aid
                if key not in STATE["exposures"]:
                    STATE["exposures"][key] = {"deployment_id": dep_id, "advisory_id": aid,
                        "ecosystem": eco, "package": adv["package"], "version": p["version"],
                        "opened_day": day, "fix_by": fix_by(adv["severity"], day)}
                break

def crit_on(dep_id, day):
    dep = STATE["deployments"][dep_id]
    c = dep["criticality"]
    for ch in sorted(STATE["changes"].get(dep_id, []), key=lambda x: x["day"]):
        if ch["day"] <= day and "criticality" in ch: c = ch["criticality"]
    return c

def windows_on(dep_id, day):
    dep = STATE["deployments"][dep_id]
    w = dep["windows"]
    for ch in sorted(STATE["changes"].get(dep_id, []), key=lambda x: x["day"]):
        if ch["day"] <= day and "windows" in ch: w = ch["windows"]
    return w

def frozen_on(dep_id, day):
    for f in STATE.get("freezes", []):
        if f["deployment_id"] == dep_id and f["from"] <= day <= f["until"]:
            return True
    return False

def weight(exp, day):
    dep_id = exp["deployment_id"]; aid = exp["advisory_id"]
    adv = STATE["advisories"][aid]
    w = crit_on(dep_id, day) * adv["severity"]
    if adv.get("exploited_day") is not None and adv["exploited_day"] <= day: w *= 10
    if day > exp["fix_by"]: w *= 5
    return w

def exp_view(exp):
    adv = STATE["advisories"][exp["advisory_id"]]
    return {"deployment_id": exp["deployment_id"], "advisory_id": exp["advisory_id"],
            "ecosystem": eco_of(exp), "package": exp.get("package", adv["package"]),
            "version": exp.get("version"), "opened_day": exp["opened_day"],
            "fix_by": exp["fix_by"], "exploited": adv.get("exploited_day") is not None,
            "overdue": STATE["max_day"] > exp["fix_by"]}

def adv_view(adv):
    return {"advisory_id": adv["advisory_id"], "ecosystem": eco_of(adv), "package": adv["package"],
            "ranges": adv["ranges"], "severity": adv["severity"], "likelihood": adv["likelihood"],
            "published_day": adv["published_day"], "exploited_day": adv.get("exploited_day")}

def dep_view(dep_id):
    dep = STATE["deployments"][dep_id]
    scan = STATE["scans"].get(dep_id)
    pkgs = scan["packages"] if scan else []
    sp = sorted(pkgs, key=lambda p: (eco_of(p), p["package"]))
    return {"deployment_id": dep_id, "team_id": dep["team_id"],
            "criticality": crit_on(dep_id, STATE["max_day"]),
            "windows": windows_on(dep_id, STATE["max_day"]),
            "packages": [{"ecosystem": eco_of(p), "package": p["package"], "version": p["version"]} for p in sp],
            "last_scan_day": scan["day"] if scan else None}

def check_unknown(obj, allowed):
    if not isinstance(obj, dict): raise Err(422, "validation_failed", "body must be an object")
    for k in obj:
        if k not in allowed: raise Err(422, "validation_failed", "unknown field " + str(k))

def req_day(body):
    d = body.get("day")
    if not is_int(d) or d < 0: raise Err(422, "validation_failed", "day must be integer >= 0")
    return d

def req_ecosystem(body, required=False):
    eco = body.get("ecosystem", "plain")
    if not isinstance(eco, str) or eco not in ECOSYSTEMS:
        raise Err(422, "validation_failed", "bad ecosystem")
    return eco

def validate_ranges(ranges, eco):
    if not isinstance(ranges, list) or not (1 <= len(ranges) <= 10):
        raise Err(422, "validation_failed", "ranges must be list of 1..10")
    for r in ranges:
        if not isinstance(r, dict) or set(r.keys()) != {"introduced", "fixed"}:
            raise Err(422, "validation_failed", "range must have introduced and fixed")
        for f in ("introduced", "fixed"):
            if r[f] is not None and not valid_version_for(eco, r[f]):
                raise Err(422, "validation_failed", "bad version in range")
        if r["introduced"] is not None and r["fixed"] is not None:
            if not (cmp_versions(eco, r["introduced"], r["fixed"]) < 0):
                raise Err(422, "validation_failed", "introduced must be older than fixed")

def validate_windows(w):
    if not isinstance(w, list) or len(w) == 0: raise Err(422, "validation_failed", "windows non-empty list")
    if any(not is_int(x) or x < 0 or x > 6 for x in w) or len(set(w)) != len(w):
        raise Err(422, "validation_failed", "bad windows")

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Exposure dashboard</title></head><body>
<h1>Exposure dashboard</h1>
<input data-testid="dashboard-token" type="text" id="token">
<button data-testid="dashboard-open" id="open">Open</button>
<button data-testid="dashboard-refresh" id="refresh">Refresh</button>
<div data-testid="dashboard-error" id="error" style="display:none"></div>
<div id="fleet" style="display:none">
<p>Day: <span data-testid="summary-day"></span></p>
<p>Open exposures: <span data-testid="summary-open-exposures"></span></p>
<p>Overdue: <span data-testid="summary-overdue"></span></p>
<p>Exploited open: <span data-testid="summary-exploited-open"></span></p>
<p>Risk: <span data-testid="summary-risk"></span></p>
<select data-testid="exposures-ecosystem" id="eco">
<option value="">All ecosystems</option>
<option value="plain">plain</option>
<option value="wren">wren</option>
<option value="heron">heron</option>
<option value="crane">crane</option>
</select>
<div data-testid="exposures" id="rows"></div>
</div>
<script>
(function(){
  var opened=false;
  function $(t){return document.querySelector('[data-testid="'+t+'"]');}
  function load(){
    var tok=document.getElementById('token').value;
    var eco=document.getElementById('eco').value;
    var h={Authorization:'Bearer '+tok};
    fetch('/summary',{headers:h}).then(function(r){
      if(!r.ok){ $err(r); return null; }
      return r.json();
    }).then(function(s){
      if(!s) return;
      var url='/exposures?limit=50'+(eco?('&ecosystem='+encodeURIComponent(eco)):'');
      return fetch(url,{headers:h}).then(function(r){ return r.ok? r.json(): null; }).then(function(data){
        if(!data){ $err({status:401}); return; }
        opened=true;
        document.getElementById('error').style.display='none';
        document.getElementById('fleet').style.display='';
        document.querySelector('[data-testid="summary-day"]').textContent=String(s.day);
        document.querySelector('[data-testid="summary-open-exposures"]').textContent=String(s.open_exposures);
        document.querySelector('[data-testid="summary-overdue"]').textContent=String(s.overdue);
        document.querySelector('[data-testid="summary-exploited-open"]').textContent=String(s.exploited_open);
        document.querySelector('[data-testid="summary-risk"]').textContent=String(s.risk);
        var c=document.getElementById('rows'); c.innerHTML='';
        (data.exposures||[]).forEach(function(e){
          var row=document.createElement('div');
          row.setAttribute('data-testid','exposure-'+e.deployment_id+'/'+e.advisory_id);
          var pkg=document.createElement('span');
          pkg.setAttribute('data-testid','exposure-'+e.deployment_id+'/'+e.advisory_id+'-package');
          pkg.textContent=(e.ecosystem||'plain')+' '+(e.package||'');
          var ver=document.createElement('span');
          ver.setAttribute('data-testid','exposure-'+e.deployment_id+'/'+e.advisory_id+'-version');
          ver.textContent=e.version||'';
          var due=document.createElement('span');
          due.setAttribute('data-testid','exposure-'+e.deployment_id+'/'+e.advisory_id+'-due');
          due.textContent=String(e.fix_by);
          var st=document.createElement('span');
          st.setAttribute('data-testid','exposure-'+e.deployment_id+'/'+e.advisory_id+'-state');
          st.textContent=e.exploited?'exploited':(e.overdue?'overdue':'open');
          row.appendChild(pkg); row.appendChild(ver); row.appendChild(due); row.appendChild(st);
          c.appendChild(row);
        });
      });
    }).catch(function(){ $err({status:0}); });
  }
  function $err(r){
    opened=false;
    var el=document.getElementById('error');
    el.style.display='';
    el.textContent='Error: invalid ops token (status '+(r&&r.status?r.status:'?')+')';
    document.getElementById('fleet').style.display='none';
    document.querySelectorAll('[data-testid^="summary-"],[data-testid^="exposure-"]').forEach(function(el2){ /* keep hidden via fleet */ });
  }
  document.getElementById('open').addEventListener('click',load);
  document.getElementById('refresh').addEventListener('click',function(){ if(opened) load(); });
  document.getElementById('eco').addEventListener('change',function(){ if(opened) load(); });
})();
</script>
</body></html>"""

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass

    def send_bytes(self, status, body, ctype="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body: self.wfile.write(body)

    def send_json(self, status, obj):
        self.send_bytes(status, json.dumps(obj).encode())

    def read_body(self):
        ln = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(ln) if ln > 0 else b""
        return raw

    def parse_json(self, raw):
        try: return json.loads(raw.decode() or "null")
        except Exception: raise Err(422, "validation_failed", "malformed body")

    def auth(self):
        h = self.headers.get("Authorization") or ""
        if not h.startswith("Bearer "): raise Err(401, "unauthenticated", "missing token")
        token = h[7:].strip()
        c = caller_for(token)
        if c is None: raise Err(401, "unauthenticated", "unknown token")
        return c

    def require(self, caller, *roles):
        if caller[0] not in roles: raise Err(403, "forbidden", "caller may not do this")

    def get_dep(self, caller, dep_id):
        dep = STATE["deployments"].get(dep_id)
        if dep is None: raise Err(404, "not_found", "unknown deployment")
        if caller[0] == "team" and dep["team_id"] != caller[1]:
            raise Err(404, "not_found", "unknown deployment")
        return dep

    def idem_check(self, caller, key, path, raw_body):
        scope = caller[0] + ":" + (caller[1] or "")
        rec_key = scope + "\x00" + key
        rec = STATE["idem"].get(rec_key)
        if rec is None: return None, rec_key
        try: cur_body = json.loads(raw_body.decode() or "null")
        except Exception: cur_body = None
        if rec["path"] == path and rec["body"] == cur_body:
            return (rec["status"], rec["resp"].encode()), rec_key
        raise Err(409, "idempotency_key_reuse", "key reused with different request")

    def idem_store(self, rec_key, path, cur_body, status, resp_bytes):
        STATE["idem"][rec_key] = {"path": path, "body": cur_body, "status": status,
                                  "resp": resp_bytes.decode()}

    def do_idem(self, caller, path, body, raw):
        key = self.headers.get("Idempotency-Key")
        if key is None or not (1 <= len(key) <= 200):
            raise Err(422, "validation_failed", "missing/invalid Idempotency-Key")
        return self.idem_check(caller, key, path, raw)

    def stale_check(self, day):
        if day < STATE["max_day"]: raise Err(409, "stale_time", "day is stale")

    def accept_day(self, day):
        if day > STATE["max_day"]: STATE["max_day"] = day

    def do_GET(self): self.handle_req("GET")
    def do_POST(self): self.handle_req("POST")

    def handle_req(self, method):
        with LOCK:
            try:
                parsed = urlparse(self.path)
                path = parsed.path.rstrip("/") or "/"
                query = parse_qs(parsed.query)
                if method == "GET" and path == "/health":
                    return self.send_json(200, {"status": "ok"})
                if method == "GET" and path == "/dashboard":
                    return self.send_bytes(200, DASHBOARD_HTML.encode(), "text/html; charset=utf-8")
                if path.startswith("/_test/"):
                    return self.handle_test(method, path)
                segments = [s for s in path.split("/") if s]
                caller = self.auth()
                if method == "GET" and path == "/summary":
                    self.require(caller, "ops")
                    d = STATE["max_day"]
                    opens = list(STATE["exposures"].values())
                    n_over = sum(1 for e in opens if d > e["fix_by"])
                    n_exp = sum(1 for e in opens if STATE["advisories"][e["advisory_id"]].get("exploited_day") is not None)
                    risk = sum(weight(e, d) for e in opens)
                    return self.send_json(200, {"day": d, "open_exposures": len(opens),
                                                "overdue": n_over, "exploited_open": n_exp, "risk": risk})
                if method == "GET" and len(segments) == 2 and segments[0] == "advisories":
                    self.require(caller, "ops")
                    adv = STATE["advisories"].get(segments[1])
                    if adv is None: raise Err(404, "not_found", "unknown advisory")
                    return self.send_json(200, {"advisory": adv_view(adv)})
                if method == "GET" and len(segments) == 2 and segments[0] == "deployments":
                    self.require(caller, "ops", "team")
                    self.get_dep(caller, segments[1])
                    return self.send_json(200, {"deployment": dep_view(segments[1])})
                if method == "GET" and len(segments) == 3 and segments[0] == "deployments" and segments[2] == "exposures":
                    self.require(caller, "ops", "team")
                    self.get_dep(caller, segments[1])
                    return self.handle_list_exposures(segments[1], query)
                if method == "GET" and path == "/exposures":
                    self.require(caller, "ops", "team")
                    return self.handle_list_all_exposures(caller, query)
                if method == "GET" and path == "/deployments":
                    self.require(caller, "ops", "team")
                    ids = sorted(STATE["deployments"].keys())
                    if caller[0] == "team":
                        ids = [i for i in ids if STATE["deployments"][i]["team_id"] == caller[1]]
                    return self.send_json(200, {"deployments": [dep_view(i) for i in ids]})
                if method == "GET" and path == "/yanks":
                    self.require(caller, "ops", "feed")
                    return self.send_json(200, {"yanks": STATE.get("yanks", [])})
                if method == "GET" and path == "/freezes":
                    self.require(caller, "ops", "team")
                    fr = STATE.get("freezes", [])
                    if caller[0] == "team":
                        fr = [f for f in fr if STATE["deployments"].get(f["deployment_id"], {}).get("team_id") == caller[1]]
                    return self.send_json(200, {"freezes": fr})
                if method == "POST":
                    return self.handle_post(caller, path, segments)
                raise Err(404, "not_found", "unknown route")
            except Err as e:
                return self.send_bytes(e.status, err_body(e.code, e.msg))
            except BrokenPipeError:
                pass
            except Exception as e:
                try: return self.send_bytes(500, err_body("internal", str(e)))
                except Exception: pass

    def handle_list_all_exposures(self, caller, query):
        dep_filter = query.get("deployment_id", [None])[0]
        if dep_filter is not None:
            self.get_dep(caller, dep_filter)
        eco_filter = query.get("ecosystem", [None])[0]
        if eco_filter is not None and eco_filter not in ECOSYSTEMS:
            raise Err(422, "validation_failed", "bad ecosystem filter")
        limit_raw = query.get("limit", [None])[0]
        limit = 100
        if limit_raw is not None:
            try: limit = int(limit_raw)
            except Exception: raise Err(422, "validation_failed", "bad limit")
            if not (1 <= limit <= 500): raise Err(422, "validation_failed", "limit out of range")
        after = query.get("after", [None])[0]
        after_key = None
        if after is not None:
            parts = after.split("/")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise Err(422, "validation_failed", "bad after")
            after_key = (parts[0], parts[1])
        items = list(STATE["exposures"].values())
        if caller[0] == "team":
            own = {d for d, dep in STATE["deployments"].items() if dep["team_id"] == caller[1]}
            items = [e for e in items if e["deployment_id"] in own]
        if dep_filter is not None:
            items = [e for e in items if e["deployment_id"] == dep_filter]
        if eco_filter is not None:
            items = [e for e in items if eco_of(e) == eco_filter]
        items.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
        if after_key:
            items = [e for e in items if (e["deployment_id"], e["advisory_id"]) > after_key]
        page = items[:limit]
        has_more = len(items) > limit
        return self.send_json(200, {"exposures": [exp_view(e) for e in page], "has_more": has_more})

    def handle_list_exposures(self, dep_id, query):
        eco_filter = query.get("ecosystem", [None])[0]
        if eco_filter is not None and eco_filter not in ECOSYSTEMS:
            raise Err(422, "validation_failed", "bad ecosystem filter")
        limit_raw = query.get("limit", [None])[0]
        limit = 100
        if limit_raw is not None:
            try: limit = int(limit_raw)
            except Exception: raise Err(422, "validation_failed", "bad limit")
            if not (1 <= limit <= 1000): raise Err(422, "validation_failed", "limit out of range")
        after = query.get("after", [None])[0]
        after_key = None
        if after is not None:
            parts = after.split("/")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise Err(422, "validation_failed", "bad after")
            after_key = (parts[0], parts[1])
        items = [e for e in STATE["exposures"].values() if e["deployment_id"] == dep_id]
        if eco_filter is not None:
            items = [e for e in items if eco_of(e) == eco_filter]
        items.sort(key=lambda e: (e["deployment_id"], e["advisory_id"]))
        if after_key:
            items = [e for e in items if (e["deployment_id"], e["advisory_id"]) > after_key]
        page = items[:limit]
        nxt = None
        if len(items) > limit and page:
            nxt = page[-1]["deployment_id"] + "/" + page[-1]["advisory_id"]
        return self.send_json(200, {"exposures": [exp_view(e) for e in page], "next_after": nxt})

    def handle_test(self, method, path):
        global STATE
        if method == "POST" and path == "/_test/reset":
            raw = self.read_body(); body = self.parse_json(raw)
            STATE = self.build_reset(body)
            save()
            return self.send_bytes(204, b"")
        if method == "GET" and path == "/_test/export":
            doc = dict(STATE); doc["_exposure_export"] = 2
            return self.send_json(200, doc)
        if method == "POST" and path == "/_test/import":
            raw = self.read_body(); body = self.parse_json(raw)
            self.do_import(body)
            return self.send_bytes(204, b"")
        raise Err(404, "not_found", "unknown test route")

    def do_import(self, body):
        if not isinstance(body, dict) or body.get("_exposure_export") not in (1, 2):
            raise Err(422, "validation_failed", "bad import document")
        required = ["teams","deployments","feed_token","scanner_token","ops_token","team_tokens",
                    "tokens_used","releases","advisories","scans","changes","exposures","plans","max_day","idem"]
        if any(k not in body for k in required):
            raise Err(422, "validation_failed", "bad import document")
        # validate shape lightly: types
        if not isinstance(body["teams"], dict) or not isinstance(body["deployments"], dict) \
           or not isinstance(body["releases"], list) or not isinstance(body["advisories"], dict) \
           or not isinstance(body["scans"], dict) or not isinstance(body["exposures"], dict) \
           or not isinstance(body["plans"], dict) or not isinstance(body["idem"], dict) \
           or not is_int(body["max_day"]):
            raise Err(422, "validation_failed", "bad import document")
        global_state_replace(body)
        save()

    def build_reset(self, body):
        if not isinstance(body, dict): raise Err(422, "validation_failed", "body object")
        check_unknown(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
        for f in ("teams", "deployments", "feed_token", "scanner_token", "ops_token"):
            if f not in body: raise Err(422, "validation_failed", "missing " + f)
        teams = body["teams"]; deps = body["deployments"]
        if not isinstance(teams, list) or not isinstance(deps, list):
            raise Err(422, "validation_failed", "teams/deployments lists")
        st = empty_state()
        all_tokens = []
        for t in teams:
            if not isinstance(t, dict) or set(t.keys()) != {"team_id", "token"}:
                raise Err(422, "validation_failed", "bad team")
            if not isinstance(t["team_id"], str) or not ID_RE.match(t["team_id"]):
                raise Err(422, "validation_failed", "bad team_id")
            if not isinstance(t["token"], str) or not t["token"]:
                raise Err(422, "validation_failed", "bad token")
            if t["team_id"] in st["teams"]: raise Err(422, "validation_failed", "dup team")
            st["teams"][t["team_id"]] = {"team_id": t["team_id"]}
            st["team_tokens"][t["team_id"]] = t["token"]
            all_tokens.append(t["token"])
        for f in ("feed_token", "scanner_token", "ops_token"):
            if not isinstance(body[f], str) or not body[f]:
                raise Err(422, "validation_failed", "bad " + f)
            st[f] = body[f]; all_tokens.append(body[f])
        if len(set(all_tokens)) != len(all_tokens):
            raise Err(422, "validation_failed", "tokens must be unique")
        st["tokens_used"] = list(all_tokens)
        for d in deps:
            if not isinstance(d, dict) or set(d.keys()) != {"deployment_id", "team_id", "criticality", "windows"}:
                raise Err(422, "validation_failed", "bad deployment")
            if not isinstance(d["deployment_id"], str) or not ID_RE.match(d["deployment_id"]):
                raise Err(422, "validation_failed", "bad deployment_id")
            if d["team_id"] not in st["teams"]:
                raise Err(422, "validation_failed", "unknown team_id")
            if d["deployment_id"] in st["deployments"]:
                raise Err(422, "validation_failed", "dup deployment")
            if not is_int(d["criticality"]) or not (1 <= d["criticality"] <= 5):
                raise Err(422, "validation_failed", "bad criticality")
            validate_windows(d["windows"])
            st["deployments"][d["deployment_id"]] = {"deployment_id": d["deployment_id"],
                "team_id": d["team_id"], "criticality": d["criticality"], "windows": list(d["windows"])}
        global STATE
        STATE = st
        return st

    def handle_post(self, caller, path, segments):
        raw = self.read_body()
        route = None
        if path == "/releases": route = "release"
        elif path == "/advisories": route = "advisory"
        elif path == "/tokens": route = "token"
        elif path == "/plans": route = "plan"
        elif path == "/yanks": route = "yank"
        elif path == "/freezes": route = "freeze"
        elif len(segments) == 3 and segments[0] == "advisories" and segments[2] == "exploited": route = "exploited"
        elif len(segments) == 3 and segments[0] == "deployments" and segments[2] == "scans": route = "scan"
        elif len(segments) == 3 and segments[0] == "deployments" and segments[2] == "changes": route = "change"
        else: raise Err(404, "not_found", "unknown route")

        role_map = {"release": ("feed",), "advisory": ("feed",), "exploited": ("feed",),
                    "scan": ("scanner",), "token": ("ops",), "plan": ("ops",), "change": ("ops",),
                    "yank": ("feed",), "freeze": ("team", "ops")}
        self.require(caller, *role_map[route])

        dep_id = segments[1] if route in ("scan", "change") else None
        adv_id = segments[1] if route == "exploited" else None
        if dep_id: self.get_dep(caller, dep_id)
        if adv_id and adv_id not in STATE["advisories"]:
            raise Err(404, "not_found", "unknown advisory")

        body = self.parse_json(raw)
        if not isinstance(body, dict): raise Err(422, "validation_failed", "body must be object")

        parsed = self.validate_body(route, body)

        # freeze: deployment existence/ownership is 404 and belongs before body
        # per section 4 order (path ids) -- but here deployment_id is in body.
        # We check it before idempotency so a repeat for an unknown dep is 404.
        if route == "freeze":
            self.get_dep(caller, parsed["deployment_id"])

        replay, rec_key = self.do_idem(caller, path, body, raw)
        if replay is not None:
            return self.send_bytes(replay[0], replay[1])

        day = parsed["day"]
        try:
            self.stale_check(day)
            status, resp_obj = self.execute(route, caller, parsed, dep_id, adv_id, day)
        except Err as e:
            resp = err_body(e.code, e.msg)
            self.idem_store(rec_key, path, body, e.status, resp)
            save()
            return self.send_bytes(e.status, resp)
        resp = json.dumps(resp_obj).encode()
        self.idem_store(rec_key, path, body, status, resp)
        self.accept_day(day)
        save()
        return self.send_bytes(status, resp)

    def validate_body(self, route, body):
        if route == "release":
            check_unknown(body, {"ecosystem", "package", "version", "day"})
            eco = req_ecosystem(body)
            if not isinstance(body.get("package"), str) or not PKG_RE.match(body.get("package") or ""):
                raise Err(422, "validation_failed", "bad package")
            if not valid_version_for(eco, body.get("version")):
                raise Err(422, "validation_failed", "bad version")
            return {"day": req_day(body), "ecosystem": eco, "package": body["package"], "version": body["version"]}
        if route == "advisory":
            check_unknown(body, {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "day"})
            eco = req_ecosystem(body)
            if not isinstance(body.get("advisory_id"), str) or not ID_RE.match(body.get("advisory_id") or ""):
                raise Err(422, "validation_failed", "bad advisory_id")
            if not isinstance(body.get("package"), str) or not PKG_RE.match(body.get("package") or ""):
                raise Err(422, "validation_failed", "bad package")
            validate_ranges(body.get("ranges"), eco)
            if not is_int(body.get("severity")) or not (0 <= body["severity"] <= 100):
                raise Err(422, "validation_failed", "bad severity")
            if not is_int(body.get("likelihood")) or not (0 <= body["likelihood"] <= 1000):
                raise Err(422, "validation_failed", "bad likelihood")
            return {"day": req_day(body), "ecosystem": eco, "advisory_id": body["advisory_id"], "package": body["package"],
                    "ranges": body["ranges"], "severity": body["severity"], "likelihood": body["likelihood"]}
        if route == "exploited":
            check_unknown(body, {"day"})
            return {"day": req_day(body)}
        if route == "scan":
            check_unknown(body, {"day", "packages"})
            day = req_day(body)
            pkgs_raw = body.get("packages")
            pkgs = []
            if isinstance(pkgs_raw, dict):
                for name, ver in pkgs_raw.items():
                    if not PKG_RE.match(name or "") or not valid_version_for("plain", ver):
                        raise Err(422, "validation_failed", "bad package entry")
                    pkgs.append({"ecosystem": "plain", "package": name, "version": ver})
            elif isinstance(pkgs_raw, list):
                seen = set()
                for it in pkgs_raw:
                    if not isinstance(it, dict) or not set(it.keys()) <= {"ecosystem", "package", "version"} or "package" not in it or "version" not in it:
                        raise Err(422, "validation_failed", "bad package entry")
                    eco = req_ecosystem(it)
                    if not isinstance(it.get("package"), str) or not PKG_RE.match(it["package"] or "") or not valid_version_for(eco, it.get("version")):
                        raise Err(422, "validation_failed", "bad package entry")
                    key = (eco, it["package"])
                    if key in seen: raise Err(422, "validation_failed", "dup package")
                    seen.add(key); pkgs.append({"ecosystem": eco, "package": it["package"], "version": it["version"]})
            else:
                raise Err(422, "validation_failed", "bad packages")
            pkgs.sort(key=lambda p: (p["ecosystem"], p["package"]))
            return {"day": day, "packages": pkgs}
        if route == "change":
            check_unknown(body, {"day", "criticality", "windows"})
            day = req_day(body)
            out = {"day": day}
            if "criticality" in body:
                if not is_int(body["criticality"]) or not (1 <= body["criticality"] <= 5):
                    raise Err(422, "validation_failed", "bad criticality")
                out["criticality"] = body["criticality"]
            if "windows" in body:
                validate_windows(body["windows"]); out["windows"] = list(body["windows"])
            if "criticality" not in out and "windows" not in out:
                raise Err(422, "validation_failed", "change needs a field")
            return out
        if route == "token":
            check_unknown(body, {"team_id", "token", "day", "role", "feed", "scanner"})
            day = req_day(body)
            if not isinstance(body.get("token"), str) or not body["token"]:
                raise Err(422, "validation_failed", "bad token")
            targets = []
            if "team_id" in body:
                if not isinstance(body["team_id"], str) or not ID_RE.match(body["team_id"]):
                    raise Err(422, "validation_failed", "bad team_id")
                targets.append(("team", body["team_id"]))
            if "role" in body:
                if body["role"] not in ("feed", "scanner"):
                    raise Err(422, "validation_failed", "bad role")
                targets.append((body["role"], None))
            if body.get("feed") is True: targets.append(("feed", None))
            elif "feed" in body: raise Err(422, "validation_failed", "bad feed")
            if body.get("scanner") is True: targets.append(("scanner", None))
            elif "scanner" in body: raise Err(422, "validation_failed", "bad scanner")
            if len(targets) != 1: raise Err(422, "validation_failed", "exactly one target")
            return {"day": day, "token": body["token"], "target": targets[0]}
        if route == "plan":
            check_unknown(body, {"day", "slots"})
            if not is_int(body.get("slots")) or not (0 <= body["slots"] <= 1000):
                raise Err(422, "validation_failed", "bad slots")
            return {"day": req_day(body), "slots": body["slots"]}
        if route == "yank":
            check_unknown(body, {"ecosystem", "package", "version", "day"})
            eco = req_ecosystem(body)
            if not isinstance(body.get("package"), str) or not PKG_RE.match(body.get("package") or ""):
                raise Err(422, "validation_failed", "bad package")
            if not valid_version_for(eco, body.get("version")):
                raise Err(422, "validation_failed", "bad version")
            return {"day": req_day(body), "ecosystem": eco, "package": body["package"], "version": body["version"]}
        if route == "freeze":
            check_unknown(body, {"deployment_id", "from", "until", "day"})
            day = req_day(body)
            if not isinstance(body.get("deployment_id"), str) or not ID_RE.match(body.get("deployment_id") or ""):
                raise Err(422, "validation_failed", "bad deployment_id")
            if not is_int(body.get("from")) or not is_int(body.get("until")):
                raise Err(422, "validation_failed", "from/until must be days")
            if body["from"] < day:
                raise Err(422, "validation_failed", "from before day")
            if body["until"] < body["from"]:
                raise Err(422, "validation_failed", "until before from")
            return {"day": day, "deployment_id": body["deployment_id"], "from": body["from"], "until": body["until"]}
        raise Err(404, "not_found", "unknown route")

    def execute(self, route, caller, p, dep_id, adv_id, day):
        if route == "release":
            if released(p["package"], p["version"], p["ecosystem"]) is not None:
                raise Err(409, "already_released", "already released")
            rec = {"ecosystem": p["ecosystem"], "package": p["package"], "version": p["version"], "day": day}
            STATE["releases"].append(rec)
            return 201, {"release": dict(rec)}
        if route == "advisory":
            if p["advisory_id"] in STATE["advisories"]:
                raise Err(409, "already_exists", "advisory exists")
            adv = {"advisory_id": p["advisory_id"], "ecosystem": p["ecosystem"], "package": p["package"], "ranges": p["ranges"],
                   "severity": p["severity"], "likelihood": p["likelihood"],
                   "published_day": day, "exploited_day": None}
            STATE["advisories"][p["advisory_id"]] = adv
            open_for_advisory(p["advisory_id"], day)
            return 201, {"advisory": adv_view(adv)}
        if route == "exploited":
            adv = STATE["advisories"][adv_id]
            if adv.get("exploited_day") is not None:
                raise Err(409, "already_exploited", "already exploited")
            adv["exploited_day"] = day
            return 200, {"advisory": adv_view(adv)}
        if route == "scan":
            for pk in p["packages"]:
                if released(pk["package"], pk["version"], pk["ecosystem"]) is None:
                    raise Err(409, "unknown_release", "not released")
            STATE["scans"][dep_id] = {"day": day, "packages": p["packages"]}
            recompute_exposures(dep_id, day)
            return 200, {"deployment": dep_view(dep_id)}
        if route == "change":
            ch = {"day": day}
            if "criticality" in p: ch["criticality"] = p["criticality"]
            if "windows" in p: ch["windows"] = p["windows"]
            STATE["changes"].setdefault(dep_id, []).append(ch)
            return 200, {"deployment": dep_view(dep_id)}
        if route == "token":
            kind, tid = p["target"]
            if kind == "team" and tid not in STATE["teams"]:
                raise Err(404, "not_found", "unknown team")
            if p["token"] in STATE["tokens_used"]:
                raise Err(409, "token_taken", "token already used")
            STATE["tokens_used"].append(p["token"])
            if kind == "feed": STATE["feed_token"] = p["token"]
            elif kind == "scanner": STATE["scanner_token"] = p["token"]
            else: STATE["team_tokens"][tid] = p["token"]
            if kind == "team":
                return 200, {"token": {"team_id": tid, "day": day}}
            return 200, {"token": {"role": kind, "day": day}}
        if route == "yank":
            rel = released(p["package"], p["version"], p["ecosystem"])
            if rel is None:
                raise Err(409, "unknown_release", "not released")
            for y in STATE.get("yanks", []):
                if y["ecosystem"] == rel["ecosystem"] and y["package"] == rel["package"] and y["version"] == rel["version"]:
                    raise Err(409, "already_yanked", "already yanked")
            yank = {"ecosystem": rel["ecosystem"], "package": rel["package"], "version": rel["version"], "day": day}
            STATE.setdefault("yanks", []).append(yank)
            return 200, {"yank": dict(yank)}
        if route == "freeze":
            fr = {"deployment_id": p["deployment_id"], "from": p["from"], "until": p["until"], "day": day}
            STATE.setdefault("freezes", []).append(fr)
            return 201, {"freeze": dict(fr)}
        if route == "plan":
            if str(day) in STATE["plans"]:
                raise Err(409, "already_planned", "plan exists for day")
            plan = self.build_plan(day, p["slots"])
            STATE["plans"][str(day)] = plan
            return 201, {"plan": plan}
        raise Err(404, "not_found", "unknown route")

    def build_plan(self, day, slots):
        yanked = yanked_keys()
        cand = []
        for exp in STATE["exposures"].values():
            dep_id = exp["deployment_id"]; aid = exp["advisory_id"]
            if (day % 7) not in windows_on(dep_id, day): continue
            if frozen_on(dep_id, day): continue
            scan = STATE["scans"].get(dep_id)
            if not scan: continue
            adv = STATE["advisories"][aid]
            eco = eco_of(adv)
            cur = None
            for pk in scan["packages"]:
                if eco_of(pk) == eco and pk["package"] == adv["package"]: cur = pk["version"]
            if cur is None: continue
            rels = [r for r in STATE["releases"]
                    if r["ecosystem"] == eco and r["package"] == adv["package"]
                    and cmp_versions(eco, r["version"], cur) > 0
                    and (r["ecosystem"], r["package"], r["version"]) not in yanked
                    and not any(in_range(eco, r["version"], rg) for rg in adv["ranges"])]
            if not rels: continue
            cand.append((-weight(exp, day), dep_id, aid, eco, adv["package"], cur, exp))
        cand.sort(key=lambda x: (x[0], x[1], x[2]))
        upgrades = []
        used_dep_pkg = set()
        used_slots = set()  # keys counting toward slots
        for negw, dep_id, aid, eco, pkg, cur, exp in cand:
            if (dep_id, eco, pkg) in used_dep_pkg: continue
            adv = STATE["advisories"][aid]
            rels = [r for r in STATE["releases"]
                    if r["ecosystem"] == eco and r["package"] == pkg
                    and cmp_versions(eco, r["version"], cur) > 0
                    and (r["ecosystem"], r["package"], r["version"]) not in yanked
                    and not any(in_range(eco, r["version"], rg) for rg in adv["ranges"])]
            if not rels: continue
            # oldest closing version; consider slot cost
            rels_sorted = sorted(rels, key=lambda r: (parse_version(eco, r["version"]), r["version"]))
            # sort by version order properly using comparator via functools-like key:
            from functools import cmp_to_key
            rels_sorted = sorted(rels, key=cmp_to_key(lambda a, b: cmp_versions(eco, a["version"], b["version"])))
            # Try versions in order; pick first whose slot cost fits.
            # Slot cost: plain always 1 new slot; others 0 if (eco,pkg,ver)==existing slot key else 1.
            # Existing slot keys derived from upgrades already chosen.
            existing_slots = set()
            for u in upgrades:
                if u["ecosystem"] != "plain":
                    existing_slots.add((u["ecosystem"], u["package"], u["version"]))
            plain_count = sum(1 for u in upgrades if u["ecosystem"] == "plain")
            total_slots = plain_count + len(existing_slots)
            chosen = None
            for r in rels_sorted:
                ver = r["version"]
                if eco == "plain":
                    cost = 1
                else:
                    cost = 0 if (eco, pkg, ver) in existing_slots else 1
                if total_slots + cost <= slots:
                    chosen = r; break
            if chosen is None: continue
            upgrades.append({"deployment_id": dep_id, "ecosystem": eco, "package": pkg, "version": chosen["version"]})
            used_dep_pkg.add((dep_id, eco, pkg))
        return {"day": day, "slots": slots, "upgrades": upgrades}

def global_state_replace(body):
    global STATE
    STATE = normalize_state({k: body[k] for k in body if k != "_exposure_export"})

if __name__ == "__main__":
    load()
    port = int(os.environ.get("PORT", "8080"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
