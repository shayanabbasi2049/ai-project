"""
AI Health Monitoring Assistant (CNF rule engine)

Run:   python health_web.py
Open:  http://localhost:8000

Demo logins:  shayan / 123

NOTE: Educational project only. NOT a substitute for a real doctor.
"""

import hashlib
import json
import os
import secrets
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PORT = 8000

# ----------------------------------------------------------------------
# 1. knowledge
# ----------------------------------------------------------------------
SYMPTOMS = ["fever", "cough", "sore throat", "runny nose", "headache",
            "body ache", "fatigue", "nausea", "vomiting", "diarrhea",
            "stomach pain", "shortness of breath"]

# Each condition is a formula in Conjunctive Normal Form (CNF):
#
#     (literal OR literal ...) AND (literal OR ...) AND ...
#
# A CNF formula is a list of clauses; a clause is a list of literals.
# A literal is a symptom name ("fever") or its negation ("~fever" = NOT fever).
# A clause is TRUE if at least one literal in it is true (OR).
# The condition is a FULL MATCH only if ALL clauses are true (AND).
#
# Closed-world assumption: symptoms the user selected are TRUE,
# every other symptom is FALSE.
#
# Format: name -> (CNF clauses, suggested care, referral advice)
CNF_RULES = {
    # (runny nose v sore throat) ^ (cough v fatigue v runny nose) ^ ~shortness of breath
    "Common Cold": (
        [["runny nose", "sore throat"],
         ["cough", "fatigue", "runny nose"],
         ["~shortness of breath"]],
        "Rest, warm fluids, paracetamol for discomfort.",
        "Refer if symptoms last more than 10 days."),

    # fever ^ (body ache v headache) ^ (cough v fatigue)
    "Influenza (Flu)": (
        [["fever"],
         ["body ache", "headache"],
         ["cough", "fatigue"]],
        "Rest, plenty of fluids, paracetamol for fever and aches.",
        "Refer if breathing becomes difficult or fever lasts over 3 days."),

    # (diarrhea v vomiting) ^ (nausea v stomach pain) ^ ~shortness of breath
    "Gastroenteritis": (
        [["diarrhea", "vomiting"],
         ["nausea", "stomach pain"],
         ["~shortness of breath"]],
        "Oral rehydration solution (ORS), light food, rest.",
        "Refer urgently if signs of dehydration or blood in stool."),

    # fever ^ cough ^ (shortness of breath v fatigue)
    "Pneumonia (possible)": (
        [["fever"],
         ["cough"],
         ["shortness of breath", "fatigue"]],
        "Needs clinical examination; chest X-ray and antibiotics if confirmed.",
        "Refer to hospital. Shortness of breath is a warning sign."),

    # headache ^ (nausea v fatigue) ^ ~fever
    "Migraine": (
        [["headache"],
         ["nausea", "fatigue"],
         ["~fever"]],
        "Rest in a dark quiet room, paracetamol or ibuprofen.",
        "Refer if sudden severe headache or vision changes."),
}

MEDICINES = {
    "Paracetamol": ("Fever and mild pain.",
                    "Adults: 500-1000 mg every 4-6 hours, max 4 g per day.",
                    "Avoid overdose. Take care in liver disease."),
    "Ibuprofen": ("Pain, inflammation, fever.",
                  "Adults: 200-400 mg every 6-8 hours, with food.",
                  "Avoid with stomach ulcers, kidney disease or in pregnancy."),
    "ORS": ("Replaces fluids lost in diarrhea and vomiting.",
            "Dissolve one sachet in clean water and sip often.",
            "Use the exact water amount on the packet."),
    "Amoxicillin": ("Antibiotic for bacterial infections.",
                    "Only as prescribed. Finish the full course.",
                    "Do not use if allergic to penicillin."),
}

# ----------------------------------------------------------------------
# 2. login sessions etc
# ----------------------------------------------------------------------
def hash_pw(pw):
    return hashlib.sha256(pw.encode()).hexdigest()

USERS = {"shayan": hash_pw("123")}
SESSIONS = {}  # token -> username

DATA_FILE = "patients.dat"
KEY_FILE = "secret.key"

try:
    from cryptography.fernet import Fernet
    if not os.path.exists(KEY_FILE):
        with open(KEY_FILE, "wb") as f:
            f.write(Fernet.generate_key())
    with open(KEY_FILE, "rb") as f:
        FERNET = Fernet(f.read())
except ImportError:
    FERNET = None  # runs without encryption

def load_records():
    if not os.path.exists(DATA_FILE):
        return {}
    with open(DATA_FILE, "rb") as f:
        raw = f.read()
    return json.loads((FERNET.decrypt(raw) if FERNET else raw).decode())

def save_records(records):
    raw = json.dumps(records, indent=2).encode()
    with open(DATA_FILE, "wb") as f:
        f.write(FERNET.encrypt(raw) if FERNET else raw)

# ----------------------------------------------------------------------
# 3. CNF inference
# ----------------------------------------------------------------------
def literal_true(literal, have):
    """A literal is true if the symptom is present ("fever"),
    or, for a negated literal ("~fever"), if it is absent."""
    if literal.startswith("~"):
        return literal[1:] not in have
    return literal in have

def clause_true(clause, have):
    """A clause is a disjunction (OR): true if any literal is true."""
    return any(literal_true(lit, have) for lit in clause)

def clause_text(clause):
    """Readable form, e.g. ['cough', '~fever'] -> '(cough OR NOT fever)'."""
    parts = [("NOT " + lit[1:]) if lit.startswith("~") else lit for lit in clause]
    return parts[0] if len(parts) == 1 else "(" + " OR ".join(parts) + ")"

def has_positive_evidence(clause, have):
    """True if the clause is satisfied by a symptom that is actually present
    (not just by the absence of something)."""
    return any(lit in have for lit in clause if not lit.startswith("~"))

def analyze(selected, temperature=None):
    have = set(selected)
    if temperature is not None:          # temperature adds/removes "fever"
        if temperature >= 38.0:
            have.add("fever")
        elif temperature < 37.5:
            have.discard("fever")
    results = []
    for name, (cnf, care, refer) in CNF_RULES.items():
        # skip conditions with no real evidence (only satisfied by absences)
        if not any(has_positive_evidence(c, have) for c in cnf):
            continue
        ok = [clause_true(c, have) for c in cnf]
        results.append({
            "name": name,
            "full": all(ok),                         # the CNF formula is satisfied
            "score": sum(ok) / len(cnf),             # fraction of clauses satisfied
            "formula": " AND ".join(clause_text(c) for c in cnf),
            "matched": [clause_text(c) for c, k in zip(cnf, ok) if k],
            "missing": [clause_text(c) for c, k in zip(cnf, ok) if not k],
            "care": care, "refer": refer})
    # full matches first, then by fraction of clauses satisfied
    results.sort(key=lambda r: (r["full"], r["score"]), reverse=True)
    return results[:3], sorted(have)

def summarize(visits):
    last = visits[-1]
    counts = {}
    for v in visits:
        for s in v["symptoms"]:
            counts[s] = counts.get(s, 0) + 1
    frequent = sorted(counts, key=counts.get, reverse=True)[:3]
    return {"visits": len(visits), "last": last, "frequent": frequent}

def to_number(value):
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None

# ----------------------------------------------------------------------
# 4. webpage
# ----------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):        # keep the terminal quiet
        pass

    def send(self, code, body, ctype="application/json", extra=None):
        data = body if isinstance(body, bytes) else (
            body.encode() if isinstance(body, str) else json.dumps(body).encode())
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def user(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "session" and v in SESSIONS:
                return SESSIONS[v]
        return None

    def body(self):
        n = int(self.headers.get("Content-Length", 0))
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except json.JSONDecodeError:
            return {}

    def do_GET(self):
        url = urlparse(self.path)
        if url.path == "/":
            return self.send(200, PAGE, "text/html; charset=utf-8")
        user = self.user()
        if not user:
            return self.send(401, {"error": "Please log in."})
        if url.path == "/api/me":
            return self.send(200, {"user": user, "symptoms": SYMPTOMS,
                                   "medicines": {k: dict(zip(("use", "how", "caution"), v))
                                                 for k, v in MEDICINES.items()}})
        if url.path == "/api/patients":
            return self.send(200, sorted(load_records()))
        if url.path == "/api/summary":
            name = parse_qs(url.query).get("name", [""])[0]
            visits = load_records().get(name)
            return self.send(200, summarize(visits) if visits else {})
        self.send(404, {"error": "Not found"})

    def do_POST(self):
        url = urlparse(self.path)
        data = self.body()
        if url.path == "/api/login":
            name = str(data.get("user", "")).strip()
            if USERS.get(name) == hash_pw(str(data.get("pass", ""))):
                token = secrets.token_hex(16)
                SESSIONS[token] = name
                return self.send(200, {"user": name}, extra={
                    "Set-Cookie": f"session={token}; HttpOnly; SameSite=Strict; Path=/"})
            return self.send(401, {"error": "Wrong username or password."})
        if url.path == "/api/logout":
            SESSIONS.pop(self.headers.get("Cookie", "").split("session=")[-1].split(";")[0], None)
            return self.send(200, {})
        user = self.user()
        if not user:
            return self.send(401, {"error": "Please log in."})
        if url.path == "/api/analyze":
            patient = str(data.get("patient", "")).strip().lower()
            picked = [s for s in data.get("symptoms", []) if s in SYMPTOMS]
            if not patient:
                return self.send(400, {"error": "Enter a patient name or ID."})
            if not picked:
                return self.send(400, {"error": "Select at least one symptom."})
            age, temp = to_number(data.get("age")), to_number(data.get("temp"))
            results, final = analyze(picked, temp)
            records = load_records()
            records.setdefault(patient, []).append({
                "date": str(date.today()), "by": user,
                "age": int(age) if age is not None else None, "temp": temp,
                "symptoms": final, "top": results[0]["name"] if results else "none"})
            save_records(records)
            return self.send(200, {"results": results})
        self.send(404, {"error": "Not found"})

# ----------------------------------------------------------------------
# 5. the page
# ----------------------------------------------------------------------
PAGE = r"""<!doctype html>
<html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Health Monitoring Assistant</title>
<style>
:root { --bg:#f3f6f7; --surface:#fff; --fg:#14282e; --muted:#5b6f75; --line:#d9e2e5;
  --accent:#0b7285; --accent-fg:#fff; --accent-soft:#dff1f4; --good:#2b8a3e; --warn:#b7791f; --bad:#c92a2a; }
@media (prefers-color-scheme: dark) { :root { color-scheme: dark; --bg:#0f1c20; --surface:#172a30; --fg:#e4eef1;
  --muted:#93a9af; --line:#28414a; --accent:#3bb8cf; --accent-fg:#07161a; --accent-soft:#1d3d45;
  --good:#69db7c; --warn:#fcc419; --bad:#ff8787; } }
* { box-sizing: border-box; }
[hidden] { display: none !important; }
body { margin:0; background:var(--bg); color:var(--fg); font:15px/1.5 system-ui, "Segoe UI", sans-serif; padding:20px 16px; }
.wrap { max-width:760px; margin:0 auto; display:flex; flex-direction:column; gap:16px; }
h1,h2,h3 { margin:0; } h1 { font-size:1.5rem; } h2 { font-size:1.15rem; }
.muted { color:var(--muted); font-size:13px; }
.card { background:var(--surface); border:1px solid var(--line); border-radius:10px; padding:18px; display:flex; flex-direction:column; gap:14px; }
header { display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; }
.who { display:flex; align-items:center; gap:10px; }
nav { display:flex; gap:6px; flex-wrap:wrap; }
button, input, select { font:inherit; color:inherit; }
button { cursor:pointer; border:1px solid var(--line); background:var(--surface); padding:8px 14px; border-radius:8px; }
button.primary { background:var(--accent); color:var(--accent-fg); border-color:var(--accent); font-weight:600; }
nav button[aria-selected="true"] { background:var(--accent-soft); border-color:var(--accent); color:var(--accent); font-weight:600; }
:focus-visible { outline:2px solid var(--accent); outline-offset:2px; }
label { display:flex; flex-direction:column; gap:4px; font-size:13px; font-weight:500; }
input, select { background:var(--bg); border:1px solid var(--line); border-radius:8px; padding:9px 11px; width:100%; }
.row { display:grid; grid-template-columns:repeat(auto-fit, minmax(160px, 1fr)); gap:12px; }
.chips { display:flex; flex-wrap:wrap; gap:8px; }
.chip { padding:7px 12px; border-radius:999px; font-size:14px; }
.chip[aria-pressed="true"] { background:var(--accent); color:var(--accent-fg); border-color:var(--accent); }
.result { border:1px solid var(--line); border-radius:8px; padding:14px; display:flex; flex-direction:column; gap:8px; }
.result-head { display:flex; justify-content:space-between; gap:10px; align-items:baseline; flex-wrap:wrap; }
.bar { height:8px; background:var(--line); border-radius:4px; overflow:hidden; }
.bar i { display:block; height:100%; background:var(--accent); }
.tag { font-size:12px; font-weight:600; padding:2px 8px; border-radius:999px; border:1px solid currentColor; }
.High { color:var(--good); } .Medium { color:var(--warn); } .Low { color:var(--muted); }
.notice { background:var(--accent-soft); border-radius:8px; padding:10px 12px; font-size:13px; }
.refer { color:var(--bad); font-size:14px; }
.formula { font-family:ui-monospace, Consolas, monospace; font-size:12px; color:var(--muted); overflow-wrap:anywhere; }
dl { display:grid; grid-template-columns:max-content 1fr; gap:6px 14px; margin:0; }
dt { color:var(--muted); } dd { margin:0; overflow-wrap:anywhere; }
.err { color:var(--bad); font-size:13px; min-height:1em; }
.toast { color:var(--good); font-size:13px; }
</style></head>
<body><div class="wrap">

<header>
  <div><h1>Health Monitoring Assistant</h1><span class="muted">Offline symptom guidance for clinics (CNF rule engine)</span></div>
  <div class="who" id="who" hidden><span class="muted" id="whoName"></span><button id="logout">Log out</button></div>
</header>

<section class="card" id="loginView">
  <h2>Log in</h2>
  <div class="row">
    <label>Username <input id="user" value="shayan"></label>
    <label>Password <input id="pass" type="password" value="123"></label>
  </div>
  <div class="err" id="loginErr"></div>
  <div><button class="primary" id="loginBtn">Log in</button></div>
  <p class="muted">Demo accounts: shayan / 123</p>
</section>

<div id="appView" hidden style="display:flex;flex-direction:column;gap:16px">
  <nav id="tabs">
    <button data-tab="assess" aria-selected="true">New assessment</button>
    <button data-tab="records" aria-selected="false">Patient records</button>
    <button data-tab="meds" aria-selected="false">Medicine info</button>
  </nav>

  <section class="card" id="tab-assess">
    <h2>New assessment</h2>
    <div class="row">
      <label>Patient name or ID <input id="pid" placeholder="e.g. Shayan abbasi"></label>
      <label>Age (optional) <input id="age" type="number" min="0" max="120"></label>
      <label>Temperature °C (optional) <input id="temp" type="number" step="0.1" min="34" max="43"></label>
    </div>
    <div><div class="muted" style="margin-bottom:8px">Select the symptoms the patient reports</div>
      <div class="chips" id="chips"></div></div>
    <div class="err" id="assessErr"></div>
    <div><button class="primary" id="analyze">Analyze symptoms</button></div>
    <div id="results"></div>
  </section>

  <section class="card" id="tab-records" hidden>
    <h2>Patient records</h2>
    <label>Patient <select id="patientSelect"></select></label>
    <div id="summary"></div>
  </section>

  <section class="card" id="tab-meds" hidden>
    <h2>Medicine information</h2>
    <label>Medicine <select id="medSelect"></select></label>
    <div id="medOut"></div>
  </section>
</div>

<p class="muted">Educational prototype. Suggestions come from a small CNF rule table and do not replace a doctor's judgment.</p>
</div>

<script>
const $ = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
let MEDS = {};

async function api(path, body) {
  const res = await fetch(path, body === undefined ? {} : {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "Something went wrong.");
  return data;
}

async function start() {                       // called after login
  const me = await api("/api/me");
  MEDS = me.medicines;
  $("loginView").hidden = true; $("appView").hidden = false; $("who").hidden = false;
  $("whoName").textContent = "Logged in as " + me.user;
  $("chips").innerHTML = me.symptoms.map(s => `<button class="chip" aria-pressed="false" data-s="${s}">${s}</button>`).join("");
  $("medSelect").innerHTML = Object.keys(MEDS).map(m => `<option>${m}</option>`).join("");
  showMed();
}

function level(r) { return r.full ? "High" : r.score >= 0.5 ? "Medium" : "Low"; }
function levelText(r) { return r.full ? "Full match" : "Partial match"; }

function showResults(list) {
  if (!list.length) { $("results").innerHTML = '<div class="notice">No matching condition found. Please examine the patient manually.</div>'; return; }
  $("results").innerHTML = '<h3 style="margin:6px 0 10px">Possible conditions</h3><div style="display:flex;flex-direction:column;gap:12px">' +
    list.map(r => `<div class="result">
      <div class="result-head"><strong>${esc(r.name)}</strong>
        <span><span class="tag ${level(r)}">${levelText(r)}</span> <span class="muted">${r.matched.length} of ${r.matched.length + r.missing.length} clauses true</span></span></div>
      <div class="bar"><i style="width:${r.score*100}%"></i></div>
      <div class="formula">CNF: ${esc(r.formula)}</div>
      ${r.matched.length ? `<div><span class="muted">Clauses satisfied:</span> ${esc(r.matched.join(" AND "))}</div>` : ""}
      ${r.missing.length ? `<div class="muted">Clauses not satisfied: ${esc(r.missing.join(" AND "))}.</div>` : ""}
      <div><span class="muted">Suggested care:</span> ${esc(r.care)}</div>
      <div class="refer">${esc(r.refer)}</div></div>`).join("") +
    '</div><p class="notice" style="margin-top:12px">AI suggestion only. The final decision belongs to the doctor.</p><p class="toast">Visit saved to patient records.</p>';
}

async function loadPatients(pick) {
  const names = await api("/api/patients");
  $("patientSelect").innerHTML = names.length ? names.map(n => `<option>${esc(n)}</option>`).join("") : "<option value=''>No patients yet</option>";
  if (pick && names.includes(pick)) $("patientSelect").value = pick;
  showSummary();
}

async function showSummary() {
  const name = $("patientSelect").value;
  const s = name ? await api("/api/summary?name=" + encodeURIComponent(name)) : {};
  if (!s.visits) { $("summary").innerHTML = '<p class="muted">Save an assessment to see a patient summary here.</p>'; return; }
  const l = s.last;
  $("summary").innerHTML = `<dl>
    <dt>Total visits</dt><dd>${s.visits}</dd>
    <dt>Last visit</dt><dd>${esc(l.date)} (age ${l.age ?? "unknown"}, temp ${l.temp ?? "unknown"})</dd>
    <dt>Last symptoms</dt><dd>${esc(l.symptoms.join(", "))}</dd>
    <dt>Last suggestion</dt><dd>${esc(l.top)}</dd>
    <dt>Frequent symptoms</dt><dd>${esc(s.frequent.join(", "))}</dd>
    <dt>Recorded by</dt><dd>${esc(l.by)}</dd></dl>`;
}

function showMed() {
  const m = MEDS[$("medSelect").value];
  $("medOut").innerHTML = `<dl><dt>Use</dt><dd>${esc(m.use)}</dd><dt>How to take</dt><dd>${esc(m.how)}</dd><dt>Caution</dt><dd>${esc(m.caution)}</dd></dl>`;
}

$("loginBtn").onclick = async () => {
  try { await api("/api/login", {user: $("user").value, pass: $("pass").value}); $("loginErr").textContent = ""; await start(); }
  catch (e) { $("loginErr").textContent = e.message; }
};
$("pass").onkeydown = e => { if (e.key === "Enter") $("loginBtn").click(); };
$("logout").onclick = async () => { await api("/api/logout", {}); location.reload(); };
$("chips").onclick = e => { const b = e.target.closest(".chip"); if (b) b.setAttribute("aria-pressed", b.getAttribute("aria-pressed") !== "true"); };
$("patientSelect").onchange = showSummary;
$("medSelect").onchange = showMed;
$("tabs").onclick = e => {
  const b = e.target.closest("button"); if (!b) return;
  ["assess", "records", "meds"].forEach(n => $("tab-" + n).hidden = n !== b.dataset.tab);
  document.querySelectorAll("#tabs button").forEach(x => x.setAttribute("aria-selected", x === b));
  if (b.dataset.tab === "records") loadPatients($("pid").value.trim().toLowerCase());
};
$("analyze").onclick = async () => {
  const picked = [...document.querySelectorAll(".chip[aria-pressed=true]")].map(b => b.dataset.s);
  try {
    const data = await api("/api/analyze", {patient: $("pid").value, symptoms: picked, age: $("age").value, temp: $("temp").value});
    $("assessErr").textContent = ""; showResults(data.results);
  } catch (e) { $("assessErr").textContent = e.message; }
};
</script></body></html>
"""

if __name__ == "__main__":
    print(f"Health Assistant running at http://localhost:{PORT}  (Ctrl+C to stop)")
    if not FERNET:
        print("Tip: pip install cryptography  to encrypt patient data.")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
