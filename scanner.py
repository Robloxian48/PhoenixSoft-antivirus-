import hashlib, io, json, os, re, shutil, sys, time, urllib.request, zipfile

BASE = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(os.path.expanduser("~"), "PhoenixSoft")
QUARANTINE = os.path.join(DATA, "quarantine")
SCRIPTS = (".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta")
BAD = re.compile(rb"-encodedcommand|frombase64string|downloadstring|vssadmin\s+delete|"
                 rb"invoke-expression|set-mppreference\s+-disable", re.I)
DOUBLE = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp4)\s*\.(exe|scr|bat|cmd|js|vbs|com)$", re.I)

def load_json(name, default):
    try:
        with open(os.path.join(DATA, name), encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default

def save_json(name, value):
    os.makedirs(DATA, exist_ok=True)
    with open(os.path.join(DATA, name), "w", encoding="utf-8") as f:
        json.dump(value, f)

def load_signatures():
    sigs = load_json("downloaded.json", {})
    with open(os.path.join(BASE, "signatures.txt"), encoding="utf-8") as f:
        for line in f:
            if line.strip() and not line.startswith("#"):
                h, _, name = line.strip().partition(",")
                sigs[h.lower()] = name or "Unknown"
    return sigs

def update_signatures(key):
    """Adds the last 48 hours of MalwareBazaar hashes. Returns the number of new ones."""
    url = f"https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv"
    with urllib.request.urlopen(url, timeout=60) as r:
        raw = r.read()
    if raw[:2] == b"PK":
        z = zipfile.ZipFile(io.BytesIO(raw))
        raw = z.read(z.namelist()[0])
    sigs = load_json("downloaded.json", {})
    before, seen = len(sigs), 0
    for line in raw.decode("utf-8", "ignore").splitlines():
        m = re.search(r"\b[0-9a-fA-F]{64}\b", line)
        if m and not line.startswith("#"):
            sigs[m.group().lower()] = "MalwareBazaar sample"
            seen += 1
    if not seen:
        raise ValueError("No hashes received. Check your Auth-Key.")
    save_json("downloaded.json", sigs)
    return len(sigs) - before

def check(path, sigs):
    """Returns a threat name or None. Raises OSError if unreadable."""
    d, head = hashlib.sha256(), b""
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            head = head or block
            d.update(block)
    if d.hexdigest() in sigs:
        return sigs[d.hexdigest()]
    if DOUBLE.search(path):
        return "Suspicious: double extension"
    if path.lower().endswith(SCRIPTS) and BAD.search(head):
        return "Suspicious: risky script commands"

def files(target, excluded=()):
    skip = [os.path.normcase(os.path.abspath(p)) for p in (DATA, *excluded)]
    def ok(p):
        p = os.path.normcase(os.path.abspath(p))
        return not any(p == s or p.startswith(s.rstrip(os.sep) + os.sep) for s in skip)
    if os.path.isfile(target):
        if ok(target):
            yield target
        return
    for root, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if ok(os.path.join(root, d))]
        yield from (p for p in (os.path.join(root, n) for n in names) if ok(p))

def quarantine(path, threat):
    os.makedirs(QUARANTINE, exist_ok=True)
    dest = os.path.join(QUARANTINE, f"{time.time_ns()}.locked")
    shutil.move(path, dest)
    index = load_json("index.json", {})
    index[dest] = [path, threat]
    save_json("index.json", index)

def release(locked, restore):
    index = load_json("index.json", {})
    original = index[locked][0]
    if restore:
        if os.path.exists(original):
            raise OSError("A file already exists at the original location")
        shutil.move(locked, original)
    else:
        os.remove(locked)
    del index[locked]
    save_json("index.json", index)
