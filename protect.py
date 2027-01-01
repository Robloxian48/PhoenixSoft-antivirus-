import email, os, re, subprocess, tempfile, time
from email import policy
import scanner as s

HOSTS = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), r"System32\drivers\etc\hosts")
MARK = "# PhoenixSoft"
TEXT = "PhoenixSoft ransomware canary. Do not edit or delete.\n" * 20

def watch_processes(active, sigs, log):
    """Ends newly started programs that match a known hash."""
    import psutil
    seen = set()
    while True:
        if active.is_set():
            current = set(psutil.pids())
            for pid in current - seen:
                try:
                    p = psutil.Process(pid)
                    path = p.exe()
                    threat = s.check(path, sigs) if path else None
                    if threat and not threat.startswith("Suspicious"):
                        p.kill()
                        log(f"Stopped running threat {threat}: {path}")
                except (psutil.Error, OSError):
                    pass
            seen = current
        else:
            seen = set()
        time.sleep(1)

def canaries():
    home = os.path.expanduser("~")
    return [os.path.join(home, d, "~phoenixsoft_canary.docx") for d in ("Documents", "Desktop", "Pictures")
            if os.path.isdir(os.path.join(home, d))]

def place_canaries():
    for p in canaries():
        with open(p, "w") as f:
            f.write(TEXT)

def tripped():
    bad = []
    for p in canaries():
        try:
            with open(p, errors="ignore") as f:
                if f.read() != TEXT:
                    bad.append(p)
        except OSError:
            bad.append(p)
    return bad

def block_site(domain, hosts=HOSTS):
    domain = re.sub(r"^https?://", "", domain.strip().lower()).split("/")[0]
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", domain):
        raise ValueError("Enter a domain such as example.com")
    with open(hosts, "a") as f:
        f.write(f"\n0.0.0.0 {domain} {MARK}\n0.0.0.0 www.{domain} {MARK}\n")

def unblock_all(hosts=HOSTS):
    with open(hosts) as f:
        keep = [l for l in f if MARK not in l]
    with open(hosts, "w") as f:
        f.writelines(keep)

def netsh(*args):
    r = subprocess.run(["netsh", "advfirewall", *args], capture_output=True, text=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode:
        raise OSError(r.stdout.strip() or "Firewall command failed")

def firewall_on():
    netsh("set", "allprofiles", "state", "on")

def block_program(path):
    path = os.path.normpath(path)
    for direction in ("in", "out"):
        netsh("firewall", "add", "rule", f"name=PhoenixSoft block {os.path.basename(path)}",
              f"dir={direction}", "action=block", f"program={path}")

def scan_email(path, sigs):
    """Checks the attachments of a saved .eml file."""
    with open(path, "rb") as f:
        msg = email.message_from_binary_file(f, policy=policy.default)
    found = []
    with tempfile.TemporaryDirectory() as d:
        for i, part in enumerate(msg.iter_attachments()):
            name = os.path.basename(part.get_filename() or f"attachment{i}")
            data = part.get_payload(decode=True)
            if data is None:
                continue
            target = os.path.join(d, f"{i}_{name}")
            with open(target, "wb") as out:
                out.write(data)
            threat = s.check(target, sigs)
            if threat:
                found.append((name, threat))
    return found

ASR = ("56a863a9-875e-4185-98a7-b882c64b5ce5",  # vulnerable signed drivers
       "c1db55ab-c21a-4637-bb3f-a12568109d35",  # advanced ransomware protection
       "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",  # password theft from lsass
       "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",  # executables from email
       "d4f940ab-401b-4efc-aadc-ad5f3c50688a",  # Office child processes
       "5beb7efe-fd9a-4556-801d-275e5ffc04cc",  # obfuscated scripts
       "d3e037e1-3eb8-44c8-a917-57927947596d",  # scripts launching downloads
       "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4",  # unsigned programs from USB
       "e6db77e5-3df2-4cf1-b95a-636979351e5b")  # WMI persistence

def powershell(script):
    r = subprocess.run(["powershell", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; " + script],
                       capture_output=True, text=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode:
        raise OSError(r.stderr.strip()[:600] or "Command failed")
    return r.stdout.strip()

def harden_script(app):
    app = app.replace("'", "''")
    ids = ",".join(ASR)
    return ("Set-MpPreference -DisableRealtimeMonitoring $false -PUAProtection Enabled "
            "-MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples; "
            f"Add-MpPreference -ControlledFolderAccessAllowedApplications '{app}'; "
            "Set-MpPreference -EnableControlledFolderAccess Enabled -EnableNetworkProtection Enabled; "
            f"Add-MpPreference -AttackSurfaceReductionRules_Ids {ids} "
            f"-AttackSurfaceReductionRules_Actions {','.join(['Enabled'] * len(ASR))}")

def harden(app):
    powershell(harden_script(app))

def undo_harden():
    powershell("Set-MpPreference -EnableControlledFolderAccess Disabled -EnableNetworkProtection Disabled; "
               f"Remove-MpPreference -AttackSurfaceReductionRules_Ids {','.join(ASR)}")

def defender_full_scan():
    powershell("Update-MpSignature; Start-MpScan -ScanType FullScan")

def offline_scan():
    powershell("Start-MpWDOScan")
