import csv
import datetime
import json
import os
import smtplib
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from pathlib import Path

BASE = Path(__file__).parent
STATE_FILE = BASE / "state.json"
HISTORY_FILE = BASE / "history.csv"
TIMEOUT = 20
UTC = datetime.timezone.utc


def now():
    return datetime.datetime.now(UTC)


def load_env():
    p = BASE / ".env"
    if p.exists():
        for line in p.read_text(encoding="utf-8-sig").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip())


# ---------- checks ----------
def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "CComSiteAgent/2.0"})
    start = time.time()
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            body = r.read(2_000_000).decode("utf-8", "ignore")
            return r.status, body, time.time() - start, None
    except urllib.error.HTTPError as e:
        return e.code, "", time.time() - start, f"HTTP {e.code}"
    except Exception as e:
        return 0, "", time.time() - start, str(e)


def fetch_with_retry(url):
    result = fetch(url)
    if result[0] != 200:  # retry once to avoid false alarms
        time.sleep(5)
        result = fetch(url)
    return result


def ssl_days_left(host):
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=10) as s:
        with ctx.wrap_socket(s, server_hostname=host) as ss:
            cert = ss.getpeercert()
    exp = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
    return (exp.replace(tzinfo=UTC) - now()).days

def ssl_info(host):
    """Certificate details for the dashboard: expiry, issue date, issuer."""
    ctx = ssl.create_default_context()
    with socket.create_connection((host, 443), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            cert = ss.getpeercert()
    fmt = "%b %d %H:%M:%S %Y %Z"
    exp = datetime.datetime.strptime(cert["notAfter"], fmt).replace(tzinfo=UTC)
    start = datetime.datetime.strptime(cert["notBefore"], fmt).replace(tzinfo=UTC)
    issuer = {k: v for rdn in cert.get("issuer", ()) for (k, v) in rdn}
    return {
        "host": host,
        "expires": exp.isoformat(),
        "issued": start.isoformat(),
        "issuer": issuer.get("organizationName") or issuer.get("commonName", ""),
        "issuer_cn": issuer.get("commonName", ""),
        "days": (exp - now()).days,
    }

def check_site(site, cfg):
    """Returns (problems, warnings, first_page_seconds)."""
    problems, warnings, first_secs = [], [], None
    for page in site["pages"]:
        url = site["base"].rstrip("/") + page["path"]
        code, body, secs, err = fetch_with_retry(url)
        if first_secs is None:
            first_secs = secs
        if code != 200:
            problems.append(f"{url} -> {err or code}")
            continue
        if secs > cfg["max_seconds"]:
            problems.append(f"{url} slow: {secs:.1f}s")
        kw = page.get("must_contain")
        if kw and kw.lower() not in body.lower():
            problems.append(f"{url} missing keyword '{kw}'")
        for bad in cfg["forbidden"]:
            if bad.lower() in body.lower():
                problems.append(f"{url} shows error text '{bad}'")
    host = urllib.parse.urlparse(site["base"]).hostname
    try:
        days = ssl_days_left(host)
        if days < cfg["ssl_warn_days"]:
            warnings.append(f"SSL certificate expires in {days} days")
    except Exception as e:
        problems.append(f"SSL check failed: {e}")
    return problems, warnings, first_secs or 0


# ---------- email ----------
def notify(subject, text):
    """Returns True if the email was sent."""
    user = os.environ.get("MAIL_USER")
    pw = os.environ.get("MAIL_PASS")
    to = os.environ.get("MAIL_TO") or user
    if not user or not pw:
        print(f"[email not configured] {subject}\n{text}")
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = user
    msg["To"] = to
    msg.set_content(text)
    try:
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as s:
            s.login(user, pw)
            s.send_message(msg)
    except Exception as e:
        print(f"[email failed] {e}")
        return False
    try:
        with open(BASE / "alerts.log", "a", encoding="utf-8") as f:
            f.write(f"{now().isoformat()}\t{subject}\n")
    except Exception:
        pass
    return True

def ssl_reminders(site, name, st, cfg):
    """Email once at each of the remind days (default 7, 3, 1) before the SSL certificate expires."""
    host = urllib.parse.urlparse(site["base"]).hostname
    try:
        info = ssl_info(host)
    except Exception as e:
        st["ssl_error"] = str(e)[:200]
        return
    days = info["days"]
    st["ssl"] = info
    st["ssl_days"] = days
    st.pop("ssl_error", None)
    steps = sorted(cfg.get("ssl_remind_days", [7, 3, 1]), reverse=True)
    sent = st.setdefault("ssl_sent", [])
    if days > steps[0]:
        st["ssl_sent"] = []  # certificate was renewed, start fresh
        return
    due = [x for x in steps if days <= x and x not in sent]
    if not due:
        return
    when = "has EXPIRED" if days < 0 else f"expires in {days} day(s)"
    body = (
        f"The SSL certificate for {site['base']} {when}.\n\n"
        "If this site uses AutoSSL or Let's Encrypt, a reminder this late means "
        "automatic renewal is failing. Check it in cPanel (SSL/TLS Status) or renew it manually.\n"
        "Visitors will see a security warning once it expires."
    )
    if notify(f"⚠ SSL certificate: {name} {when}", body):
        st["ssl_sent"] = sorted(set(sent) | set(due))

# ---------- state and history ----------
def load_state():
    if STATE_FILE.exists():
        return json.loads(STATE_FILE.read_text(encoding="utf-8"))
    return {}


def save_state(state):
    STATE_FILE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def log_history(t, name, status, secs):
    with open(HISTORY_FILE, "a", newline="") as f:
        csv.writer(f).writerow([t.isoformat(), name, status, f"{secs:.2f}"])


def uptime_24h(name):
    if not HISTORY_FILE.exists():
        return None
    cutoff = now() - datetime.timedelta(hours=24)
    total = up = 0
    with open(HISTORY_FILE) as f:
        for ts, n, status, _ in csv.reader(f):
            if n == name and datetime.datetime.fromisoformat(ts) >= cutoff:
                total += 1
                up += status == "up"
    return round(100 * up / total, 2) if total else None


def trim_history(max_rows=60000):
    if not HISTORY_FILE.exists():
        return
    rows = HISTORY_FILE.read_text().splitlines()
    if len(rows) > max_rows:
        HISTORY_FILE.write_text("\n".join(rows[-max_rows:]) + "\n")


def fmt_duration(delta):
    mins = int(delta.total_seconds() // 60)
    h, m = divmod(mins, 60)
    return f"{h}h {m}m" if h else f"{m}m"


# ---------- main ----------
def main():
    sys.stdout.reconfigure(encoding="utf-8")
    load_env()
    cfg = json.loads((BASE / "sites.json").read_text(encoding="utf-8-sig"))
    threshold = cfg.get("fail_threshold", 2)
    reminder = datetime.timedelta(hours=cfg.get("reminder_hours", 6))
    summary_mode = os.environ.get("SUMMARY") == "1"
    state = load_state()
    t = now()
    summary_lines = []

    for site in cfg["sites"]:
        name = site["name"]
        problems, warnings, secs = check_site(site, cfg)
        st = state.setdefault(
            name, {"status": "up", "fails": 0, "since": None, "last_alert": None}
        )
        log_history(t, name, "down" if problems else "up", secs)
        if problems:
            with open(BASE / "failures.log", "a", encoding="utf-8") as f:
                f.write(f"{t.isoformat()} {name}: " + " | ".join(problems) + "\n")
        detail = "\n".join(f"- {p}" for p in problems)

        if problems:
            st["fails"] += 1
            if st["status"] == "up" and st["fails"] >= threshold:
                if notify(f"🚨 DOWN: {name}", f"{name} has problems:\n{detail}"):
                    st["status"] = "down"
                    st["since"] = t.isoformat()
                    st["last_alert"] = t.isoformat()
            elif st["status"] == "down":
                last = datetime.datetime.fromisoformat(st["last_alert"])
                if t - last >= reminder:
                    if notify(f"⏰ STILL DOWN: {name}", f"{name} is still failing:\n{detail}"):
                        st["last_alert"] = t.isoformat()
        else:
            if st["status"] == "down":
                since = datetime.datetime.fromisoformat(st["since"])
                if notify(
                    f"✅ RECOVERED: {name}",
                    f"{name} is back up. It was down for {fmt_duration(t - since)}.",
                ):
                    st["status"], st["fails"], st["since"] = "up", 0, None
            else:
                st["fails"] = 0
        st["warnings"] = warnings
        ssl_reminders(site, name, st, cfg)
        st["problems"] = problems

        up = uptime_24h(name)
        flag = "✅" if not problems else "❌"
        extra = f" | 24h uptime {up}%" if up is not None else ""
        warn = f" | ⚠ {'; '.join(warnings)}" if warnings else ""
        summary_lines.append(f"{flag} {name}{extra}{warn}")
        for p in problems:
            print(f"   - {p}")

    save_state(state)
    if summary_mode:
        notify("Daily website report", "\n".join(summary_lines))
        trim_history()
    print("\n".join(summary_lines))

    url = os.environ.get("HEARTBEAT_URL")
    if url:
        try:
            urllib.request.urlopen(url, timeout=10)
        except Exception:
            pass


if __name__ == "__main__":
    main()
