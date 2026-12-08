"""Email alert notifications via smtplib (standard library)."""
import smtplib
import ssl
import threading
import time
from email.mime.text import MIMEText

COOLDOWN = 15 * 60          # don't re-send the same alert for 15 minutes
REQUIRED = ("smtp_host", "smtp_port", "smtp_user", "smtp_pass", "to_email")

_lock = threading.Lock()
_last_sent = {}             # alert key -> epoch seconds


def config_complete(config: dict) -> bool:
    return bool(config) and all(str(config.get(k, "")).strip() for k in REQUIRED)


def _alert_key(alert):
    return alert.get("key") or f"{alert.get('type')}|{alert.get('source', alert.get('message'))}"


def _build_message(alert, config):
    body = (
        "Sentinel Network Analyzer — Threat Detected\n\n"
        f"Type     : {alert['type']}\n"
        f"Severity : {alert['severity']}\n"
        f"Detail   : {alert['message']}\n"
        f"Time     : {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
    )
    msg = MIMEText(body, "plain", "utf-8")
    msg["From"] = config["smtp_user"]
    msg["To"] = config["to_email"]
    msg["Subject"] = f"[Sentinel] {alert['type']} — {alert['severity']} Severity"
    return msg


def _deliver(msg, config):
    port = int(config["smtp_port"])
    ctx = ssl.create_default_context()
    if port == 465:
        server = smtplib.SMTP_SSL(config["smtp_host"], port, timeout=15, context=ctx)
    else:
        server = smtplib.SMTP(config["smtp_host"], port, timeout=15)
    with server as srv:
        if port != 465:
            srv.starttls(context=ctx)
        srv.login(config["smtp_user"], config["smtp_pass"])
        srv.sendmail(config["smtp_user"], [config["to_email"]], msg.as_string())


def send_email_alert(alert: dict, config: dict, on_result=None):
    """
    Sends an email for an alert in a background thread. Identical alerts
    (same type + source) are suppressed for COOLDOWN seconds.
    `on_result(ok: bool, info: str)` is called from the worker thread.
    Returns True if a send was scheduled.
    """
    if not config_complete(config):
        return False
    key = _alert_key(alert)
    now = time.time()
    with _lock:
        if now - _last_sent.get(key, 0) < COOLDOWN:
            return False
        _last_sent[key] = now

    def _send():
        try:
            _deliver(_build_message(alert, config), config)
            print(f"Email sent: {alert['type']}")
            if on_result:
                on_result(True, f"Sent {alert['type']} alert")
        except Exception as e:
            print(f"Email failed: {e}")
            with _lock:
                _last_sent.pop(key, None)  # allow a retry later
            if on_result:
                on_result(False, str(e))

    threading.Thread(target=_send, daemon=True, name="sentinel-email").start()
    return True


def send_test_email(config: dict):
    """Synchronously sends a test message. Returns (ok, info)."""
    if not config_complete(config):
        return False, "Fill in every SMTP field first."
    alert = {"type": "TEST", "severity": "Info",
             "message": "This is a test notification from Sentinel."}
    try:
        _deliver(_build_message(alert, config), config)
        return True, f"Test email sent to {config['to_email']}"
    except Exception as e:
        return False, str(e)


def reset_notifications():
    with _lock:
        _last_sent.clear()
