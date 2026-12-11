"""Optional notifications (webhook / Slack / Telegram). Off unless a URL or token is configured."""
import httpx


async def send(s, a: dict, transport=None):
    text = f"[{a['severity'].upper()}] {a['name']} {a['src']} -> {a['dst']} ({a['mitre']}) score {a['score']}"
    jobs = []
    if s.webhook_url:
        jobs.append((s.webhook_url, {"alert": {k: a[k] for k in ("id", "severity", "name", "src", "dst", "mitre", "score")}}))
    if s.slack_url:
        jobs.append((s.slack_url, {"text": text}))
    if s.telegram_token and s.telegram_chat:
        jobs.append((f"https://api.telegram.org/bot{s.telegram_token}/sendMessage", {"chat_id": s.telegram_chat, "text": text}))
    ok = 0
    if s.smtp_host and s.smtp_to:
        import asyncio
        ok += 1 if await asyncio.to_thread(send_email, s, f"[{a['severity'].upper()}] {a['name']}", text) else 0
    if not jobs:
        return ok
    async with httpx.AsyncClient(timeout=5, transport=transport) as c:
        for url, body in jobs:
            try:
                r = await c.post(url, json=body)
                ok += r.status_code < 300
            except httpx.HTTPError:
                pass
    return ok


def send_email(s, subject: str, body: str, to: list[str] | None = None, attachments=()) -> int:
    """Send via SMTP (STARTTLS when the port is not 25/465). Password is read from LW_SMTP_PASS only. Returns recipients reached."""
    import os, smtplib, ssl
    from email.message import EmailMessage
    to = to or s.smtp_to
    if not (s.smtp_host and to):
        return 0
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, s.smtp_from, ", ".join(to)
    msg.set_content(body)
    for name, data, mime in attachments:
        main, _, sub = mime.partition("/")
        msg.add_attachment(data, maintype=main, subtype=sub or "octet-stream", filename=name)
    try:
        if s.smtp_port == 465:
            srv = smtplib.SMTP_SSL(s.smtp_host, s.smtp_port, timeout=15, context=ssl.create_default_context())
        else:
            srv = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=15)
            if s.smtp_port != 25:
                srv.starttls(context=ssl.create_default_context())
        with srv:
            if s.smtp_user:
                srv.login(s.smtp_user, os.environ.get("LW_SMTP_PASS", ""))
            srv.send_message(msg)
        return len(to)
    except (OSError, smtplib.SMTPException):
        return 0
