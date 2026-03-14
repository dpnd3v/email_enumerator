# email_enumerator
Async OSINT tool that probes email addresses on a target domain via SMTP RCPT TO, without sending any actual mail. Loads prefixes from emails.txt, resolves MX records, detects catch-all, and auto-stops when idle.
