"""
Email Enumerator - OSINT Tool
Verifies existence of common email addresses on a target domain
via SMTP RCPT TO probing and MX record resolution.

Dependencies:
    pip install dnspython

Python >= 3.11 recommended.
"""

import sys
import asyncio
import argparse
import smtplib
import socket
import time
import dns.resolver
from concurrent.futures import ThreadPoolExecutor, as_completed as _as_completed
from pathlib import Path




def get_mx_records(domain: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, "MX")
        mx_list = sorted(answers, key=lambda r: r.preference)
        return [str(r.exchange).rstrip(".") for r in mx_list]
    except Exception:
        return []


def verify_email_smtp(email: str, mx_host: str, sender: str, timeout: float) -> str:
    """
    Probe a single email via SMTP RCPT TO.
    Returns: "EXISTS" | "INVALID" | "CATCH-ALL" | "ERROR"
    """
    try:
        with smtplib.SMTP(timeout=timeout) as s:
            s.connect(mx_host, 25)
            s.ehlo_or_helo_if_needed()
            code, _ = s.mail(sender)
            if code != 250:
                return "ERROR"
            code, msg = s.rcpt(email)
            s.quit()
            if code in (250, 251):
                return "EXISTS"
            elif code in (550, 551, 553, 554):
                return "INVALID"
            else:
                return "ERROR"
    except smtplib.SMTPConnectError:
        return "ERROR"
    except smtplib.SMTPServerDisconnected:
        return "ERROR"
    except ConnectionRefusedError:
        return "ERROR"
    except socket.timeout:
        return "ERROR"
    except Exception:
        return "ERROR"


def detect_catchall(mx_host: str, domain: str, sender: str, timeout: float) -> bool:
    """Send a probe to a guaranteed-nonexistent address to detect catch-all."""
    probe = f"__osint_probe_xq9z7@{domain}"
    result = verify_email_smtp(probe, mx_host, sender, timeout)
    return result == "EXISTS"


def format_results(found: list[dict]) -> str:
    found.sort(key=lambda r: r["status"])

    col_email  = max((len(r["email"])  for r in found), default=5)
    col_email  = max(col_email, len("EMAIL"))
    col_status = max((len(r["status"]) for r in found), default=6)
    col_status = max(col_status, len("STATO"))
    col_mx     = max((len(r["mx"])     for r in found), default=2)
    col_mx     = max(col_mx, len("MX"))

    header = (
        f"{'EMAIL':<{col_email}}   "
        f"{'STATO':<{col_status}}   "
        f"{'MX':<{col_mx}}"
    )
    sep = "-" * len(header)
    rows = [header, sep]
    for r in found:
        rows.append(
            f"{r['email']:<{col_email}}   "
            f"{r['status']:<{col_status}}   "
            f"{r['mx']:<{col_mx}}"
        )
    return "\n".join(rows)


def enumerate_emails(
    domain: str,
    wordlist: list[str],
    threads: int,
    timeout: float,
    sender: str,
    output_file: Path | None,
    idle_timeout: float,
) -> None:

    print(f"\n[*] Target        : {domain}")
    print(f"[*] Wordlist      : {len(wordlist):,} entries")
    print(f"[*] Threads       : {threads}")
    print(f"[*] SMTP timeout  : {timeout}s")
    print(f"[*] Idle stop     : {idle_timeout:.0f}s without new hits")
    print(f"[*] Sender        : {sender}")
    print()

    print("[*] Resolving MX records ...")
    mx_records = get_mx_records(domain)
    if not mx_records:
        print(f"[!] No MX records found for {domain}. Cannot proceed.")
        sys.exit(1)

    mx_host = mx_records[0]
    print(f"[*] MX records    : {', '.join(mx_records)}")
    print(f"[*] Using MX      : {mx_host}")
    print()

    print("[*] Detecting catch-all ...")
    catchall = detect_catchall(mx_host, domain, sender, timeout)
    if catchall:
        print("[!] WARNING: Catch-all detected — server accepts all addresses.")
        print("[!] Results may not be reliable. Continuing anyway.\n")
    else:
        print("[*] No catch-all detected.\n")

    total     = len(wordlist)
    found: list[dict] = []
    completed = 0
    last_hit  = time.monotonic()
    stop_reason = "completed"

    t_start = time.monotonic()

    def probe(word: str) -> dict | None:
        email  = f"{word}@{domain}"
        status = verify_email_smtp(email, mx_host, sender, timeout)
        if status == "EXISTS":
            return {"email": email, "status": "EXISTS", "mx": mx_host}
        return None

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(probe, w): w for w in wordlist}
        for future in _as_completed(futures):
            completed += 1
            result = future.result()
            if result:
                found.append(result)
                last_hit = time.monotonic()
            if completed % 10 == 0 or completed == total:
                idle_secs = time.monotonic() - last_hit
                idle_tag  = f"  idle:{idle_secs:.0f}s/{idle_timeout:.0f}s" if idle_secs > 5 else ""
                print(
                    f"\r[*] {completed:>5,}/{total:,}  found:{len(found):>4,}{idle_tag}   ",
                    end="", flush=True,
                )
            if time.monotonic() - last_hit >= idle_timeout:
                stop_reason = "idle_timeout"
                for f in futures:
                    f.cancel()
                break

    print()

    elapsed = time.monotonic() - t_start

    if stop_reason == "idle_timeout":
        print(f"\n[!] Idle timeout  : no new emails found for {idle_timeout:.0f}s — stopping early.")

    print(f"[*] Done  : {len(found)} found  |  {elapsed:.1f}s\n")

    if not found:
        print("[-] No valid email addresses found.")
        return

    output = format_results(found)
    print(output)

    if output_file:
        output_file.write_text(output + "\n", encoding="utf-8")
        print(f"\n[*] Saved : {output_file}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Email Enumerator — OSINT Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Verification method:
  SMTP RCPT TO probing — connects to the target MX server and issues
  RCPT TO commands without sending any actual email.

Note:
  Some mail servers block port 25 outbound (common on residential ISPs).
  Run from a VPS or server if you get connection errors.

  Catch-all domains accept all addresses — results will be unreliable.

Examples:
  python email_enum.py example.com
  python email_enum.py example.com -w custom_list.txt
  python email_enum.py example.com -t 5 --threads 20 -o results.txt
  python email_enum.py example.com --idle 30
        """,
    )
    parser.add_argument("domain",
        help="Target domain (e.g. example.com)")
    parser.add_argument("-w", "--wordlist", default=None,
        help="Path to custom wordlist (default: emails.txt in tool directory)")
    parser.add_argument("--threads", type=int, default=10,
        help="Concurrent SMTP threads (default: 10, keep low to avoid blocks)")
    parser.add_argument("-t", "--timeout", type=float, default=5.0,
        help="SMTP connection timeout seconds (default: 5.0)")
    parser.add_argument("--sender", default="probe@example.org",
        help="MAIL FROM address used in SMTP probe (default: probe@example.org)")
    parser.add_argument("-o", "--output", default=None,
        help="Save results to file")
    parser.add_argument("--idle", type=float, default=60.0,
        help="Stop after N seconds with no new hits (default: 60)")

    args = parser.parse_args()

    tool_dir = Path(__file__).parent
    auto_wl  = tool_dir / "emails.txt"

    if args.wordlist:
        wl_path = Path(args.wordlist)
        if not wl_path.is_file():
            print(f"[!] Wordlist not found: {wl_path}", file=sys.stderr)
            sys.exit(1)
        with wl_path.open("r", encoding="utf-8", errors="ignore") as f:
            wordlist = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
        print(f"[*] Wordlist       : {wl_path}  ({len(wordlist):,} entries)")
    elif auto_wl.is_file():
        with auto_wl.open("r", encoding="utf-8", errors="ignore") as f:
            wordlist = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
        print(f"[*] Wordlist       : {auto_wl}  ({len(wordlist):,} entries)  [auto-detected]")
    else:
        print(f"[!] No wordlist found. Place emails.txt in {tool_dir}", file=sys.stderr)
        sys.exit(1)

    try:
        enumerate_emails(
            domain=args.domain.lower().strip(),
            wordlist=wordlist,
            threads=args.threads,
            timeout=args.timeout,
            sender=args.sender,
            output_file=Path(args.output) if args.output else None,
            idle_timeout=args.idle,
        )
    except KeyboardInterrupt:
        print("\n\n[!] Interrupted.")
        sys.exit(0)


if __name__ == "__main__":
    main()