"""AutoVAPT command-line interface (beginner-friendly).

Simplest usage:
    autovapt https://localhost:8443 --i-am-authorized

The authorization gate requires you to explicitly confirm you are permitted to test
the target. Potentially disruptive options (--allow-intrusive, --allow-zap-active)
require a second, separate confirmation.
"""
from __future__ import annotations

import argparse
import sys
import os

from . import __version__, __owasp_edition__
from .config import ScanConfig, AuthConfig
from .logging_setup import setup_logging
from .scope import ScopeError

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
    _console = Console()
    _HAS_RICH = True
except Exception:  # pragma: no cover
    _console = None
    _HAS_RICH = False


BANNER = r"""
    _         _        __     ___    ____ _____
   / \  _   _| |_ ___  \ \   / / \  |  _ \_   _|
  / _ \| | | | __/ _ \  \ \ / / _ \ | |_) || |
 / ___ \ |_| | || (_) |  \ V / ___ \|  __/ | |
/_/   \_\__,_|\__\___/    \_/_/   \_\_|    |_|
"""


def _print(msg, style=None):
    if _HAS_RICH:
        _console.print(msg, style=style)
    else:
        print(msg)


def build_parser():
    p = argparse.ArgumentParser(
        prog="autovapt",
        description="AutoVAPT - automated web-app VAPT for AUTHORIZED testing / labs "
                    f"(aligned to {__owasp_edition__}).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        epilog="Example: autovapt https://localhost:8443 --i-am-authorized",
    )
    p.add_argument("target", nargs="?", help="Authorized target base URL (e.g. https://localhost:8443)")
    p.add_argument("--config", help="Load a JSON config file instead of individual flags")
    p.add_argument("--version", action="version", version=f"AutoVAPT {__version__} ({__owasp_edition__})")

    g = p.add_argument_group("authorization")
    g.add_argument("--i-am-authorized", action="store_true",
                   help="Confirm you are authorized to test the target (required for non-interactive runs)")
    g.add_argument("--yes", action="store_true", help="Assume yes to all confirmations (CI/automation)")

    s = p.add_argument_group("scope & safety")
    s.add_argument("--scope-host", action="append", default=[], help="Extra in-scope hostname (repeatable)")
    s.add_argument("--subdomains", action="store_true", help="Include subdomains of the target host in scope")
    s.add_argument("--rps", type=float, default=5.0, help="Max requests per second (rate limit)")
    s.add_argument("--max-requests", type=int, default=3000, help="Hard cap on total requests")
    s.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout (seconds)")
    s.add_argument("--depth", type=int, default=3, help="Max crawl depth")
    s.add_argument("--max-pages", type=int, default=300, help="Max pages to crawl")
    s.add_argument("--user-agent", default="AutoVAPT/1.0 (+authorized-security-testing)")
    s.add_argument("--insecure", action="store_true", help="Do not verify TLS certificates")
    s.add_argument("--allow-intrusive", action="store_true",
                   help="DISRUPTIVE: enable blind/time-based probes & bounded login brute-force (needs approval)")
    s.add_argument("--allow-zap-active", action="store_true",
                   help="DISRUPTIVE: enable ZAP active scanning (needs approval)")

    e = p.add_argument_group("engines")
    e.add_argument("--no-native", action="store_true", help="Disable the native check engine")
    e.add_argument("--no-nuclei", action="store_true", help="Disable the Nuclei engine")
    e.add_argument("--use-zap", action="store_true", help="Enable the OWASP ZAP engine (needs a ZAP daemon)")
    e.add_argument("--nuclei-path", default="nuclei", help="Path to the nuclei binary")
    e.add_argument("--nuclei-severity", default="info,low,medium,high,critical")
    e.add_argument("--nuclei-templates", default="", help="Custom nuclei template dir/file")
    e.add_argument("--zap-url", default="http://127.0.0.1:8080", help="ZAP daemon API URL")
    e.add_argument("--zap-key", default="", help="ZAP API key")

    a = p.add_argument_group("authenticated scan")
    a.add_argument("--login-url", default="", help="Form login URL for authenticated scanning")
    a.add_argument("--username", default="")
    a.add_argument("--password", default="")
    a.add_argument("--login-user-field", default="username")
    a.add_argument("--login-pass-field", default="password")
    a.add_argument("--auth-cookie", action="append", default=[], help="name=value session cookie (repeatable)")
    a.add_argument("--auth-header", action="append", default=[], help="Header 'Name: value' e.g. Authorization (repeatable)")
    a.add_argument("--logged-in-indicator", default="", help="String present when logged in")

    o = p.add_argument_group("output")
    o.add_argument("--output-dir", default="reports")
    o.add_argument("--format", "-f", action="append", choices=["pdf", "json"], default=[],
                   help="Report format(s) (repeatable; default pdf+json)")
    o.add_argument("--tester", default="", help="Tester name for the report")
    o.add_argument("--org", default="", help="Organization name for the report")
    o.add_argument("-v", "--verbose", action="store_true")
    o.add_argument("-q", "--quiet", action="store_true")
    return p


def _confirm(prompt, assume_yes):
    if assume_yes:
        return True
    if not sys.stdin.isatty():
        return False
    try:
        ans = input(f"{prompt} [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans in ("y", "yes")


def config_from_args(args) -> ScanConfig:
    if args.config:
        cfg = ScanConfig.from_file(args.config)
        if args.target:
            cfg.target = args.target
        return cfg

    auth = AuthConfig()
    if args.login_url or args.auth_cookie or args.auth_header:
        auth.enabled = True
        auth.login_url = args.login_url
        auth.username = args.username
        auth.password = args.password
        auth.username_field = args.login_user_field
        auth.password_field = args.login_pass_field
        auth.logged_in_indicator = args.logged_in_indicator
        for c in args.auth_cookie:
            if "=" in c:
                k, v = c.split("=", 1)
                auth.cookies[k] = v
        for h in args.auth_header:
            if ":" in h:
                k, v = h.split(":", 1)
                auth.headers[k.strip()] = v.strip()

    return ScanConfig(
        target=_normalize_target(args.target),
        scope_hosts=args.scope_host,
        allow_subdomains=args.subdomains,
        requests_per_second=args.rps,
        max_requests=args.max_requests,
        timeout=args.timeout,
        max_crawl_depth=args.depth,
        max_pages=args.max_pages,
        user_agent=args.user_agent,
        allow_active=True,
        allow_intrusive=args.allow_intrusive,
        allow_zap_active=args.allow_zap_active,
        verify_tls=not args.insecure,
        use_native=not args.no_native,
        use_nuclei=not args.no_nuclei,
        use_zap=args.use_zap,
        nuclei_path=args.nuclei_path,
        nuclei_severity=args.nuclei_severity,
        nuclei_templates=args.nuclei_templates,
        zap_api_url=args.zap_url,
        zap_api_key=args.zap_key,
        auth=auth,
        output_dir=args.output_dir,
        report_formats=args.format or ["pdf", "json"],
        organization=args.org,
        tester=args.tester,
    )


def _normalize_target(target):
    if not target:
        return target
    if "://" not in target:
        target = "http://" + target
    return target.rstrip("/")


def _force_utf8_stdio():
    """Avoid UnicodeEncodeError on legacy Windows (cp1252) consoles/pipes."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def main(argv=None):
    _force_utf8_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.target and not args.config:
        parser.error("a target URL (or --config) is required")

    if _HAS_RICH:
        _console.print(f"[bold cyan]{BANNER}[/bold cyan]")
    else:
        print(BANNER)
    _print(f"AutoVAPT v{__version__}  |  {__owasp_edition__}", style="bold")

    try:
        config = config_from_args(args)
    except Exception as exc:
        _print(f"[red]Configuration error:[/red] {exc}")
        return 2

    # Authorization gate -----------------------------------------------------
    gate = (f"You are about to actively scan:  {config.target}\n"
            f"Authorized scope: host(s) derived from the target"
            + (f" + {config.scope_hosts}" if config.scope_hosts else "")
            + (" + subdomains" if config.allow_subdomains else "")
            + "\n\nOnly proceed if you have EXPLICIT WRITTEN AUTHORIZATION to test this target.")
    if _HAS_RICH:
        _console.print(Panel(gate, title="[bold red]Authorization required[/bold red]", border_style="red"))
    else:
        print("\n=== AUTHORIZATION REQUIRED ===\n" + gate + "\n")

    if not (args.i_am_authorized or args.yes):
        if not _confirm("Do you confirm you are authorized to test this target?", False):
            _print("[red]Aborted: authorization not confirmed.[/red]")
            return 3

    # Disruptive-check approval ----------------------------------------------
    if config.allow_intrusive:
        if not _confirm("--allow-intrusive enables DISRUPTIVE probes (blind/time-based, bounded "
                        "login brute-force). Confirm you accept the risk?", args.yes):
            _print("[yellow]Intrusive checks not approved - continuing in non-intrusive mode.[/yellow]")
            config.allow_intrusive = False
    if config.allow_zap_active:
        if not _confirm("--allow-zap-active enables ZAP ACTIVE scanning (can modify data / be "
                        "disruptive). Confirm you accept the risk?", args.yes):
            _print("[yellow]ZAP active scan not approved - ZAP will run passive-only.[/yellow]")
            config.allow_zap_active = False

    logger = setup_logging(config.output_dir, verbose=args.verbose, quiet=args.quiet)
    logger.info("Scan configuration:\n%s", config.to_json())

    # Run --------------------------------------------------------------------
    from .orchestrator import Orchestrator
    try:
        if _HAS_RICH and not args.quiet:
            with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                          TimeElapsedColumn(), console=_console, transient=False) as prog:
                task = prog.add_task("Starting...", total=None)

                def progress(msg):
                    prog.update(task, description=str(msg)[:90])
                orch = Orchestrator(config, progress=progress)
                result, paths = orch.run()
        else:
            orch = Orchestrator(config, progress=lambda m: None)
            result, paths = orch.run()
    except ScopeError as exc:
        _print(f"[red]Scope error:[/red] {exc}")
        return 4
    except KeyboardInterrupt:
        _print("[yellow]Interrupted by user.[/yellow]")
        return 130
    except Exception as exc:
        logger.error("Scan failed: %s", exc, exc_info=True)
        _print(f"[red]Scan failed:[/red] {exc}")
        return 1

    _summary(result, paths)
    return 0


def _summary(result, paths):
    from .models import Severity
    counts = {s.value: 0 for s in Severity}
    for f in result.findings:
        counts[f.severity.value] += 1
    _print("")
    _print("[bold green]Scan finished.[/bold green]")
    _print(f"Target: {result.target}  |  Engines: {', '.join(result.engines_used) or 'native'}")
    _print(f"Findings: {len(result.findings)}  "
           f"(Critical {counts['Critical']}, High {counts['High']}, Medium {counts['Medium']}, "
           f"Low {counts['Low']}, Info {counts['Informational']})")
    for fmt, path in paths.items():
        _print(f"  {fmt.upper()} report: {os.path.abspath(path)}")
    _print("[dim]Review the OWASP coverage matrix in the report - untested categories need manual testing.[/dim]")


if __name__ == "__main__":
    sys.exit(main())
