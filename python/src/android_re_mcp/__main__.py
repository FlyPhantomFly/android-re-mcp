"""
Entry point for the android-re-mcp MCP server.

Usage:
    python -m android_re_mcp           # stdio transport (default)
    python -m android_re_mcp --transport sse --port 8765  # SSE, loopback only
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys

logger = logging.getLogger(__name__)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="android-re-mcp",
        description="Android dynamic analysis MCP server (Python half of android-re-mcp)",
    )
    p.add_argument(
        "--transport",
        choices=["stdio", "sse"],
        default="stdio",
        help="Transport to use (default: stdio)",
    )
    p.add_argument(
        "--host",
        default="127.0.0.1",
        help="Address for SSE transport (default: 127.0.0.1). Anything else needs ANDROID_RE_MCP_TOKEN.",
    )
    p.add_argument(
        "--port",
        type=int,
        default=8765,
        help="Port for SSE transport (default: 8765)",
    )
    p.add_argument(
        "--log-level",
        default="WARNING",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    p.add_argument(
        "--setup",
        action="store_true",
        help="Automatically download and install all missing RE tools into ~/tools",
    )
    p.add_argument(
        "--plan",
        action="store_true",
        help="With --setup: print the read-only setup plan (downloads, targets, versions) "
             "and exit without installing anything. Also accepted alone.",
    )
    return p


def main() -> None:
    """Main entry point — starts the MCP server."""
    parser = _build_parser()
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
    )

    from android_re_mcp.paths import ensure_tools_on_path

    # Before --plan and --setup too (pass-2 F-31): both decide "already installed" by looking tools
    # up on PATH, and the tools folder only gets onto PATH here. This ran after those branches, so
    # a jadx extracted under <tools>/jadx/bin was "missing" and every --setup downloaded it again.
    ensure_tools_on_path()

    if args.plan:
        # --setup --plan (and bare --plan) render the plan and exit: no
        # download, no install, no config write. Documented as the plan-only
        # behavior; a real --setup never stops here.
        from android_re_mcp.setup import install_tool as installer

        installer._PLAN_ONLY = True
        try:
            installer.install_all_missing_tools()
        except Exception as exc:  # noqa: BLE001 — planning errors are the CLI's to report
            print(f"[*] Setup plan failed: {exc}", file=sys.stderr)
            sys.exit(2)
        sys.exit(0)

    if args.setup:
        print("[*] Starting zero-touch automated setup...")
        from android_re_mcp.setup.install_tool import install_all_missing_tools
        failed = install_all_missing_tools() or []
        if failed:
            print(f"[!] Setup did not finish cleanly; unresolved tool(s): {', '.join(failed)}")
            sys.exit(1)
        print("[*] Setup complete! You can now start the MCP server.")
        sys.exit(0)

    # Import here so startup errors surface cleanly
    from android_re_mcp.server import create_server

    server = create_server()

    if args.transport == "stdio":
        logger.info("Starting android-re-mcp over stdio")
        asyncio.run(server.run_stdio())
    else:
        logger.info("Starting android-re-mcp SSE on %s:%d", args.host, args.port)
        asyncio.run(server.run_sse(host=args.host, port=args.port))


if __name__ == "__main__":
    main()
