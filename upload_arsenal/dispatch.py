"""Single entry point: `upload-arsenal <subcommand> ...`.

The tool used to install five separate commands. They are now one binary with
subcommands, so there is one thing to install and one `--help` to read:

    gen       generate the upload test suite            (upload_arsenal.cli)
    send      replay payloads against a captured request (helpers.uploader)
    listen    run the OOB callback listener             (helpers.callback)
    find      locate where an uploaded file was stored   (helpers.hunter)
    export    export payloads as curl/ffuf commands      (helpers.export_req)

Each subcommand keeps its own argument parser unchanged; this module only
routes to the right ``main(argv)`` and preserves backwards-compatible behaviour
when the binary is invoked with no subcommand (defaults to ``gen``).
"""
from __future__ import annotations

import sys

from . import __version__

SUBCOMMANDS = {
    "gen": ("upload_arsenal.cli", "generate the file-upload test suite"),
    "send": ("upload_arsenal.helpers.uploader",
             "replay payloads against a captured request"),
    "listen": ("upload_arsenal.helpers.callback", "run the OOB callback listener"),
    "find": ("upload_arsenal.helpers.hunter",
             "locate where an uploaded file was stored"),
    "export": ("upload_arsenal.helpers.export_req",
               "export payloads as curl / ffuf commands"),
}

# Flags that belong to `gen` and may appear before any subcommand (back-compat
# with the old single-command invocation).
_GEN_HINTS = ("--profile", "--target", "--tui", "--list-", "--dry-run",
              "--lang", "--only", "--exclude", "-o", "--output")


def _usage() -> str:
    lines = ["upload-arsenal <command> [options]", "", "Commands:"]
    for name, (_, desc) in SUBCOMMANDS.items():
        lines.append(f"  {name:8} {desc}")
    lines += [
        "",
        "Run 'upload-arsenal <command> --help' for a command's options.",
        "With no command, 'gen' is assumed (backwards compatible).",
    ]
    return "\n".join(lines)


def _load(module_name: str):
    import importlib
    return importlib.import_module(module_name).main


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    if argv and argv[0] in ("-h", "--help") and len(argv) == 1:
        print(_usage())
        return 0
    if argv and argv[0] == "--version":
        print(f"upload-arsenal {__version__}")
        return 0

    if argv and argv[0] in SUBCOMMANDS:
        module_name = SUBCOMMANDS[argv[0]][0]
        return _load(module_name)(argv[1:])

    # No explicit subcommand: fall back to `gen` so old invocations keep working.
    return _load(SUBCOMMANDS["gen"][0])(argv)


if __name__ == "__main__":
    raise SystemExit(main())
