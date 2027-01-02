"""Command line for operator checks and isolated CI packaging."""

import argparse
import sys
from pathlib import Path

from . import __version__, bundle
from .profile import Profile


def main(argv=None):
    parser = argparse.ArgumentParser(prog="toinex-cd")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(required=True, dest="command")
    rule = commands.add_parser("decision", help="Print a production decision without applying it")
    rule.add_argument("profile", type=Path)
    rule.add_argument("--mode", choices=("paused", "exact", "automatic"), required=True)
    rule.add_argument("--release")
    shadow = commands.add_parser("shadow", help="Verify production artifacts without installation")
    shadow.add_argument("profile", type=Path)
    shadow.add_argument("--state", type=Path, required=True)
    shadow.add_argument("--key-file", type=Path, required=True)
    shadow.add_argument("--client-id", required=True)
    shadow.add_argument("--installation-id", type=int, required=True)
    shadow.add_argument("--watch", action="store_true", help="Repeat checks until interrupted")
    for action in ("check", "build", "verify"):
        cmd = commands.add_parser(action)
        cmd.add_argument("profile", type=Path)
        if action != "check":
            cmd.add_argument("directory", type=Path)
            cmd.add_argument("--sha", required=True)
            cmd.add_argument("--run-id", type=int, required=True)
            cmd.add_argument("--attempt", type=int, required=True)
        if action == "verify":
            cmd.add_argument("--archive", type=Path, required=True)
            cmd.add_argument("--digest", required=True)
    args = parser.parse_args(argv)
    try:
        profile = Profile.load(args.profile)
        if args.command == "decision":
            from .admission import decision
            sys.stdout.write(decision(profile, args.mode, args.release).decode("ascii"))
            return 0
        if args.command == "shadow":
            from .watch import run
            return run(args, profile)
        if args.command == "check":
            print(f"{profile.project} {profile.os} {profile.controller} "
                  f"STG={profile.staging or 'disabled'} PROD={profile.production}")
            return 0
        meta = profile.manifest(args.sha, args.run_id, args.attempt)
        if args.command == "build":
            bundle.build(args.directory, meta)
        else:
            bundle.verify_extract(args.archive, args.directory, args.digest, meta)
        print(f"{profile.project}-{profile.os}-{args.sha}-{args.run_id}-{args.attempt}")
        return 0
    except (ValueError, OSError, RecursionError) as error:
        print(f"{args.command} failed ({type(error).__name__})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
