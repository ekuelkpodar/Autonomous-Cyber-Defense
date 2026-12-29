"""Store a version of the MITRE ATLAS identifier list from a local copy of the publisher's data file, list the stored
versions, or put one in use. Nothing is downloaded.

    python scripts/framework_import.py --file /data/ATLAS.yaml            # store; never puts it in use
    python scripts/framework_import.py --list
    python scripts/framework_import.py --use VERSION_ID --reason "..."    # also how an earlier version is restored

Only identifiers, names and the publisher's own relations are kept. A file with problems is stored as quarantined and
cannot be put in use. The version in use changes what the references show; no rule, decision or policy reads it.
"""
import argparse
import getpass
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from apps.api.settings import get_settings  # noqa: E402
from packages.aigov import fwversions  # noqa: E402
from packages.core.db import get_engine, plain  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--framework", default=fwversions.ATLAS)
    ap.add_argument("--file", type=Path)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--use", metavar="VERSION_ID")
    ap.add_argument("--reason")
    ap.add_argument("--by", default=None, help="who is doing this; defaults to the local user name")
    args = ap.parse_args(argv)
    if sum(map(bool, (args.file, args.list, args.use))) != 1 or (args.use and not args.reason):
        ap.error("give exactly one of --file, --list, --use (with --reason)")
    by = args.by or getpass.getuser()
    engine = get_engine(get_settings().database_url)
    try:
        with engine.begin() as conn:
            if args.file:
                out = fwversions.store(conn, args.framework, args.file.read_bytes(), by)
            elif args.use:
                out = fwversions.activate(conn, args.framework, args.use, by, args.reason)
            else:
                out = fwversions.versions(conn, args.framework)
    except (fwversions.FrameworkFileError, LookupError, OSError) as e:
        print(json.dumps({"status": "failed", "error": f"{type(e).__name__}: {e}"}))
        return 1
    print(json.dumps(plain(out), sort_keys=True, default=str))
    return 0 if out.get("state", "available") == "available" else 2


if __name__ == "__main__":
    sys.exit(main())
