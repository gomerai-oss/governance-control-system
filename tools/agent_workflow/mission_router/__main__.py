"""CLI: one idempotent sweep over every mission, in this repository and in every repository it serves.

    PYTHONPATH=tools/agent_workflow python3 -m mission_router --repo OWNER/REPO [--dry-run]

``--repo`` is the hub: the repository the pipeline lives in. Needs GITHUB_TOKEN for it. When ``config.json`` lists
``served_repos`` (MISSION-ROUTER-001 Amendment 030), each is swept too, through SERVED_TOKEN: the router App's token,
minted for exactly the served repositories. Exit 0 when every sweep ran (per-mission blocks are reported, not errors);
1 when one could not list its missions, after the others have run.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from evidence import producer as evidence_producer
from router_spec002.policy import load_tables, normalize_path

from . import clock
from . import served as served_mod
from .gate import classify_or_raise
from .github import GitHub, GitHubError
from .router import MissionRouter, load_config

ROOT = Path(__file__).resolve().parents[3]  # the hub's checkout, where a served repository's policy_tables live


def serve(hub: GitHub, config: dict, name: str, token: str, dry_run: bool, recorder, log=print) -> MissionRouter:
    """The router of one served repository: its own settings and path policy, the hub's registry and workflows."""
    cfg = served_mod.effective(config, name)
    tables = load_tables(ROOT / cfg["policy_tables"]) if cfg.get("policy_tables") else load_tables()
    return MissionRouter(GitHub(token, name), cfg, classify_or_raise(tables, normalize_path), dry_run=dry_run, log=log,
                         recorder=recorder, hub=hub, hub_branch=config["default_branch"])


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", required=True, help="the hub: the repository the pipeline lives in")
    parser.add_argument("--dry-run", action="store_true", help="read and decide, but write nothing to GitHub")
    args = parser.parse_args(argv)
    config = load_config()
    hub = GitHub(os.environ.get("GITHUB_TOKEN", ""), args.repo)
    # One chain for the whole sweep: every router appends to it, so its records keep one order (ring 6).
    recorder = evidence_producer.Recorder.from_env(os.environ, warn=lambda m: print(f"::warning::{m}"))
    router = MissionRouter(hub, config, classify_or_raise(load_tables(), normalize_path), dry_run=args.dry_run,
                           recorder=recorder)
    try:
        states = dict(router.sweep())
    except GitHubError as exc:  # discovery failed even after retries: nothing was decided (Amendment 026)
        print(f"sweep stopped: the missions could not be listed: {exc}")
        return 1
    print(f"swept {len(states)} mission(s)")
    others, failed = [], 0
    names = served_mod.repos(config)
    token = os.environ.get("SERVED_TOKEN", "")
    if names and not token:
        print(f"::error::SERVED_TOKEN is not set: none of the {len(names)} served repositories was swept")
        failed = len(names)
        names = ()
    for name in names:  # one repository's failure leaves it for the next sweep; the others still run
        served_router = serve(hub, config, name, token, args.dry_run, recorder)
        try:
            found = served_router.sweep()
        except GitHubError as exc:
            print(f"{name}: sweep stopped: the missions could not be listed: {exc}")
            failed += 1
            continue
        clash = sorted(set(found) & set(states))
        if clash:
            print(f"::warning::{name}: mission id(s) {', '.join(clash)} also in another repository this hub serves; "
                  "the dispatcher starts neither (MISSION-ROUTER-001 Amendment 030)")
        print(f"{name}: swept {len(found)} mission(s)")
        states.update({f"{name}#{mid}" if mid in states else mid: state for mid, state in found.items()})
        others.append(served_router)
    if args.dry_run:
        return 1 if failed else 0
    try:  # the mission clock (Amendment 028): on while machines work on a mission anywhere the hub serves
        for line in clock.tick(router, states, others=others):
            print(f"clock: {line}")
    except clock.ClockError as exc:
        print(f"clock: {exc}")
        return 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
