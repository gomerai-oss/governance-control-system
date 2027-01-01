"""The repositories a hub serves (MISSION-ROUTER-001 Amendment 030).

One pipeline, in one repository (the hub), serves many repositories. A served repository holds only its own code and
its ``missions/``: the router, the dispatcher, the agent jobs, the evidence and the identity registry stay in the hub,
which acts in the served repository through a GitHub App of its own (the router App), with a token minted for that
repository alone.

``config.json``::

    "router_app": {"login": "<app>[bot]", "account_id": <id>},
    "served_repos": {
      "<owner>/<name>": {
        "default_branch": "main",
        "landing_checks": ["..."],          # optional: run on the served repository's code
        "landing_path_check": ["..."],      # optional: the served repository's own path policy
        "landing_branches": ["..."],        # optional: other branches a plan may land on
        "lessons": {"issue": <n>, "baseline": "<path in the served repository>"},  # optional
        "policy_tables": "<path in the hub>" # optional: the SPEC-002 tables for its paths
      }
    }

Without ``served_repos`` the hub serves only itself, exactly as before. The hub always serves itself too.

A repository the hub no longer serves may still hold commits its evidence records name. ``retired_served`` lists such
repositories (``{"<owner>/<name>": {"default_branch": "main"}}``, MISSION-ROUTER-001 Amendment 033): the router, the clock, the seal and the
agents never touch them, and only Evidence Verify clones them, read only, so that a commit recorded while they were
served is still checked and never passed unchecked.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from typing import Dict, Mapping, Optional, Tuple

KEY = "served_repos"
RETIRED_KEY = "retired_served"
ROUTER_APP_KEY = "router_app"
REPO_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
_BOT_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,38}\[bot\]")
_BRANCH_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*")
_TABLES_RE = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*\.json")
# What a served repository sets for itself; every other key is the hub's.
OVERRIDES = frozenset({"default_branch", "landing_checks", "landing_path_check", "landing_branches", "lessons",
                       "policy_tables"})
# The hub's own records of its own missions, which no served repository inherits.
HUB_ONLY = ("tracking_issues", "per_leg_stacks", "l1_capture", "landing_checks", "landing_path_check",
            "landing_branches", "lessons", RETIRED_KEY)
MAX_SERVED = 500  # an installation token names at most 500 repositories


class ServedError(ValueError):
    """``served_repos`` or ``router_app`` in config.json cannot be used: the router and the dispatcher stop."""


def repos(config: Mapping) -> Tuple[str, ...]:
    """The served repositories, in a stable order; ``()`` when the hub serves only itself."""
    for derived in ("served_repo", "trusted_check_app"):  # set by ``effective`` alone, never in a hub's config
        if derived in config:
            raise ServedError(f"config.json: {derived} is set for a served repository by the hub, not by hand")
    value = config.get(KEY)
    if value is None:
        return ()
    if not (isinstance(value, dict) and len(value) <= MAX_SERVED):
        raise ServedError(f"config.json: {KEY} must map at most {MAX_SERVED} repositories to their settings")
    for name, entry in value.items():
        if not (isinstance(name, str) and REPO_RE.fullmatch(name)):
            raise ServedError(f"config.json: {KEY}: {name!r} is not owner/name")
        _entry(name, entry)
    if len({n.casefold() for n in value}) != len(value):
        raise ServedError(f"config.json: {KEY} names a repository twice")
    if len({n.split("/", 1)[0].casefold() for n in value}) > 1:
        # one App installation token reaches one owner's repositories (MISSION-ROUTER-001 Amendment 031)
        raise ServedError(f"config.json: {KEY} must all have one owner: one App installation serves them")
    if value:
        router_app(config)
    return tuple(sorted(value))


def retired(config: Mapping) -> Tuple[str, ...]:
    """The repositories the hub no longer serves but whose recorded commits Evidence Verify still checks, in a stable
    order; ``()`` when none. Each is ``owner/name``, listed once, and not also served, with the ``default_branch`` its
    landings merged into (and ``landing_branches``, if it had any)."""
    value = config.get(RETIRED_KEY)
    if value is None:
        return ()
    if not (isinstance(value, dict) and len(value) <= MAX_SERVED
            and all(isinstance(n, str) and REPO_RE.fullmatch(n) for n in value)):
        raise ServedError(f"config.json: {RETIRED_KEY} must map at most {MAX_SERVED} repositories (owner/name) to "
                          "their branches")
    for name, entry in value.items():
        if not (isinstance(entry, dict) and set(entry) <= {"default_branch", "landing_branches"}):
            raise ServedError(f"config.json: {RETIRED_KEY}[{name}] may set only default_branch and landing_branches")
        _entry(name, entry)
    if len({n.casefold() for n in value}) != len(value):
        raise ServedError(f"config.json: {RETIRED_KEY} names a repository twice")
    if {n.casefold() for n in value} & {n.casefold() for n in repos(config)}:
        raise ServedError(f"config.json: {RETIRED_KEY} names a repository the hub still serves")
    return tuple(sorted(value))


def retired_branches(config: Mapping, repo: str) -> list:
    """The branches a retired repository's landings merged into: its default branch and its ``landing_branches``."""
    if repo not in retired(config):
        raise ServedError(f"{repo} is not a repository this hub retired")
    entry = config[RETIRED_KEY][repo]
    return [entry["default_branch"], *(entry.get("landing_branches") or [])]


def verify_repos(config: Mapping) -> Tuple[str, ...]:
    """What Evidence Verify clones: the served repositories and the retired ones, under one owner (one App
    installation token reaches one owner's repositories)."""
    names = tuple(sorted({*repos(config), *retired(config)}))
    if len({n.split("/", 1)[0].casefold() for n in names}) > 1:
        raise ServedError(f"config.json: {KEY} and {RETIRED_KEY} must all have one owner: one App installation serves them")
    return names


def _entry(name: str, entry: object) -> None:
    if not isinstance(entry, dict):
        raise ServedError(f"config.json: {KEY}[{name}] must be an object")
    unknown = set(entry) - OVERRIDES
    if unknown:
        raise ServedError(f"config.json: {KEY}[{name}]: unknown keys {sorted(unknown)}")
    branch = entry.get("default_branch")
    if not (isinstance(branch, str) and len(branch) <= 200 and _BRANCH_RE.fullmatch(branch) and ".." not in branch):
        raise ServedError(f"config.json: {KEY}[{name}]: default_branch is required and must be a branch name")
    tables = entry.get("policy_tables")
    if tables is not None and not (isinstance(tables, str) and _TABLES_RE.fullmatch(tables) and ".." not in tables):
        raise ServedError(f"config.json: {KEY}[{name}]: policy_tables must be a .json path in the hub")


def router_app(config: Mapping) -> Optional[Tuple[str, int]]:
    """``(login, account id)`` of the App the hub acts through in a served repository; None when absent."""
    value = config.get(ROUTER_APP_KEY)
    if value is None:
        if config.get(KEY):
            raise ServedError(f"config.json: {KEY} needs {ROUTER_APP_KEY}, the App the hub acts through there")
        return None
    login, ident = (value.get("login"), value.get("account_id")) if isinstance(value, dict) else (None, None)
    if not (isinstance(value, dict) and set(value) == {"login", "account_id"} and isinstance(login, str)
            and _BOT_RE.fullmatch(login) and isinstance(ident, int) and not isinstance(ident, bool) and ident > 0):
        raise ServedError(f'config.json: {ROUTER_APP_KEY} must be {{"login": "<app>[bot]", "account_id": <id>}}')
    agents = {str(v).casefold() for v in (config.get("agents") or {}).values()}
    if login.casefold() in agents:
        raise ServedError(f"config.json: {ROUTER_APP_KEY} must not be an agent's App: the router is not a seat")
    return login, ident


def effective(config: Mapping, repo: str) -> Dict:
    """The config the router and dispatcher work by in ``repo``: the hub's, with the hub's own records of its own
    missions left out, the served repository's settings in, and the router App as the pipeline's own account."""
    if repo not in repos(config):
        raise ServedError(f"{repo} is not a repository this hub serves")
    login, ident = router_app(config)
    out = {k: v for k, v in config.items() if k not in HUB_ONLY and k not in (KEY, ROUTER_APP_KEY)}
    out.update(config[KEY][repo])
    out["bot_login"], out["bot_account_id"] = login, ident
    out["served_repo"] = repo
    # The checks the router trusts there (route-handoff-block, evidence-sealed, security-scan) are the router App's,
    # which posts them (MISSION-DISPATCH-001 Amendment 073); in the hub they are GitHub Actions'.
    out["trusted_check_app"] = login[:-len("[bot]")]
    return out


def is_served(config: Mapping) -> bool:
    """Whether ``config`` is a served repository's effective config (not the hub's own)."""
    return bool(config.get("served_repo"))


def _output(name: str, value: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(f"{name}={value}\n")
    print(f"{name}={value}")


def main(argv=None) -> int:
    """For the workflows (MISSION-ROUTER-001 Amendment 031):

    - ``list``: ``count``, ``owner`` and ``names`` (comma separated) of the repositories this hub serves, for an App
      token minted for exactly them;
    - ``verify-list``: the same three outputs for the repositories Evidence Verify clones: the ones this hub serves and
      the retired ones (``retired_served``), so a commit recorded while one was served is still checked;
    - ``target --repo R``: for a job's repository ("" or the hub's own: ``served=false``), ``served``, ``owner`` and
      ``name``, for a token minted for that one repository. A repository the hub does not serve is refused.
    """
    from .router import load_config
    parser = argparse.ArgumentParser(prog="python3 -m mission_router.served")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list")
    sub.add_parser("verify-list")
    target = sub.add_parser("target")
    target.add_argument("--repo", default="")
    args = parser.parse_args(argv)
    config = load_config()
    names = repos(config)
    if args.command == "verify-list":
        names = verify_repos(config)
    if args.command in ("list", "verify-list"):
        _output("count", str(len(names)))
        _output("owner", names[0].split("/", 1)[0] if names else "")
        _output("names", ",".join(n.split("/", 1)[1] for n in names))
        return 0
    hub = os.environ.get("GITHUB_REPOSITORY", "")
    if not args.repo or args.repo == hub:
        _output("served", "false")
        _output("owner", hub.split("/", 1)[0])
        _output("name", hub.split("/", 1)[1] if "/" in hub else "")
        return 0
    if args.repo not in names:
        print(f"{args.repo} is not a repository this hub serves", file=sys.stderr)
        return 1
    _output("served", "true")
    _output("owner", args.repo.split("/", 1)[0])
    _output("name", args.repo.split("/", 1)[1])
    return 0


if __name__ == "__main__":
    sys.exit(main())
