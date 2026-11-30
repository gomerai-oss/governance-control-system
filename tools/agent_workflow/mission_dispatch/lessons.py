"""Lessons HITL gives the builder from one mission to the next (MISSION-DISPATCH-001 Amendment 069;
AGENT-MEMORY-SPEC-001 §4).

A lesson is a comment by a HITL user account on the repository's lessons issue (``"lessons"`` in ``config.json``), in
exactly this form, line by line, with nothing else::

    /mission lesson L<n>
    class: C<n>
    from: missions/<ID>/reviews/round-<N>.json#<n>, missions/<ID>/reviews/round-<N>.json#<n>
    rule: <the rule, on one line, at most 400 characters>

A withdrawal is ``/mission lesson L<n> withdraw`` and then ``reason: <why>``. For each id the latest HITL comment
decides: a withdrawn id is not given, and when the latest is refused no earlier comment stands in for it. The
dispatcher checks every lesson each time it reads one (§4.6), when it prepares an A2 run: one that fails any check is
refused, never given, and named on the lessons issue by the run's report job. The lessons that pass are given to A2
in its task, through the quarantine, and kept as exact text with the run's sealed evidence (Amendment 070).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from mission_router.model import MissionInputError, parse_verdict

CONFIG_KEY = "lessons"
RULE_MAX_CHARS = 400  # one lesson's rule (§4.1)
RULES_MAX_CHARS = 4096  # every given lesson's rules together (D6)
RECORD_FILE = "lessons.json"
RECORD_SCHEMA = "mission-lessons-v1"
BASELINE_SCHEMA = "memory-baseline-v1"
REFUSED_MARKER = "<!-- mission-dispatch:lesson-refused:{key} -->"
_REFUSED_MARKER_RE = re.compile(r"<!-- mission-dispatch:lesson-refused:([0-9]+:[0-9a-f]{12}) -->")
MAX_COMMENTS = 1000

_HEAD_RE = re.compile(r"\A[ \t]*/mission lesson(?=[ \t]|\r?\n|\Z)")
_ID = r"L[1-9][0-9]{0,3}"
_NAMED_RE = re.compile(rf"\A[ \t]*/mission lesson ({_ID})(?=[ \t]|\r?\n|\Z)")
_LESSON_FORM = (re.compile(rf"/mission lesson ({_ID})"), re.compile(r"class: (C[0-9]{1,2})"),
                re.compile(r"from: (.+)"), re.compile(r"rule: (.+)"))
_WITHDRAW_FORM = (re.compile(rf"/mission lesson ({_ID}) withdraw"), re.compile(r"reason: (\S.*)"))
_REF_RE = re.compile(r"missions/([A-Z0-9][A-Z0-9-]{2,63})/reviews/round-([1-9][0-9]?)\.json#([1-9][0-9]{0,2})")
_AR_REF_RE = re.compile(r"missions/[A-Z0-9][A-Z0-9-]{2,63}/challenges/round-[1-9][0-9]?\.json#\S+")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
FORM = ("four lines: `/mission lesson L<n>`, `class: C<n>`, `from: <findings>` and `rule: <one line>`; or a "
        "withdrawal: `/mission lesson L<n> withdraw` and `reason: <why>`")


class LessonsError(ValueError):
    """The lessons configuration, or the baseline it names, cannot be used."""


def config(cfg: Mapping[str, object]) -> Optional[Tuple[int, str]]:
    """``(issue number, baseline path)`` from ``"lessons": {"issue": <n>, "baseline": "<path>"}``; None when absent.
    Anything else raises, so a typo stops the dispatcher instead of switching lessons off unseen."""
    value = cfg.get(CONFIG_KEY)
    if value is None:
        return None
    if not (isinstance(value, dict) and set(value) == {"issue", "baseline"}):
        raise LessonsError('config.json: lessons must be {"issue": <issue number>, "baseline": "<path>"}')
    issue, baseline = value["issue"], value["baseline"]
    if not (isinstance(issue, int) and not isinstance(issue, bool) and issue > 0):
        raise LessonsError("config.json: lessons.issue must be an issue number")
    if not (isinstance(baseline, str) and 0 < len(baseline) <= 300 and baseline.endswith(".json")
            and not baseline.startswith("/") and "\\" not in baseline
            and all(s not in ("", ".", "..") for s in baseline.split("/"))):
        raise LessonsError("config.json: lessons.baseline must be a repository path to a .json file")
    return issue, baseline


@dataclass(frozen=True)
class Entry:
    """One ``/mission lesson`` comment by a HITL account. ``problem`` is set when it is not in the form."""
    lesson_id: str  # "" when the comment is too malformed to name one
    comment_id: int
    login: str
    created_at: str
    updated_at: str
    withdrawn: bool = False
    cls: str = ""
    refs: Tuple[str, ...] = ()
    rule: str = ""
    problem: str = ""


def parse(comment: Mapping[str, object]) -> Optional[Entry]:
    """The lesson or withdrawal ``comment`` holds, or None when its first line is not ``/mission lesson``."""
    body = str(comment.get("body") or "")
    if not _HEAD_RE.match(body):
        return None
    user = comment.get("user") or {}
    named = _NAMED_RE.match(body)
    base = dict(lesson_id=named.group(1) if named else "", comment_id=int(comment["id"]),
                login=str(user.get("login", "")), created_at=str(comment.get("created_at") or ""),
                updated_at=str(comment.get("updated_at") or ""))
    lines = [line.strip() for line in body.replace("\r\n", "\n").strip().split("\n")]
    if len(lines) == len(_WITHDRAW_FORM) and all(rx.fullmatch(line) for rx, line in zip(_WITHDRAW_FORM, lines)):
        return Entry(**base, withdrawn=True)
    found = [rx.fullmatch(line) for rx, line in zip(_LESSON_FORM, lines)]
    if len(lines) != len(_LESSON_FORM) or not all(found):
        return Entry(**base, problem=f"not in the form of a lesson ({FORM})")
    cls, refs, rule = found[1].group(1), [r.strip() for r in found[2].group(1).split(",")], found[3].group(1).strip()
    problem = ""
    if len(rule) > RULE_MAX_CHARS:
        problem = f"its rule is {len(rule)} characters, over the {RULE_MAX_CHARS} a rule may have"
    elif _CONTROL_RE.search(rule):
        problem = "its rule holds a control character"
    elif not all(refs):
        problem = "its from: line has an empty entry"
    elif len(set(refs)) != len(refs):
        problem = "its from: line names a finding twice"
    else:
        for ref in refs:
            if _AR_REF_RE.fullmatch(ref):
                problem = f"it cites {ref}, an AR point: a lesson rests on A3's FAIL findings only"
                break
            if not _REF_RE.fullmatch(ref):
                problem = f"it cites {ref[:120]!r}, not a finding of the form missions/<ID>/reviews/round-<N>.json#<n>"
                break
    return Entry(**base, cls=cls, refs=tuple(refs), rule=rule, problem=problem)


def latest(comments: Sequence[Mapping[str, object]], hitl: set) -> List[Entry]:
    """For each lesson id, the latest ``/mission lesson`` comment by a HITL user account, oldest first, and every such
    comment too malformed to name an id. Comments are read in the order GitHub lists them (oldest first). Only HITL
    user accounts count: a comment whose account ID does not match is relabelled by the account guard before it is
    read, so it is never taken for HITL's."""
    named: Dict[str, Entry] = {}
    unnamed: List[Entry] = []
    for c in comments:
        user = c.get("user") or {}
        if user.get("type") != "User" or str(user.get("login", "")).casefold() not in hitl:
            continue
        if not (isinstance(c.get("id"), int) and c.get("created_at")):
            continue
        entry = parse(c)
        if entry is None:
            continue
        if entry.lesson_id:
            named.pop(entry.lesson_id, None)
            named[entry.lesson_id] = entry
        else:
            unnamed.append(entry)
    return sorted(list(named.values()) + unnamed, key=lambda e: (e.created_at, e.comment_id))


def baseline_classes(text: Optional[str]) -> Dict[str, str]:
    """The classes of the landed baseline (``memory-baseline-v1``): id -> name. Raises when it cannot be used."""
    if text is None:
        raise LessonsError("the baseline is not in the repository at this commit")
    try:
        data = json.loads(text)
    except ValueError:
        raise LessonsError("the baseline is not JSON") from None
    classes = data.get("classes") if isinstance(data, dict) else None
    if not (data.get("schema") == BASELINE_SCHEMA and isinstance(classes, list) and classes
            and all(isinstance(c, dict) and isinstance(c.get("id"), str) and re.fullmatch(r"C[0-9]{1,2}", c["id"])
                    and isinstance(c.get("name"), str) for c in classes)):
        raise LessonsError(f"the baseline is not a {BASELINE_SCHEMA} file with its classes")
    return {c["id"]: c["name"] for c in classes}


@dataclass
class Result:
    given: List[Entry] = field(default_factory=list)
    withdrawn: List[Entry] = field(default_factory=list)
    refused: List[Tuple[Entry, str]] = field(default_factory=list)


def check(entries: Sequence[Entry], classes: Mapping[str, str], show: Callable[[str], Optional[str]],
          added_anywhere: Callable[[str], str]) -> Result:
    """Apply §4.6 to each latest entry. ``show(path)`` reads a file of this repository at the run's base commit;
    ``added_anywhere(rule)`` names a commit on any branch that adds or removes the rule, or "". A check that cannot
    be made refuses the lesson: nothing unchecked is ever given."""
    result = Result()
    passed: List[Entry] = []
    for entry in entries:
        if entry.withdrawn:
            result.withdrawn.append(entry)
            continue
        why = (entry.problem or _edited(entry) or _class_problem(entry, classes) or _source_problem(entry, show)
               or _recurrence_problem(entry) or _copy_problem(entry, added_anywhere))
        if why:
            result.refused.append((entry, why))
        else:
            passed.append(entry)
    holder: Dict[str, str] = {}
    total = 0
    for entry in passed:  # oldest first: an earlier lesson keeps its class and its room under the cap
        if entry.cls in holder:
            result.refused.append((entry, f"it shares class {entry.cls} with {holder[entry.cls]}, an earlier active "
                                          "lesson; withdraw that one first"))
        elif total + len(entry.rule) > RULES_MAX_CHARS:
            result.refused.append((entry, f"its rule would take the given rules to {total + len(entry.rule)} "
                                          f"characters, over the cap of {RULES_MAX_CHARS}"))
        else:
            holder[entry.cls] = entry.lesson_id
            total += len(entry.rule)
            result.given.append(entry)
    return result


def _edited(entry: Entry) -> str:
    if entry.updated_at != entry.created_at:
        return ("it was edited after it was posted (GitHub keeps no earlier text); post the lesson again as a new "
                "comment")
    return ""


def _class_problem(entry: Entry, classes: Mapping[str, str]) -> str:
    if entry.cls == "C0":
        return "its class is C0, which fits no pattern"
    if entry.cls not in classes:
        return f"its class {entry.cls} is not a class of the landed baseline"
    return ""


def _source_problem(entry: Entry, show: Callable[[str], Optional[str]]) -> str:
    for ref in entry.refs:
        found = _REF_RE.fullmatch(ref)
        mission, round_no, n = found.group(1), int(found.group(2)), int(found.group(3))
        path = ref.split("#", 1)[0]
        text = show(path)
        if text is None:
            return f"it cites {ref}, and {path} is not in the record"
        try:
            verdict = parse_verdict(text, mission, round_no)
        except MissionInputError as exc:
            return f"it cites {ref}, and {path} is not a verdict the router accepts ({exc})"
        if verdict.verdict != "FAIL":
            return (f"it cites {ref}, a finding of a {verdict.verdict} verdict: a lesson rests on FAIL findings only"
                    + (" (a BLOCKED finding is HITL's)" if verdict.verdict == "BLOCKED" else ""))
        if n > len(verdict.findings):
            return f"it cites {ref}, and that verdict has {len(verdict.findings)} findings"
    return ""


def _recurrence_problem(entry: Entry) -> str:
    missions = {_REF_RE.fullmatch(ref).group(1) for ref in entry.refs}
    if len(missions) < 2:
        return "it rests on one mission; a lesson needs findings from two or more"
    return ""


def _copy_problem(entry: Entry, added_anywhere: Callable[[str], str]) -> str:
    try:
        commit = added_anywhere(entry.rule)
    except Exception as exc:  # noqa: BLE001 — any failure to search refuses the lesson
        return f"git could not be searched for its rule, so it is not given ({str(exc)[:200]})"
    if commit:
        return (f"its rule is in git (commit {commit[:12]} adds or removes it), so a seat could read it outside "
                "the quarantine; reword it")
    return ""


def record(issue: int, result: Optional[Result], error: str = "") -> dict:
    """What an A2 run's prepare step read, for its sealed record and the report job. Lessons by id, comment and the
    SHA-256 of their rule, never the rule's text; refusals with their reason."""
    result = result or Result()
    return {
        "schema": RECORD_SCHEMA,
        "issue": issue,
        "error": error,
        "given": [{"id": e.lesson_id, "comment_id": e.comment_id, "created_at": e.created_at, "class": e.cls,
                   "rule_sha256": hashlib.sha256(e.rule.encode("utf-8")).hexdigest()} for e in result.given],
        "withdrawn": [{"id": e.lesson_id, "comment_id": e.comment_id} for e in result.withdrawn],
        "refused": [{"id": e.lesson_id, "comment_id": e.comment_id, "reason": why} for e, why in result.refused],
    }


def render(given: Sequence[Entry], classes: Mapping[str, str]) -> str:
    """The lessons that passed, as A2 is given them (Amendment 070): each with its id, class, missions and comment,
    then its rule. Empty when none passed."""
    parts = []
    for e in given:
        missions = ", ".join(sorted({_REF_RE.fullmatch(ref).group(1) for ref in e.refs}))
        parts.append(f"{e.lesson_id}: class {e.cls} ({classes.get(e.cls, '')}), from failures in {missions} "
                     f"(comment {e.comment_id})\n{e.rule}")
    return "\n\n".join(parts)


def read(issue: int, baseline: str, comments: Callable[[], Sequence[Mapping[str, object]]], hitl: set,
         show: Callable[[str], Optional[str]], added_anywhere: Callable[[str], str]) -> Tuple[dict, str]:
    """Read and check the lessons for an A2 run: the record of what was found, and the text of the lessons that
    passed (empty when none did). A lessons issue or baseline that cannot be read gives no lessons, and the record
    says why."""
    try:
        classes = baseline_classes(show(baseline))
    except LessonsError as exc:
        return record(issue, None, f"{baseline}: {exc}"), ""
    try:
        found = latest(list(comments()), hitl)
    except Exception as exc:  # noqa: BLE001 — the issue unread means no lessons, never unchecked ones
        return record(issue, None, f"the lessons issue #{issue} could not be read: {str(exc)[:200]}"), ""
    result = check(found, classes, show, added_anywhere)
    text = render(result.given, classes)
    rec = record(issue, result)
    rec["text_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest() if text else ""
    return rec, text


def _key(item: Mapping[str, object]) -> str:
    return f"{item['comment_id']}:{hashlib.sha256(str(item['reason']).encode('utf-8')).hexdigest()[:12]}"


def refusal_comment(rec: Mapping[str, object], posted: set, inline: Callable[[str, int], str]) -> Optional[str]:
    """The comment that names each refusal in ``rec`` not named before (``posted`` holds the markers' keys), or
    None when there is none. ``inline`` is the quarantine's: a reason may quote the comment's own text."""
    fresh = [item for item in rec.get("refused") or []
             if isinstance(item, dict) and isinstance(item.get("comment_id"), int) and _key(item) not in posted]
    if not fresh:
        return None
    lines = [f"- **{inline(str(item.get('id') or 'A lesson'), 20)}** (comment {item['comment_id']}): "
             f"{inline(str(item.get('reason')), 300)}" for item in fresh]
    markers = "\n".join(REFUSED_MARKER.format(key=_key(item)) for item in fresh)
    return ("**Lessons refused** (MISSION-DISPATCH-001 Amendment 069). A refused lesson is not given to A2, and no "
            "earlier comment for its id stands in for it. To change a lesson, post it again as a new comment.\n\n"
            + "\n".join(lines) + "\n\n" + markers)


def posted_keys(comments: Sequence[Mapping[str, object]], bot: str) -> set:
    """The refusals the bot has already named on the lessons issue."""
    keys = set()
    for c in comments:
        if str((c.get("user") or {}).get("login", "")) == bot:
            keys.update(_REFUSED_MARKER_RE.findall(str(c.get("body") or "")))
    return keys
