# Governance Control System (GCS)

GCS runs AI coding agents inside a GitHub repository under rules a person sets and can check afterwards.
Every change follows the same path: a plan a person approves, a build by one agent, a review by a different agent
against that plan, and only then a merge into `main`. Each step is a pull request made under the agent's own GitHub
App identity, so the history shows who did what, when, and under which approval.

GCS is audit-ready by design: the plan, the build, the review verdict and the merge are all kept in the repository and
its pull requests, and each run's evidence is sealed in a store of its own. An outside auditor can replay a change
from that evidence, offline. GCS is not a compliance certification, and it does not replace your own review of what
you merge.

**Status:** early release. The design is stable and in daily use; expect rough edges in setup.

## What you get

- **A mission loop:** plan, challenge, build, review, land. Each step is a pull request under its own identity, and
  only a passed review reaches `main`.
- **Controls that are on from the start:**
  - each agent acts only as its own App;
  - text one agent writes for another is quarantined, labelled as data, never instructions;
  - agents run on fresh machines with no GitHub token and a listed set of network hosts;
  - actions and runtimes are pinned;
  - the model login is kept away from the agent;
  - no mission may change the pipeline's own code, workflows or policy.
- **Sealed evidence:** every run's record is signed and kept in a separate repository.
- **An Evidence Pack:** any pull request's pack can be summoned, and an outside auditor can replay it on their own
  machine.

## How it works

```
A1  plan    a person writes missions/<ID>/PLAN.md and mission.json and opens a PR
AR  check   an Adversarial Reviewer agent challenges the plan; the person answers, then approves its exact commit
A2  build   an agent builds only inside the plan's build_scope, as its own GitHub App, in its own PR
A3  review  a different agent compares A2's build with the plan and records PASS, FAIL or BLOCKED
land        on PASS the router merges the mission into main; on FAIL the build goes back to A2
```

- **The router** (`tools/agent_workflow/mission_router/`) is a GitHub Actions workflow. It is a handler and a merger,
  not a judge.
  - **What it checks:** who opened each PR, whether it stays inside the approved scope, and whether the review passed.
    Then it merges or refuses.
  - **`main`'s required check:** it owns `route-handoff-block`. A PR that is not a passed mission fails it.
- **The Mission Agent** (`tools/agent_workflow/mission_dispatch/`) starts A2, A3 and the AR on GitHub Actions with the
  runtime the plan names (`claude-code` or `cursor-cli`), and opens their PRs under each agent's App identity. The
  agent never holds a GitHub token.
- **The policy engine** (`tools/agent_workflow/router_spec002/`) classifies every changed path. Paths that control the
  pipeline itself (its code, its workflows, its policy tables) are `AUTHORITY`: no mission may change them; only a
  person can.
- **The Adversarial Reviewer (AR)** checks the plan before anyone builds it, the way A3 checks the build.
  - **Its limits:** it runs as its own App, writes only its own challenge files, and never edits the plan.
  - **Why it exists:** bad plans make bad builds, and A3 only checks a build against the plan, so the AR is the
    review the plan gets.
- **The evidence** (`tools/agent_workflow/evidence/`): each workflow run's records are sealed with your evidence key
  and written to your evidence store, a separate repository that takes new files only. A daily check verifies the
  whole store.

The specifications are in `tools/agent_workflow/specs/`: `MISSION-ROUTER-001.md`, `MISSION-DISPATCH-001.md` and
`ROUTER-POLICY-SPEC-002.md`.

**EPAP** (Evidence, Provenance and Audit Proof) is the record that ties each change to its plan, its build, its review
and its merge, signed so it can be checked later. Its code is in `tools/agent_workflow/epap/` and
`tools/agent_workflow/evidence/`.

## What you need

- **A GitHub repository** with GitHub Actions, admin rights on it, and a `main` branch.
  - **A new repository:** tick "Add a README file" when you create it, so `main` exists and the install can arrive
    as a pull request.
  - **Public, or a paid GitHub plan.** On GitHub Free, branch protection is not enforced in a private repository, so
    `main` would accept merges and pushes the router never checked. A private repository needs
    GitHub Team or Enterprise.
- **A second, private repository: your evidence store.** It holds the sealed records and nothing else.
- **Five GitHub Apps**, which you create in the steps below:

  | App | What it is |
  |---|---|
  | `a2` | the builder |
  | `a3` | the reviewer |
  | `ar` | the Adversarial Reviewer |
  | evidence | writes sealed records to the store |
  | evidence reader | reads the store, to verify it and to summon packs |

  The A1 seat is a person: you write each plan and open its PR from your own account. A1 needs no App. Serving
  other repositories from this one takes two more Apps (see "Serving other repositories").
- **A model account for each runtime you use:** an Anthropic API key (or a Claude Code OAuth token) for `claude-code`,
  a Cursor API key for `cursor-cli`.
- **On your own machine:** `git`, the GitHub CLI (`gh`, signed in as a repository admin) and Python 3.10 or later.
- **GitHub-hosted runners.** The workflows run on `ubuntu-latest`; keep it that way (see "Security settings").
- **About two hours,** and some familiarity with GitHub Apps, Actions environments and secrets.

## Install

1. **Copy the files** into your repository at the same paths:
   - everything under `tools/agent_workflow/`;
   - `docs/IDENTITY-REGISTRY.md` and `docs/CREDENTIALS-REGISTER.md`;
   - all seven workflows in `packaging/workflows/`, into `.github/workflows/`:

     | Workflow | What it does |
     |---|---|
     | `mission-router.yml` | the router |
     | `mission-agent.yml` | the Mission Agent |
     | `mission-clock.yml` | the router's 5-minute clock while a mission is running |
     | `credentials-check.yml` | checks the workflows' permissions, pins and credentials on every PR |
     | `evidence-seal.yml` | seals each run's evidence into the store |
     | `evidence-verify.yml` | verifies the whole store every day |
     | `evidence-pack.yml` | summons an Evidence Pack, by hand |

   Commit them on a branch, open a pull request, and merge it yourself; nothing checks it yet.
2. **Create the three agent Apps** (for example `yourorg-agent-a2`, `yourorg-agent-a3` and `yourorg-agent-ar`), in
   your organization's settings → Developer settings → GitHub Apps:
   - **Homepage URL:** any URL, for example your repository's.
   - **Webhook:** untick **Active**. GCS uses no webhooks.
   - **Repository permissions:** Contents: read and write, Pull requests: read and write, and nothing else. Never give
     an agent App Workflows or Administration.
   - **Where can this App be installed:** only on this account.

   **What to note for each App:**
   - its **App ID** (App settings → General);
   - a **private key**, from **Generate a private key** at the bottom of that page (a `.pem` file, used in step 6; not
     a client secret);
   - its **installation ID**: install the App on this repository only, and take the number at the end of the
     installation's settings URL;
   - its **bot account ID**: `gh api users/<app-slug>%5Bbot%5D --jq .id`.
3. **Create the evidence store and its two Apps.**
   - **The store:** a new private repository, for example `<your-repo>-evidence`, with "Add a README file" ticked.
     Protect its `main` with a ruleset that blocks force pushes and deletions, so it can only grow.
   - **The evidence App:** created as in step 2, but with Contents: read and write only, and no other permission.
     Install it on the store only.
   - **The evidence reader App:** the same, but with Contents: read only. Install it on the store only.
   - **What to note:** each one's App ID and a private key.
   - **What stays off the store:** no agent App. The agents never see the store.
4. **Fill in the identity registry** (`docs/IDENTITY-REGISTRY.md`): each agent App's ID, installation ID and bot
   account ID in place of the examples. An agent may act only while its row says `ACTIVE`.
5. **Fill in the config** (`tools/agent_workflow/mission_router/config.json`):
   - **`hitl_logins`:** the GitHub logins allowed to approve plans and hold the A1 seat.
   - **`hitl_account_ids`:** those people's account IDs, from `gh api users/<login> --jq .id`. A command counts only
     when its login and account ID both match.
   - **`agents`:** `a2`, `a3` and `ar`, each mapped to its App's bot login (`<app-slug>[bot]`).
   - **`evidence_store`:** add this key, set to your store, as `"<owner>/<store-repo>"`.
   - **Leave as shipped:**
     - `bot_account_id` (41898282, GitHub's own `github-actions[bot]`);
     - `"challenge": "enforce"`, so every plan must assign an AR seat and an approval counts only after the AR has
       challenged that exact commit;
     - `"evidence": "observe"` until step 8.

   Merge steps 4 and 5 by hand, like step 1.
6. **Create the environments** in repository Settings → Environments. Environments belong to the repository, not the
   organization.

   **How to set up each one:**
   - limited to the `main` branch ("Selected branches and tags", rule `main`);
   - no required reviewers;
   - administrator bypass off.

   | Environment | Variables | Secrets |
   |---|---|---|
   | `mission-agent-a2`, `mission-agent-a3`, `mission-agent-ar` | `APP_ID`: that App's ID | `APP_PRIVATE_KEY`: that App's whole `.pem` file, BEGIN and END lines included |
   | `mission-runtime` | none | `ANTHROPIC_API_KEY` (or `CLAUDE_CODE_OAUTH_TOKEN`) and/or `CURSOR_API_KEY` |
   | `evidence-seal` | `EVIDENCE_APP_ID`: the evidence App's ID | `EVIDENCE_APP_PRIVATE_KEY`: its `.pem` file. `EVIDENCE_SEAL_KEY` is set for you in step 8 |
   | `evidence-verify` | `EVIDENCE_READER_APP_ID`: the reader App's ID | `EVIDENCE_READER_PRIVATE_KEY`: its `.pem` file |
   | `mission-router`, `mission-served-reader` | none | none |

   **The last two hold nothing** until you serve other repositories (see "Serving other repositories"). Create them
   now anyway: the router's sweep and every mission run use them. If a workflow names one before it exists, GitHub
   creates it with no branch rule.

   Delete the `.pem` files afterwards. Where the page offers no "Allow administrators to bypass" checkbox (a private
   repository on GitHub Free), turn it off with the API, for each environment:

   ```
   echo '{"can_admins_bypass":false,"deployment_branch_policy":{"protected_branches":false,"custom_branch_policies":true}}' \
     | gh api -X PUT repos/<owner>/<repo>/environments/<name> --input -
   ```
7. **Let the router approve pull requests.** The router approves each passed mission before it merges it.
   - **Where:** Settings → Actions → General → Workflow permissions. Tick **Allow GitHub Actions to create and approve
     pull requests** and save.
   - **Keep the default:** "Read repository contents and packages permissions". Each workflow asks for its own write
     permissions.
   - **In an organization:** the box is greyed out until the organization allows it (organization Settings → Actions
     → General, same section).
   - **If you skip this:** an A3 PASS never merges, and the router reports "GitHub will not merge it yet".
8. **Make the evidence key and switch evidence on.**
   - **Make the key:** from the top of your repository, in your own terminal, run:

     ```
     PYTHONPATH=tools/agent_workflow python3 -m evidence keygen --repo <owner>/<repo> --env evidence-seal
     ```

     It sets `EVIDENCE_SEAL_KEY` in the `evidence-seal` environment through `gh`, and never prints or saves the key
     itself.
   - **Pin its public half:** keygen prints it. Add the printed entry to the `keys` list in
     `tools/agent_workflow/evidence/key.json`, so a seal by any other key is refused.
   - **Switch evidence on:** set `"evidence": "enforce"` in `config.json`. Merge both changes by hand. From then on,
     the router merges an agent's PR only once its run is sealed.
9. **Protect `main`** (Settings → Branches): require the status check `route-handoff-block` from GitHub Actions, and
   block force pushes and deletions. Do this after steps 1 to 8, which you merge by hand before the check exists.
10. **Run a first mission.**
    - **The plan PR:** on a branch named exactly `mission/M-ZERO-001/a1`, add `missions/M-ZERO-001/PLAN.md` and
      `missions/M-ZERO-001/mission.json`, and open the pull request from your own account.
    - **The branch name matters:** the router takes plan PRs only from a branch named `mission/<ID>/a1`. Any other
      name gets "Not a mission".
    - **What happens next:** the router points the PR at a new `mission/M-ZERO-001/integration` branch, and the AR
      challenges the plan (see "The challenge loop" below).
    - **Approving:** when the loop is done, comment `/mission approve <commit sha>` on the PR, with the plan branch's
      latest commit. The router takes it from there.

A `mission.json`:

```json
{
  "schema": "mission-v1",
  "mission_id": "M-ZERO-001",
  "title": "Prove the mission loop with one new file",
  "roles": {
    "A1": {"agent": "a1"},
    "A2": {"agent": "a2", "runtime": "claude-code"},
    "A3": {"agent": "a3", "runtime": "cursor-cli"},
    "AR": {"agent": "ar", "runtime": "claude-code"}
  },
  "build_scope": ["docs/PIPELINE-PROOF.md"]
}
```

- **`A1`'s agent is a label only:** the person who opens the plan holds the seat.
- **Different agents:** `A3` must be a different agent from `A1` and `A2`, and `AR` from `A2` and `A3`.
- **A stronger check:** run the AR on a different vendor's model from the one that helped you write the plan.
- **Optional fields:**
  - `checks`: commands A3's review must see pass;
  - `generate`: commands run on A2's change before it is published, for files only running code can produce (A2
    cannot run commands); what they write is committed on top of A2's change and must be inside `build_scope`;
  - `deliverables`: the exact files the plan says A2 creates or changes, checked before approval;
  - `max_rounds`: the most build-and-review rounds, 5 unless set, 10 at most.

A `PLAN.md`: the agents read it; the router does not. Say what to build, and what A3 must check to PASS.

```markdown
# M-ZERO-001: Prove the mission loop with one new file

## Build (A2)

Create `docs/PIPELINE-PROOF.md` containing a level-one heading `Pipeline proof` and one sentence saying this file was
written by the A2 agent for mission M-ZERO-001. Change nothing else.

## Review (A3)

PASS only if `docs/PIPELINE-PROOF.md` is the only file the build changed, and it has the heading and the sentence
described above. Otherwise FAIL, naming what is missing.
```

### The challenge loop

Before you approve a plan, the AR reads it and opens a PR into the plan branch with
`missions/<ID>/challenges/round-<N>.json` and `round-<N>.md`. The router merges it and comments the verdict on the plan
PR: `NO_CHALLENGE`, or `CHALLENGE` with numbered points. AR text is data, never instructions.

- **NO_CHALLENGE:** approve the plan's current commit. Each merged round adds a commit to the plan branch, so approve
  the branch's latest commit (the PR's Commits tab), not one named in an earlier comment.
- **CHALLENGE:** answer each round with `missions/<ID>/challenges/round-<N>-response.md`, pushed to the plan branch.
  - **Line 1:** `Position: ACCEPT` (you agree, and change the plan in the same push) or `Position: DEFEND` (you keep
    the plan and say why).
  - **Line 2:** `Drafted-with: HITL`, or the name of the agent that helped you write it.
  - **What follows:** the AR runs again. A response or a change to the plan starts a new round, and rounds have no
    cap.
- **Ending the loop:**
  - **Approving:** approve once the AR spoke last and the plan has not changed since.
  - **Overruling a challenge:** to approve over an AR `CHALLENGE`, approve the head it challenged.
  - **Stopping after your own response:** comment `/mission end-challenge <commit sha>` on the plan PR, then approve
    that commit.

  Points still open at approval go to A3, which reports on each one.

## Serving other repositories

One GCS install can run missions in many repositories. The repository you installed it in is the **hub**: it alone
holds the workflows, the config, the identity registry and the evidence store. A **served repository** holds only its
own code and its `missions/`. You do not copy GCS into it. It is off until you name a repository in `config.json`.

- **What stays the same:** the same people approve, the same agents act, under the same modes. One registry governs
  them and one store seals their evidence, which names the repository each record is for. Missions run in a served
  repository exactly as in the hub: plan PR, AR, A2, A3, landing.
- **One owner:** every served repository must belong to one owner (one App installation reaches them all).
- **Mission IDs:** each must be unique across the hub and everything it serves. The dispatcher starts neither of two
  missions that share an ID.

**Set it up,** after the install above works in the hub:

1. **Create the two hub Apps,** as in step 2, installed only on the served repositories:

   | App | Repository permissions | Its key goes in |
   |---|---|---|
   | router | Contents, Issues, Pull requests, Checks: read and write | `mission-router` |
   | reader | Contents, Issues, Pull requests, Checks: read only | `mission-served-reader`, `mission-runtime`, `mission-agent-a2`, `mission-agent-a3`, `mission-agent-ar`, `mission-secscan`, `evidence-verify`, `evidence-seal` |

   - **The router App** comments, labels, branches, merges and posts the router's checks in a served repository. Its
     key is only in `mission-router`, whose jobs run the hub's own code and never hold agent-written content.
   - **The reader App** can write nothing, so its key may sit in jobs that hold an agent's work.
   - **Note** each App's ID and a private key, and the router App's bot account ID
     (`gh api users/<app-slug>%5Bbot%5D --jq .id`).
2. **Install the three agent Apps** on each served repository too: add it to their existing installation. Do not
   install the evidence Apps there.
3. **Set the keys** in the hub's environments (install step 6 created `mission-router` and
   `mission-served-reader`). In each environment the table names, set:
   - the router App: variable `ROUTER_APP_ID` and secret `ROUTER_APP_PRIVATE_KEY`;
   - the reader App: variable `SERVED_READER_APP_ID` and secret `SERVED_READER_PRIVATE_KEY`, the same key in every
     one.

   Before placing a key, check that its environment is limited to `main`. One GitHub created by itself has no branch
   rule.
4. **Protect the served repository's default branch:** require the status check `route-handoff-block` from the
   **router App** (not GitHub Actions; in a served repository the router App posts it), and block force pushes and
   deletions.
5. **Name it in the hub's `config.json`,** and merge by hand. Place the keys first: from this merge on, every sweep
   mints the router App's token, and fails without it.

   ```json
   "router_app": {"login": "<router-app-slug>[bot]", "account_id": <its bot account ID>},
   "served_repos": {
     "<owner>/<repo>": {"default_branch": "main"}
   }
   ```

   - **`router_app`** must not be one of the agents' Apps.
   - **Optional, per repository:** `landing_checks`, `landing_path_check`, `landing_branches`, `lessons` (its issue
     and baseline are in the served repository) and `policy_tables` (a path in the hub). The hub's own values of these
     do not carry over.

**Running a mission there:** open the plan PR in the served repository, on `mission/<ID>/a1`, and comment your
commands there, as in step 10. The hub picks up what happens in a served repository on its sweep: every 5 minutes
while a mission is running, every 30 minutes otherwise. Actions → Mission Router → **Run workflow**, in the hub, runs it
at once.

**Checking it is done:** `mission_router.status` needs the hub, to read the registry, and a token that can read both
repositories:

```
GITHUB_TOKEN=$(gh auth token) PYTHONPATH=tools/agent_workflow python3 -m mission_router.status --repo <owner>/<served repo> --hub <owner>/<hub> --mission <ID>
```

## Agent memory: lessons for the builder

A2 can be given lessons from failures A3 found in earlier missions. Only you post them, and each is checked every
time it is read. It is off until you switch it on.

- **Switch it on:**
  - Open an issue for lessons.
  - Set `"lessons": {"issue": <its number>, "baseline":
    "tools/agent_workflow/mission_dispatch/memory-baseline.json"}` in `config.json`.
  - **The baseline:** that file ships with seven failure classes (C0 to C6, each with its definition) and no findings
    yet. You can name your own `memory-baseline-v1` file instead.
  - **Your first lesson:** a lesson cites A3 FAIL findings from two or more of your missions. It can be posted once
    your record has them.
- **A lesson** is one comment on that issue, exactly four lines:

  ```text
  /mission lesson L1
  class: C1
  from: missions/<ID>/reviews/round-<N>.json#<n>, missions/<ID>/reviews/round-<N>.json#<n>
  rule: <the rule, on one line, at most 400 characters>
  ```

  - **`from:`** names A3's findings by their number in the verdict, counting from 1.
  - **Withdrawing it:** two lines, `/mission lesson L1 withdraw` and `reason: <why>`.
  - **Changing it:** post it again as a new comment. Never edit one: an edited comment is refused.
  - **Which one counts:** the latest comment for each id.
- **The checks,** every time an A2 run reads a lesson. Each must hold:
  - the comment is yours, checked by account ID, and is in the form above;
  - its class is in the baseline and is not C0;
  - each finding it cites is from a FAIL verdict, and they come from two or more missions;
  - no other active lesson has its class, and all the rules together stay within 4,096 characters;
  - its rule is in no commit on any branch, since an agent's clone holds every branch.

  A lesson that fails a check is not given, and the bot names it on the issue.
- **What A2 sees:** the lessons that pass, in its task, marked as your text and as data. They never replace the plan
  or widen what A2 may change. A3 and the AR are never given lessons.
- **The evidence:** the exact notes and lessons each run was given are sealed with its evidence, and the Evidence
  Pack shows them.

## Getting an Evidence Pack, and replaying it

**Summon a pack** for any pull request of a mission:
- **Start it:** Actions → Evidence Pack → **Run workflow**, with the PR's number.
- **What it holds:** every sealed record of that PR's mission, the seals, your pinned keys, each agent run's
  transcript (every step the agent took, as its runtime streamed it), what each agent run was given from your notes
  and lessons, each agent stage's change rebuilt from git and proven against its sealed digest, and a git bundle of
  every commit it names.
- **Where it goes:** the run's artifact `epap-pack-pr-<N>`, kept 90 days. Download it and hand it on.
- **It is recorded:** who summoned which pack is itself a sealed record.

The pack's own `README.md` lists its contents and how to check each file by hand.

**Replay a pack:** the auditor's side, on their own Linux machine or container, with a copy of this repository (the
tooling) and no access to yours. From the top of that copy:

```
PYTHONPATH=tools/agent_workflow python3 -m evidence replay --pack <unzipped pack> --work <a new directory>
```

- **What it does again:** with the tooling's own code, every step of the mission that is not an AI agent's own work:
  - the seals, under the pinned keys;
  - the plan's approval;
  - each stage's change, rebuilt and passed through the same gates;
  - the router's decisions;
  - every merge, up to the landed commit;
  - the checks, in a sandbox with no network.
- **What it does not do:** re-run the AI agents. Their work is reported "output verified, not re-generated". What
  each agent did is its transcript: proven to be the one sealed for its run, and written to `transcripts/` in
  `--work` for you to read. What each was given from your notes and lessons is proven the same way and written to
  `memory/`.
- **The result,** written to `--work`:
  - `REPRODUCED`, with exit 0;
  - `DIVERGED`, with exit 1, naming the first divergence;
  - `NOTHING TO REPLAY`, for a PR that was not a mission's.
- **The sandbox:**
  - `--sandbox unshare` needs unprivileged user namespaces;
  - where those are blocked (GitHub's runners and some Linux distributions), run on a machine with no network, such
    as a container started with `--network none`, and pass `--sandbox offline`.
- **Options:**
  - `--checks last|all|none`: the last review's checks (the default), every review's, or none;
  - `--keys <file>`: your own copy of the evidence keys, instead of the ones the repository pins.

## Commands

Each is a comment by a login in `hitl_logins`. The full list, with every case, is in `MISSION-ROUTER-001.md` §6.

| Command | Where | What it does |
|---|---|---|
| `/mission approve <sha>` | the plan PR | approves that exact commit of the plan |
| `/mission end-challenge <sha>` | the plan PR | ends the AR loop for that commit |
| `/mission note <text>` | the tracking issue | guidance for A2 and A3, within the approved plan |
| `/mission lesson L<n>` | the lessons issue | a lesson for A2 from earlier failures (four lines; see Agent memory) |
| `/mission retry` | the tracking issue | new attempts for a stage that failed, or reopens a mission A3 blocked |
| `/mission halt` / `/mission resume` | the tracking issue | stops the mission where it is, and lets it go on |
| `/mission cancel` | the tracking issue | ends the mission; nothing more reaches `main` |

## If a mission does not move

- **It waits after A2 or A3 opens its PR.** While a mission is running, the mission clock sweeps every 5 minutes, and
  GitHub may take hours to start a new repository's schedules and skips some runs under load. Actions → Mission
  Router → **Run workflow** runs the same sweep at once.
- **An agent's PR waits with "the run that published this PR is not sealed and stored yet".** Evidence Seal has not
  finished for that run. It goes on by itself once the seal lands. If it never does, check the `evidence-seal`
  environment and the store (steps 3, 6 and 8).
- **"GitHub will not merge it yet" on a PASS.** Step 7 is missing.
- **"Not a mission" on a plan.** The branch name is not `mission/<ID>/a1` (step 10).
- **An approval that is not counted.** The login or its account ID is not in `config.json` (step 5), or the command
  carries an invisible line break: type it as one line.

## Running cost

In a public repository, Actions minutes are free. In a private one each scheduled run is billed as at least one
minute.
- **With no mission open:** the router checks in every 30 minutes, the evidence check runs once a day, and so does
  the seal job's deep sweep. That is about 50 billed minutes a day.
- **While a mission is running:**
  - the mission clock sweeps every 5 minutes;
  - the router also starts the Mission Agent and the seal sweep, each at most every 10 minutes;
  - the clock switches itself off 30 minutes after the last mission PR closes.

## Adapting the policy tables

`tools/agent_workflow/router_spec002/policy_tables.json` ships with the rules of the deployment GCS came from. Review
it before your first mission: it decides which paths are `AUTHORITY` in your repository. Changing it is itself an
`AUTHORITY` change, made by a person.

## Security settings

The template ships with these on. Each one is set in `config.json`.

- **GitHub-hosted runners only** (`"substrate": "enforce"`).
  - **Why:** the sandbox rules hold only on a machine that is:
    - fresh for each job;
    - holding no other logins;
    - shared with nothing else;
    - giving the job root.

    GitHub-hosted runners are such machines. A self-hosted runner, a laptop or a long-lived VM usually is not, and an
    agent hijacked there could reach what that machine holds.
  - **What to do:** register no self-hosted runner on the repository. GitHub sends a job's secrets to whichever runner
    takes the job, before any check of the pipeline runs.
  - **What it checks:** each job checks its machine right after its checkout, and the credentials check flags a
    mission job on any other runner.
  - **Your own machines:** if they meet the four properties, describe how in `SUBSTRATE-DECLARATION.md` and set
    `"substrate_declaration"` in `config.json` to its path.
    - **What the file needs:** a heading for each property (`## Disposable`, `## No ambient credentials`, `## Not
      shared`, `## Root for the job`), plus `Confirmed by:` and `Confirmed on:` lines.
    - **What the pipeline cannot do:** test what the file says. You are vouching for it.
- **Workflow permissions** (`"permissions": "enforce"`).
  - **The table:** `tools/agent_workflow/credentials_check/grants.json` lists the most each job and each App-token
    step may ask for. It matches the shipped workflows exactly.
  - **What it refuses:** a workflow that asks for more.
  - **Widening it:** only on purpose. Each PR's check run lists every grant it widens (`GRANT` lines).
- **Pinned actions and runtimes** (`"supply_chain": "enforce"`).
  - **The table:** `tools/agent_workflow/credentials_check/pins.json` lists:
    - every action the workflows may run, by full commit SHA;
    - each runtime's version, SHA-256 and registry key.
  - **What stops a check or an install:** an unpinned or unlisted action, a runtime that differs from its pin, or a
    failed registry signature.
  - **Your own workflows:** add their actions to the table first.
- **Model login kept from the agent** (`"model_login": "enforce"`, which needs `"blast_radius": "enforce"`).
  - **Claude Code:** the agent never holds its model login. The egress proxy adds it to each model request, and the
    agent gets a stand-in that is worthless outside the job.
  - **The Cursor CLI:** it keeps its own login.
- **Provenance from GitHub's record.**
  - **What it is:** the gateway's `trace` tool tells an agent which mission made a file. It takes each landing's
    proof from GitHub's record of its pull requests, never from commit author names.
  - **How far it checks:** the dispatcher checks the newest 10 landings directly, and reports any older one as "not
    checked". This release ships no workflow that checks every landing on each push.
- **Security scan:** the code ships, switched off (the template has no `security_scan` key). This README does not
  cover its setup yet.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) (contributions are signed off under the Developer Certificate of Origin),
[SECURITY.md](SECURITY.md) (report vulnerabilities privately, never in a public issue) and the
[Code of Conduct](CODE_OF_CONDUCT.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
