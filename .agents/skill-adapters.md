# Optional skill discovery views

`.agents/skills/<id>/SKILL.md` and its attachments remain the only editable
skill source. This helper is separate from the reviewed [MCP bootstrap](toolchain.md)
and does not change it, its receipt, configuration, permissions, or consent.
Python 3.11+ standard library only; no installation, network, HOME reads/writes,
client launch, credentials, or global configuration.

## Native versus pending

| Client | Route and evidence boundary |
| --- | --- |
| Codex | Keep native `.agents/skills`; no adapter generated. Live conformance is not established by this helper. |
| Gentle-shell / Pi | Default to native discovery/configuration; no redundant `.pi/skills` view. Wrapper/native differences and live invocation remain client-specific checks. |
| OpenCode | Prefer native discovery. `skills.paths` configuration is **pending**, not emitted: the exact installed schema has not been verified in this unit. Finding an installed executable is not schema validation. Do not add that property based on online/latest docs alone. |
| Claude Code | Opt-in project-local `.claude/skills/<id>/SKILL.md` pointer views address the synthetic discovery gap recorded in [toolchain.md](toolchain.md). The prior synthetic pointer increased discovery count; this unit tests generation, not live loading or invocation. |

OpenCode follow-up: first establish the installed version and validate a synthetic
project configuration containing `skills.paths` against that exact installation's
schema. Only if recognized, demonstrate a native path to `.agents/skills` in the
synthetic fixture, including relative attachment discovery. No OpenCode setting is
written or claimed supported here. Do not modify bootstrap-owned `opencode.json`:
its ownership/drift contract is independent and requires a separately scoped change.

Claude pointers contain only `name`, `description`, a generated marker, and
instructions to read the canonical skill and resolve attachments from its canonical
directory. They never copy skill bodies or attachments. Metadata comes from the
validated canonical frontmatter. There is no symlink dependency or symlink mode;
regular pointer files are the Windows-compatible fallback by design. Canonical
body updates are immediately available at the pointer target; metadata updates
require reconciling the old view first, not overwriting drift.

## Explicit opt-in

From the checkout root on Linux:

```sh
python3 -B .agents/tools/skill_adapters.py                  # native default; no writes
python3 -B .agents/tools/skill_adapters.py --claude         # preview only
python3 -B .agents/tools/skill_adapters.py apply --claude   # explicit local opt-in
python3 -B .agents/tools/skill_adapters.py check --claude   # read-only byte/hash check
python3 -B .agents/tests/test_skill_adapters.py             # disposable synthetic projects
```

On Windows, substitute `py -3 -B` for `python3 -B`, for example:

```powershell
py -3 -B .agents/tools/skill_adapters.py --claude
py -3 -B .agents/tools/skill_adapters.py apply --claude
py -3 -B .agents/tools/skill_adapters.py check --claude
py -3 -B .agents/tests/test_skill_adapters.py
```

No Developer Mode, administrator rights, or `core.symlinks` change is needed.
Windows execution remains **NOT RUN**; passing Linux tests is not Windows evidence.
The helper targets its own checkout, not the current directory or a global profile.
This implementation unit applied views only in temporary synthetic fixtures, never
the production checkout.

Preview lists `CREATE` or `OK` paths. `check` reports `MISSING` (exit 1) or exact
pointer-byte SHA-256 hashes (`OK`, exit 0). These hashes verify deterministic view
parity, **not** copied body parity or model behavior. Exit 2 means refusal or a
filesystem error. Native default prints `NATIVE: no adapters requested` and does
nothing, even with `apply`. Repeated explicit apply leaves matching files untouched.

All sources and destinations are preflighted before any publication. Existing
nonmatching bytes, extra entries in the reserved `.claude/skills` view, invalid
canonical frontmatter/IDs, hardlinked files, symlinks and reparse points refuse
without overwriting or merging. Existing byte-identical pointers can be checked
without being adopted for deletion; there is no ownership receipt or automatic
rollback. Each new pointer is written and fsynced in a private temporary directory
under `.agents`, then published as complete bytes using an exclusive hard link.
Publication never replaces an occupied destination. Cleanup targets only the staged
pointer and its empty directory, never unrelated entries or a whole tree.
Visible pointers are never deleted
or rolled back. A failed apply can leave empty directories and earlier complete
pointers: rerun preview/check and apply to create only the missing pointers. A
partial staged write is never exposed as a pointer. Matching pre-existing pointers
remain untouched; concurrent destination creation fails without replacement, and
concurrent edits are preserved and reported as drift on the next preflight.

This requires hard-link support and staging/destination on the same filesystem;
unsupported publication fails closed (exit 2), without a direct-write fallback.
There is no multi-file atomic transaction or crash-durability guarantee. An abrupt
process termination can leave private staging behind, including a second link to
a published pointer; the existing single-link check then refuses that pointer.
Inspect and reconcile only that operation's staging before retrying; the helper
does not automatically adopt or delete such remnants. Do not run concurrently
with another writer; link checks are not a security boundary against a malicious
local process or ancestor-directory replacement.

Rollback is manual: after a successful check and review of the previewed paths,
remove only the generated pointer files you actually created, then only their empty
created directories. Preserve pre-existing directories and all other files. The
helper never deletes published pointers or unrelated files on your behalf.
Do not hand-edit a view to maintain a second skill body.

## Remaining client checks

Before opting in, inspect native client discovery/precedence and known project
commands/plugins for duplicate IDs. HOME/profile/plugin collisions are **not**
inspected by this helper; report that limitation rather than accessing credentials
or changing profiles. A `.claude/skills` view can itself be discovered by another
client: keep it opt-in in a dedicated checkout, and do not enable it where native
canonical discovery already suffices. The helper detects local reserved-view
collisions, not every client-wide namespace collision.

Live Claude canonical-body loading, relative attachment loading, root/subdirectory
behavior, command/plugin precedence, approvals and Windows behavior remain pending.
No new live Context7 invocation or four-client parity is claimed. Continue to obey
project trust, MCP consent and public-documentation-only rules in [toolchain.md](toolchain.md).
