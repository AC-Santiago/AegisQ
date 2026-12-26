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
concurrent edits are preserved. Cleanup releases only the private staged name
when it still identifies the original file, regardless of changes to that file's
mtime or bytes through the published hard link. Editing and restoring the pointer
therefore leaves the visible pointer intact with a single link and permits an
idempotent retry. After cleanup, apply checks the new pointer's bytes and single-link
state before reporting success; an observed retained edit is reported as drift
(exit 2), with no deletion or restoration of the published content. A later edit
is detected at the next preflight, not prevented by this check.

A replaced staged file is preserved and reported as `temporary pointer replaced;
reconcile staging before retry` (exit 2). Failure to unlink the private name also
returns exit 2, never successful `CREATE`: a remaining shared hard link blocks
subsequent preview/check/apply under the existing single-link rule. Inspect and
reconcile that operation's staging manually; do not delete or overwrite the view.
Unrelated staged entries are preserved and need not block retry when no shared
link remains.

This requires hard-link support and staging/destination on the same filesystem;
unsupported publication fails closed (exit 2), without a direct-write fallback.
There is no multi-file atomic transaction or crash-durability guarantee. An abrupt
process termination can leave private staging behind, including a second link to
a published pointer; the existing single-link check then refuses that pointer.
Inspect and reconcile only that operation's staging before retrying; the helper
does not automatically adopt or delete such remnants. Concurrent content edits
through a newly published pointer are covered by the deterministic synthetic tests,
including edit/restore between link publication and cleanup. This is not general concurrent-writer support: do not concurrently replace
staging names or ancestor directories. Identity checks followed by unlink are not
an atomic conditional-unlink primitive and cannot defend against an adversarial
name replacement between those operations. The private staging namespace must
remain exclusive to this operation; link checks are not a security boundary against
a malicious local process. No guarantee is claimed for mutation after the final
observation, abrupt termination, or untested filesystem/platform semantics.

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
