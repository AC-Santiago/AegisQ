---
name: unsafe-checker
description: "Defensive AegisQ review of unsafe Rust, raw pointers, ownership, ABI, FFI, initialization, aliasing, unwind safety and Python boundaries."
globs: ["**/*.rs"]
allowed-tools: [Read, Grep, Glob]
---

# AegisQ unsafe checker

Original, locally maintained AegisQ guidance for defensive review, not exploitation.
Prefer safe APIs; unsafe requires a concrete necessity and a bounded proof, not
merely a speed claim or a way around the borrow checker. Read the repository's
AGENTS.md and the affected API contracts first. Review only; do not modify files.
For performance claims, require a measured safe baseline and a reproducible
improvement on the same workload before considering unsafe code.

## Proof obligations

For every unsafe operation, identify its caller obligations and justify them in a
nearby `SAFETY` comment. Public unsafe APIs need a `# Safety` section. Safe wrappers
must enforce all obligations for every safe caller; comments alone are not checks.

- **Ownership and allocation:** track the owner, allocation extent, allocator,
  transfer and matching release operation. Borrowed or foreign storage must not
  become an owning `Box`, `Vec` or `String` without satisfying that constructor's
  full contract. Preserve lifetimes, capacity and exactly-once destruction across
  errors, callbacks and partial construction; audit raw handles the same way.
  Encode logical borrows or ownership in raw-pointer wrapper types (for example,
  with `PhantomData`). Check variance and drop checking; reject any safe API
  that lets a wrapper outlive its referent.
- **Pointers and aliasing:** establish provenance, bounds, alignment, access rights
  and lifetime for each access and pointer arithmetic operation. Non-nullness,
  `NonNull`, casts or equal sizes do not prove validity. Respect shared-reference
  immutability and exclusive mutable access, including reentrant callbacks;
  `UnsafeCell` does not excuse data races. Do not manufacture mutable references
  from shared ones. Follow each pointer API's requirements even for zero lengths.
- **Initialization and layout:** read only initialized values with valid bit
  patterns; prove initialization before `MaybeUninit::assume_init` and clean up
  only initialized elements. Zero bytes are not valid for every type. Check ABI,
  representation, sizes, offsets and alignment on supported targets; `repr(C)`
  alone does not make nested types FFI-safe. Never form unaligned references to
  packed fields. Validate foreign enum, bool, length and string representations
  before constructing Rust values. Unions and `transmute` need explicit validity
  and lifetime proofs, not just a size check.
- **Threads and unwind:** justify every manual `Send`/`Sync` implementation using
  synchronization, ownership and lifetime invariants. Review success, early-return,
  panic, cancellation and callback paths for leaks, double frees and observable
  broken state. Match the actual ABI's unwind contract; do not allow unwinding
  through a boundary that forbids it. `catch_unwind` is not a general foreign-
  exception handler and cannot recover from aborts. Use established error mapping
  and RAII; no production `unwrap`/`expect` or debug-only safety checks.

## AegisQ boundary checks

- Keep the Rust core `no_std` + `alloc`, independent of Python. Keep cryptographic
  logic in the core and conversion/error handling in the PyO3 bridge.
- Verify foreign signatures, calling conventions, string termination, ownership
  and callback lifetime/deregistration. Do not pass Rust-owned layouts or trait
  objects as a C ABI. Check whether ordinary C calls share static or global state,
  including returned buffers. Prefer a reentrant API or synchronize all access,
  including use of borrowed results, across threads and callers.
- For Python, follow the pinned PyO3 version's attachment/GIL and borrowing rules.
  Detach costly work with the existing `py.detach()` convention only when captured
  data and operations are valid while detached. Do not use Python APIs or GIL-bound
  objects there. Prove borrowed input remains alive and cannot be concurrently
  mutated; the GIL is not a universal lock for Rust or foreign memory. Preserve
  `PyResult` and `core_error_to_pyerr` behavior. Do not infer free-threaded support.
- Zeroize new sensitive buffers on normal and error exits using established
  mechanisms; account for copies, ownership transfers and partial initialization.
  Do not log secrets or promise complete erasure of Rust/Python copies. Preserve
  constant-time operations, RNG failure propagation and authenticated decryption.

## Risk gates and evidence

Stop and report the exact location and missing invariant when soundness cannot be
proved; do not paper over it with a cast, lint suppression or unchecked assertion.
Escalate ABI/layout changes, raw ownership transfers, manual auto traits, unwind
policy and Python lifetime/thread assumptions for independent review before use.
Changes to cryptographic parameters, wire formats, dependencies, error contracts
or architecture require explicit approval, not an incidental unsafe cleanup.

Report findings as location, violated obligation, affected boundary, minimal safe
remedy and evidence. Propose focused deterministic regression tests for boundary
and error paths, plus Miri or sanitizers where supported and authorized. Tests and
Clippy supplement the proof; neither passing tests nor this checklist establishes
soundness or certification. Record unrun checks and unsupported targets honestly.
No exploit payloads, offensive procedures or access to unrelated process memory.

## Official foundations and provenance

- [Rust Reference: undefined behavior](https://doc.rust-lang.org/reference/behavior-considered-undefined.html)
- [Rust Reference: type layout](https://doc.rust-lang.org/reference/type-layout.html)
- [Standard library: std::ptr safety](https://doc.rust-lang.org/std/ptr/index.html#safety)
- [Rustonomicon: PhantomData](https://doc.rust-lang.org/nomicon/phantom-data.html)
- [Rustonomicon: FFI](https://doc.rust-lang.org/nomicon/ffi.html)
- [Rustonomicon: exception safety](https://doc.rust-lang.org/nomicon/exception-safety.html)

These official Rust documents are technical references, not a claim that Rust's
aliasing model is fully settled. Consult contracts for the actual toolchain/API.
This text is original AegisQ local authorship; the links credit its foundations,
not copied prose. It replaces the former `zhanghandong/rust-skills` entry without
asserting a license for that historical material or relicensing it.
