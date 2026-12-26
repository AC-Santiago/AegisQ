---
name: rust-ffi
description: Review or change the AegisQ Rust/Python bridge when a task involves PyO3, ABI, GIL, cross-language ownership, byte buffers, or error translation.
---

# Rust FFI in AegisQ

1. Read AGENTS.md and the bridge guidance in [maintenance](../../maintenance.md).
   Load [unsafe-checker](../unsafe-checker/SKILL.md) to classify unsafe and ABI
   invariants. Prefer safe PyO3 interfaces; the project has no C ABI to extend.
2. Map each boundary crossing: owner and lifetime of byte buffers, what gets
   copied, what the GIL protects, and how errors unwind. Do not hold borrowed
   interpreter state through detached work unless the type and lifetime permit
   it. Preserve `PyResult<T>`, `py.detach()` for costly work, and the shared error
   mapping. No crypto in the bridge; no secrets in errors or diagnostics.
3. For unsafe or foreign ownership, document caller preconditions, validity,
   initialization, alignment, aliasing, lifetime, and thread-safety proofs.
   Establish who allocates and frees; do not assume vendor memory can be freed
   by Rust or that a raw pointer is safe to dereference. Require `SAFETY`
   justifications; don't add `Send`/`Sync` or panic across a boundary without
   proving the contract. Keep raw pointer operations out of safe public APIs.
4. Verify the Python-visible success/error behavior and relevant edge cases
   from the public package. Check that module names, `cdylib`, ABI and minimum
   runtime stay unchanged. An ABI pin is not proof of platform compatibility.

The retained bindgen/cbindgen appendix is historical upstream material, not
active project guidance. Do not copy native raw-pointer examples, add C ABI,
link new libraries, generate bindings or change build settings as a side effect.
