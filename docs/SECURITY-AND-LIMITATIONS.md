# Security Boundary & Known Limitations

Version covered: `0.4.0-rc.3.1` (inherits the full limitation set recorded at
`0.4.0-rc.1` / `rc.2` / `rc.3`; nothing below was closed by later releases
without new measured evidence).
On-disk format: `v4` · Channel: `PERSONAL_USE` · Signing: `NOT_SIGNED`

ARK-PS is a **personal engineering project**, not a certified product. This file
is deliberately blunt: it lists what the software does not do. A limitation is
marked:

- **OPEN** — unchanged.
- **REDUCED** — narrowed, still present.
- **DEFERRED** — designed but not integrated.
- **CLOSED** — risk substantively eliminated by measurement.

---

## 1. Cryptography and privacy

1. **No third-party cryptographic audit.** `THIRD_PARTY_CRYPTO_AUDIT = PENDING`.
   No audit firm was contacted, no source was submitted, no audit was purchased.
   The design uses reviewed primitives (Argon2id, XChaCha20-Poly1305, HKDF, zstd)
   and does not invent algorithms, but "uses standard primitives" is not
   "audited". **OPEN**
2. **Whole-archive rollback is undetectable.** A legitimately older `.arkps`
   file still opens and looks valid. There is no external anchor, monotonic
   counter or witness that would reveal "this archive was replaced by a previous
   version". `ROLLBACK_ANCHOR = DEFERRED`. **OPEN — KNOWN_LIMITATION**
3. **Old copies are not invalidated by a password change or DEK rotation.**
   Rotation protects newly written archives; it cannot revoke a copy that has
   already leaked. The GUI states this explicitly. **OPEN (by design)**
4. **Metadata still leaks.** Total size, size growth, record count, commit count,
   KDF parameters and the KDF salt remain visible in plaintext. Only the logical
   header (names, directory structure, id-to-offset mapping) is encrypted.
   **OPEN**
5. **KDF resource-exhaustion is mitigated, not eliminated.** There is a
   single-flight Argon2 gate plus a `96 GiB * pass` per-process budget over a
   rolling 60-second window, and the largest slot is `1 GiB * 16` passes. A
   single authorised attempt can still block an unlock for seconds, and two
   separate processes can each spend the budget — the budget is per process, not
   per machine. **REDUCED**
6. **Extraction-path TOCTOU residual.** Junction, hard-link and same-name
   collision cases pass, but the reparse-point check and the link creation are
   not one atomic handle operation.
   `PATH_RACE_VALIDATION = TOCTOU_RESIDUAL`,
   `PATH_RACE_RESIDUAL = KNOWN_LIMITATION`. **REDUCED, still in the threat model**
7. **Malware on the same machine is out of scope.** Keyloggers, memory readers,
   debuggers and screen capture defeat any passphrase-based local scheme while
   the archive is unlocked. **OPEN**
8. **Memory zeroisation is not provable for every copy.** DEK plaintext and
   derived keys are wrapped in `Zeroizing` and cleared on the main path, but
   allocator-held copies and strings inside the WebView cannot be proven erased.
   **OPEN**
9. **Binaries are unsigned.** `SIGNING_STATUS = NOT_SIGNED`. No code-signing
   certificate was purchased and no signature was forged. Identity rests on
   SHA-256 plus local build evidence only. **OPEN**

## 2. Reliability and durability

10. **Physical power loss was not verified.** `PHYSICAL_POWER_LOSS =
    NOT_VERIFIED`, `VM_HARD_POWER_OFF = NOT_VERIFIED`. Only process-level `kill`
    consistency was tested; crash-consistency of the storage stack under real
    power loss is unproven. **OPEN**
11. **Flushing a parent directory is a no-op on Windows.** Calling
    `FlushFileBuffers` on a directory returns `ERROR_ACCESS_DENIED`; the code
    keeps this as an explicit no-op, so durability of a *newly created* name in
    its parent directory is not guaranteed by that step. **OPEN**
12. **Cold cache was not verified.** `COLD_CACHE_VALIDATION = NOT_VERIFIED`. No
    authorised global cache flush or isolated cold environment was available.
    Measured timings are warm-cache timings. **OPEN**
13. **"Long run" is not a 24-hour soak.** The recorded run is a shorter mixed
    workload and is not relabelled as 24 hours.
    `LONG_RUN_24H = NOT_VERIFIED`. **OPEN (partially tested)**
14. **No reproducible build.** `REPRODUCIBLE_BUILD_STATUS = NOT_VERIFIED`,
    `BIT_REPRODUCIBLE_BUILD = NOT_VERIFIED`. The MSVC/Rust build is
    host-dependent. **OPEN**

## 3. Platform and product

15. **512 MiB drag-in from Explorer is not proven.** The GUI file picker handles
    512 MiB, but a real Explorer drag was not performed.
    `DRAG_DROP_512MIB = NOT_VERIFIED`. **REDUCED (core path proven), drag claim OPEN**
16. **Real DPI switching was not tested.** WebView scaling tests were simulated;
    the session DPI was never changed. `REAL_DPI_VALIDATION = SIMULATED_ONLY`.
    **OPEN**
17. **Installation on a clean VM without WebView2 was not verified.** An offline
    runtime is shipped alongside the application, but no clean virtual machine
    was available to prove it. `OFFLINE_CLEAN_INSTALL = NOT_VERIFIED`,
    `CLEAN_VM_OFFLINE_INSTALL = NOT_VERIFIED`. **OPEN**
18. **The fully-air-gapped GUI suite was not run.** Endpoint polling showed no
    sockets from this application and static scanning found no network client,
    but the host was never actually disconnected.
    `OFFLINE_CORE_OPERATION = PARTIAL`, `OFFLINE_FULL_E2E = PARTIAL`. **REDUCED**
19. **DEK rotation is a product feature but is a whole-archive rebuild.** It
    recompresses all retained data, discards revision history, and needs roughly
    `0.95x` the archive size in temporary space. It is not an in-place re-wrap.
    **CLOSED as a product capability; the cost and history behaviour are
    documented design limits.**
20. **Older v3 archives are read-only.** `migrate` produces a new v4 file rather
    than upgrading in place. **OPEN**

## 4. Supply chain

21. **`Cargo.lock` still contains yanked crates** (`pin-project-lite 0.2.17`,
    `serde 1.0.229`, `serde_core 1.0.229`). Dependency upgrades were not
    authorised for this release. **OPEN**
22. **No automated licence/trust policy gate.** `cargo deny` / `cargo vet` are
    not installed; licence and provenance review is manual. **OPEN**
23. **Audit-tool output is not proof.** `cargo audit` / `npm audit` only compare
    against a vulnerability database. "No findings" does not mean "secure".
    **OPEN**

## 5. Additional standing limitations

24. **Rotation and compaction recompress retained data.**
    `OLD_DATA_RECOMPRESSION = 0` holds only for a plain ADD, never for a
    whole-archive rebuild.
25. **Drag-out produces plaintext temporary files**, under the per-user
    temporary directory with a process-and-time-based name, using default user
    ACLs. They are kept up to 15 minutes after a drag, and swept within 24 hours
    after a crash.
26. **There is no secure erasure.** Replacing or deleting a file does not erase
    SSD blocks, snapshots, backups, shadow copies or the filesystem journal.
    Ordinary deletion is not physical sanitisation.
27. **The KDF budget is per process**, not per machine (see item 5).
28. **Post-failure cleanup during rotation is best-effort.** A crash can leave
    `*.rotate-tmp` files. The next rotation cleans stale ones, but an archive
    that is not used for a long time may keep them.

## 6. Self-inclusion / output-inside-input behaviour (fixed, with residual)

Earlier releases failed mid-creation when the output archive was placed inside
the input directory: the scanner treated the file being written as an input,
leaving a large uncommitted fragment and holding a file lock for around five
minutes.

Current behaviour:

- When the output archive is inside the input tree, the file being written and
  the task's own temporary files are **excluded** from the scan; every other
  input file is still included.
- If the output path *is* one of the top-level inputs, the operation is refused
  **before any file is created**, with guidance to save the archive outside the
  input directory.
- After a failure or cancellation, fragments that this task produced and that are
  verified to hold no valid commit are deleted after the file identity is
  re-checked. When commit status is uncertain, the file is kept and the user is
  told to inspect it.
- Failure and cancellation now keep a persistent, visible explanation instead of
  silently returning to the start screen, and handles/locks are released so a
  retry can start immediately.
- **Still a known limitation:** the race between finishing the input scan and
  actually reading a path cannot be fully removed
  (`PATH_RACE_RESIDUAL = KNOWN_LIMITATION`).

## 7. Non-goals: claims this project does **not** make

- "Passed a third-party cryptographic audit" — **false**
- "Production ready" — `PRODUCTION_READY = NO`
- "Resists whole-archive rollback" — **false** (item 2)
- "Power-loss safe" — **unverified** (item 10)
- "Secure erasure" — **false** (item 26)
- "Resists malware that already controls this computer" — **false** (item 7)
- "Passwords are recoverable" — **false; there is no recovery backdoor**
- "Old copies become invalid after rotation" — **false** (item 3)

## 8. Consolidated status block

```
THIRD_PARTY_CRYPTO_AUDIT  = PENDING
CODE_SIGNING              = NOT_SIGNED
WHOLE_ARCHIVE_ROLLBACK    = KNOWN_LIMITATION
PATH_RACE_RESIDUAL        = KNOWN_LIMITATION
KDF_CROSS_PROCESS_RESIDUAL= KNOWN_LIMITATION
PHYSICAL_POWER_LOSS       = NOT_VERIFIED
VM_HARD_POWER_OFF         = NOT_VERIFIED
COLD_CACHE_VALIDATION     = NOT_VERIFIED
LONG_RUN_24H              = NOT_VERIFIED
REAL_DPI_VALIDATION       = SIMULATED_ONLY
DRAG_DROP_512MIB          = NOT_VERIFIED
OFFLINE_CLEAN_INSTALL     = NOT_VERIFIED
CLEAN_VM_OFFLINE_INSTALL  = NOT_VERIFIED
OFFLINE_CORE_OPERATION    = PARTIAL
OFFLINE_FULL_E2E          = PARTIAL
REPRODUCIBLE_BUILD_STATUS = NOT_VERIFIED
BIT_REPRODUCIBLE_BUILD    = NOT_VERIFIED
PRODUCTION_READY          = NO
```

## 9. Three things every user must be told

1. Dragging files out can leave **plaintext temporary files** (up to 15 minutes;
   swept within 24 hours after a crash).
2. Normal deletion is **not** SSD-level physical erasure. Data in snapshots,
   shadow copies and backups is not controlled by this tool.
3. Changing the password or rotating the DEK **cannot revoke** an archive copy
   that already left your machine.

---

## Appendix: GUI observations recorded as display defects

These are usability defects observed during acceptance testing. They do not
weaken the cryptographic guarantees, but they are honest known issues:

- **Rename dialog prefills root-level entries as `name/name`** — display layer
  only; typing the new name works.
- **The change-password dialog contains a stale sentence** claiming the GUI
  offers no DEK rotation, although the re-encrypt tool exists and works.
  Misleading copy; the function itself is correct.
- **After closing a compaction dry-run, the toolbar can stay briefly disabled**
  while the status bar still reports writable. A refresh restores it.
- **Double-click launch could not be confirmed at the screen level** under an
  isolated automation desktop. Process start and file-association resolution
  were confirmed; the "open archive and show the password field" path is
  verified through the explicit open flow, and screen-level confirmation of the
  double-click path remains a manual user acceptance item.
- **Unsigned software triggers system warnings.** SmartScreen, antivirus and any
  host protection were left enabled and nothing was bypassed; both the installer
  and executables report `NotSigned`.

