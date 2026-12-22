# Contributing

- Every claim about hardware, drivers or firmware needs evidence: a source
  path at a named revision, a command and its output, or a capture. State the
  evidence level (see `research/capability-matrix.md`).
- A successful syscall or driver return code is not proof that a frame was
  transmitted. Over-the-air claims need an independent receiver.
- Keep simulated, local and physical results separate.
- Do not commit proprietary binaries, firmware, raw captures, or logs that
  contain device identifiers, MAC addresses or network names.
- Do not copy code from GPL-licensed references into this MIT workspace.
- Before sending a change, run the checks listed in the README.
