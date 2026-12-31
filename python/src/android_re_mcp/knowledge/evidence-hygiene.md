# Evidence Hygiene

The observation was right and the conclusion drawn from it was wrong. Each rule below comes from a misjudgement that happened on a real target.

---

## 1. Scan every byte before claiming an input takes part

- **Mistake**: three variants of an input all changed the output, so "all 8 bytes take part".
- **What happened**: flipping one byte at a time showed only the first 5 bytes mattered; every search built on 8 bytes ran in the wrong space.
- **Do instead**: flip each byte position (`^ 0xFF`) and compare the output, one position at a time. Do not sample: the boundary only shows up in a full scan.

## 2. Derive normalisation parameters at runtime, per process

- **Mistake**: a mask measured in one process was hard-coded into the script.
- **What happened**: three processes used three different masks, so every sample from the other two was noise.
- **Do instead**: call twice with the same input, derive the parameter from the difference, apply it, and check the result on at least 8 inputs before trusting it.

## 3. Code that exists is not code that runs

- **Mistake**: a complete arithmetic routine found by `native_disasm` was written up as "the algorithm".
- **What happened**: a hook in the same run showed the routine was hit zero times.
- **Do instead**: prove execution with a same-run control: hook an address that must be hit and the candidate together, with the same config and trigger. Control hit and candidate silent means the candidate is not part of this computation.

## 4. Count exhaustively before claiming absence

- **Mistake**: 20 sampled instructions showed no multiply mixing, so "there is none".
- **Do instead**: classify every occurrence (every `mul` in the image, every xref from `so_xrefs`, including its `page_loads`), and state the scope you counted. A sample can disprove, it cannot prove. "Not seen" is not "not there".

## 5. Addresses are module-relative until shown otherwise

- **Mistake**: a runtime address from a backtrace was looked up in the disassembly as if it were an offset.
- **What happened**: the lookup landed 4 MB away and never hit; the same mistake was made five times.
- **Do instead**: subtract the module base the process loaded it at, then map the VA to a file offset with `native_map_address` before reading or patching bytes.

## 6. Re-acquire runtime state every session

- **Mistake**: a state pointer, module base and thread id were written into the script.
- **What happened**: after the target restarted they all pointed elsewhere; the garbage read back was then misread as "the address is no longer valid".
- **Do instead**: read the base, the thread and the pointer again in every session (`Process.findModuleByName`, `Process.getCurrentThreadId`, the register at a fresh hook). Stale addresses are not evidence.

## 7. One sample is not a pattern

Rules 1 to 4 share a cause: one input, one run.
- **Do instead**: a pattern needs at least 3 different inputs, 2 repeats and 1 boundary case. Missing any of them, the claim is "to be checked" and does not go into a report.

## 8. Loss and truncation stay unknown

- **Mistake**: a capture that dropped events, a truncated buffer or a capped tool result was read as "nothing else happened".
- **Do instead**: carry the loss forward. `crypto_monitor` prints `…(N bytes)` when it cuts a buffer: give `crypto_evidence` the real length as `expected_bytes` so the check is `unavailable`, never a false mismatch. A result with `truncated: true` or a `skipped` list covers only what it shows.

## 9. Map what runs before guessing breakpoints

- **Mistake**: breakpoints were placed on addresses that "looked like" function entries, one after another, each with zero hits.
- **Do instead**: take anchors from observed evidence: tracer output, the frames of a hook that did fire, a companion debugger's call chain. Frames in a backtrace are return addresses, not function entries. A target that rewrites `sp` in its prologue breaks frame-pointer walking, so an empty or odd Frida backtrace there says nothing about the call graph.

---

## Reporting

Label every statement:

- verified: what was run, on how many inputs, how many times (for example "8 payloads × 2 calls, 8/8 equal");
- inferred: what it probably is and what would confirm it;
- disproven: what was tried and how often it failed (for example "96 combinations, 0 hits").

Never write an inference as a measurement, and never write "not measured" as "does not exist". Before a conclusion, ask: if this were wrong, what would I see, and did I test for that?
