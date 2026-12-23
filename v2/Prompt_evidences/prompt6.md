# Prompt Evidence – P06 (v2: Analysis of `v1` Test Outputs & Upgrade Plan)

- **Version:** `v2` (Pre-implementation analysis)
- **Date:** 2026-12-24
- **Tool:** Gemini
- **Attached files:** `v1/messenger.py`, `v1/test_messenger_output.txt`, `v1/test_experiments_output.txt`
- **Share link:** *(paste chat share link if available)*

## Prompt (verbatim)

> Review the attached `v1/messenger.py` along with its two test outputs (`test_messenger_output.txt` and `test_experiments_output.txt`). Do NOT write implementation code yet.
>
> Provide a concise technical analysis covering:
> 1. Summary of Results: What passed and what failed across both test suites (and note why `test_experiments.py` caught issues that `test_messenger.py` did not).
> 2. Root Cause Analysis: Explain the exact cause in `v1/messenger.py` for each failing test (`E01` and `E03`).
> 3. Action Plan: Propose a clear, step-by-step plan to fix these issues in separate incremental versions (`v2` for atomic state rollback / header validation, and `v3` for Section 2.6 out-of-order skipped message keys with bounded storage).

## AI Response (verbatim)

> **1. Summary of Results**
> - `test_messenger.py` (18/18 passed): All 16 required tests and both extra-credit tests (`test_17`, `test_18`) passed.
> - `test_experiments.py` (2/4 passed, 2/4 errored):
>   - Passed: `E02` (replay attack rejection) and `E04` (bounded $O(1)$ storage over 300 messages).
>   - Failed (`ValueError: MAC check failed`): `E01` (header tampering & session survival) and `E03` (out-of-order delivery across a DH ratchet turn).
>
> Why `test_experiments.py` caught gaps that `test_messenger.py` missed:
> - `test_messenger.py` never checks whether a session can still decrypt subsequent valid messages after a tampered packet is rejected.
> - Its extra-credit tests do not actually deliver messages out of order: `test_17` sends 1, 2, 3 and delivers 1, 2, 3 in order, while `test_18` delivers `ct2` before `ct3` (so `ct2` still arrives on the active receiving chain before the DH ratchet triggers).
>
> **2. Root Cause Analysis**
> - `E01` (Session desync after header tampering): In `v1/messenger.py`, `receive_message` mutates `self.conns[name]` in-place—advancing `conn["CKr"]` (and rotating `DHr`, `DHs`, `rk`, `CKs` on a ratchet step)—before calling `decrypt_with_gcm`. When the tampered copy of `msg2` fails AES-GCM authentication, `CKr` has already stepped past `msg2`'s key. When the genuine `(header2, ciphertext2)` is delivered next, Bob derives the wrong `mk` and raises `ValueError: MAC check failed`.
> - `E03` (Out-of-order delivery across a DH ratchet): `v1/messenger.py` does not track message counters (`Ns`, `Nr`, `PN`) or store skipped message keys (`MKSKIPPED`). When `ct3` (sent after Bob's reply) arrives before `ct1` and `ct2`, Bob immediately ratchets to Alice's new `dh_pub` and discards the old `CKr`. When `ct1` later arrives with Alice's old `dh_pub`, `header["dh_pub"] != conn["DHr"]` triggers a bogus DH ratchet step with mismatched keys, failing with `ValueError: MAC check failed`.
>
> **3. Action Plan**
> - **`v2` — Atomic State Rollback & Header Validation (fixes `E01`):**
>   1. Validate that required header fields (`dh_pub`, `receiver_iv`, `v_gov`, `c_gov`, `iv_gov`) are present before touching session state.
>   2. Perform all session initialization, DH ratchet steps, and symmetric ratchet steps on a local copy of `conn` rather than mutating `self.conns[name]` in-place.
>   3. Commit the updated `conn` back to `self.conns[name]` only after `decrypt_with_gcm` succeeds. If verification fails, discard the candidate state so the session remains intact.
> - **`v3` — Section 2.6 Out-of-Order Delivery with Bounded Storage (fixes `E03` while preserving `E01`, `E02`, `E04`):**
>   1. Add sending/receiving counters (`Ns`, `Nr`, `PN`) and a per-contact `MKSKIPPED` dictionary (keyed by `(dh_pub, n)`) to `self.conns[name]`, and include `n` and `pn` in the authenticated message header.
>   2. In `receive_message`, first check if `(header["dh_pub"], header["n"])` exists in `MKSKIPPED`; if so, decrypt with that key and delete it only after `decrypt_with_gcm` succeeds.
>   3. Otherwise, operate on a candidate copy of `conn` and `MKSKIPPED`:
>      - If `header["dh_pub"] != DHr`, derive and stage skipped keys on the current receiving chain up to `header["pn"]`, then perform the DH ratchet step (setting `PN = Ns`, `Ns = 0`, `Nr = 0`).
>      - Derive and stage skipped keys on the receiving chain up to `header["n"]`.
>      - Enforce a `MAX_SKIP` limit (and a bounded cap on `MKSKIPPED`) so storage stays $O(1)$ and DoS-resistant.
>   4. Commit the candidate state and staged `MKSKIPPED` entries to `self.conns[name]` only after `decrypt_with_gcm` succeeds.

## Decision / Notes
- Confirmed the exact root causes of `E01` and `E03` and adopted the two-stage upgrade plan (`v2` then `v3`).
- Particularly valuable finding for the presentation: `test_messenger.py`'s `test_17` and `test_18` did not catch the lack of out-of-order support, which justifies writing `test_experiments.py`.
- Next step (`P07`): implement `v2/messenger.py` with header validation and atomic state commit/rollback.