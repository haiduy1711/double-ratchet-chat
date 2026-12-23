# Prompt Evidence – P08 (v3: Review of `v2` Outputs & Section 2.6 Upgrade Plan)

- **Version:** `v3` (Pre-implementation review)
- **Date:** 2026-12-24
- **Tool:** Gemini
- **Attached files:** `v2/messenger.py`, `v2/test_messenger_output.txt`, `v2/test_experiments_output.txt`
- **Share link:** *(paste chat share link if available)*

## Prompt (verbatim)

> I just ran both test suites on `v2/messenger.py` (code and outputs attached). Before we write any code for v3, can you review the results with me?
>
> Specifically:
> - Confirm that v2 properly fixed E01 without breaking E02, E04, or `test_messenger.py`.
> - Briefly explain why E03 is still failing in v2.
> - Sketch out a clean plan for v3 to handle Section 2.6 out-of-order messages (`Ns`, `Nr`, `PN`, `MKSKIPPED`) while keeping our atomic rollback and bounded O(1) storage (`MAX_SKIP`). Also let me know the safest way to key `MKSKIPPED` in Python in case the ECC public key objects aren't directly hashable.

## AI Response (verbatim)

> **1. `v2` Verification**
> - `test_messenger.py` (18/18 passed): All 16 required tests and both extra-credit tests continue to pass with no regressions.
> - `test_experiments.py` (3/4 passed): `E01` now passes—confirming that header tampering raises an exception without desyncing the session—while `E02` (replay rejection) and `E04` (bounded $O(1)$ storage) remain green.
>
> **2. Why `E03` Is Still Failing**
> `v2` intentionally omitted Section 2.6 skipped-key tracking (`Ns`, `Nr`, `PN`, `MKSKIPPED`). When `ct3` arrives before `ct1` and `ct2`, Bob immediately ratchets to Alice's new `dh_pub` and overwrites his previous `CKr`. When `ct1` arrives afterward with Alice's older `dh_pub`, `header["dh_pub"] != conn["DHr"]` triggers a mismatched DH ratchet step, causing `decrypt_with_gcm` to fail with `ValueError: MAC check failed`.
>
> **3. Plan for `v3` (Section 2.6 + Atomic Rollback + Bounded Storage)**
> - **State & Header Extensions**
>   - Add `Ns = 0`, `Nr = 0`, `PN = 0`, and `MKSKIPPED = {}` to each per-contact entry in `self.conns[name]`.
>   - Include `"n": conn["Ns"]` and `"pn": conn["PN"]` in every outgoing message header (authenticated as part of `str(header)`), then increment `conn["Ns"] += 1` on send.
> - **Atomic `receive_message` Flow**
>   1. Validate that `header` is a dict containing all required fields (`dh_pub`, `receiver_iv`, `v_gov`, `c_gov`, `iv_gov`, `n`, `pn`) and that `n` and `pn` are non-negative integers.
>   2. **Fast path (skipped key hit):** Check if `(dh_pub_key, header["n"])` is in `conn["MKSKIPPED"]`. If so, decrypt with that `mk` first, and delete the key from `MKSKIPPED` only after `decrypt_with_gcm` succeeds (preserving atomic rollback and replay rejection).
>   3. **Candidate state path:** Shallow-copy `conn` and copy `MKSKIPPED` (or stage newly derived skipped keys in a temporary dict) so failed decryption never mutates `self.conns[name]`.
>   4. **DH ratchet check:** If `header["dh_pub"] != conn["DHr"]`:
>      - If `conn["CKr"]` is not `None`, derive and stage skipped keys from `conn["Nr"]` up to `header["pn"]`.
>      - Set `conn["PN"] = conn["Ns"]`, `conn["Ns"] = 0`, `conn["Nr"] = 0`, and run the two-step DH ratchet to update `DHr`, `CKr`, `DHs`, and `CKs`.
>   5. **Current chain skip:** Derive and stage skipped keys from `conn["Nr"]` up to `header["n"]`.
>   6. **Decrypt & commit:** Derive `mk` for `header["n"]`, advance `CKr` and `Nr += 1`, run `decrypt_with_gcm`, and commit the candidate `conn` (with staged `MKSKIPPED` merged in) to `self.conns[name]` only after decryption succeeds.
> - **Bounded $O(1)$ Storage (`MAX_SKIP`)**
>   - Reject any message requiring more than `MAX_SKIP` (e.g., 100) skipped keys in a single call to prevent DoS/memory exhaustion.
>   - Cap `len(MKSKIPPED)` per contact (e.g., `MAX_SKIPPED_KEYS = 100`), evicting the oldest entries (via Python dict insertion order) if the cap is exceeded, so per-contact memory stays strictly $O(1)$.
>
> **4. Safest Way to Key `MKSKIPPED`**
> In `lib.py`, `generate_eg()` exports public keys as DER-encoded `bytes`, which are already immutable and natively hashable in Python. That means `(header["dh_pub"], header["n"])` works directly as a dictionary key. If you want extra defensiveness against non-bytes key objects, normalize `dh_pub` with a tiny helper before lookup/insertion (e.g., return `dh_pub` if `isinstance(dh_pub, bytes)`, otherwise `dh_pub.export_key(format="DER")`).

## Decision / Notes
- Confirmed `v2` resolved `E01` with zero regressions (`test_messenger.py`: 18/18, `test_experiments.py`: 3/4).
- Adopted the `v3` Section 2.6 design: add `(Ns, Nr, PN, MKSKIPPED)` and header fields `(n, pn)`, stage skipped keys on a candidate copy for atomic rollback, and enforce `MAX_SKIP` / `MAX_SKIPPED_KEYS` bounds.
- Next step (`P09`): implement `v3/messenger.py` and run `python run_tests.py v3` to verify 18/18 + 4/4 pass.