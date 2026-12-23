# Prompt Evidence – P07 (v2: Header Validation & Atomic State Rollback)

- **Version:** `v2` (Atomic state transitions in `receive_message`)
- **Date:** 2026-12-24
- **Tool:** Gemini
- **Attached files:** `v1/messenger.py`
- **Share link:** *(paste chat share link if available)*

## Prompt (verbatim)

> Based on the v2 action plan from P06 and the attached `v1/messenger.py`, implement `v2/messenger.py` to fix `test_E01_header_tampering_and_session_survival` using atomic state transitions and header validation.
>
> Requirements for v2:
> 1. Validate that the incoming `header` is a dict containing all required keys (`dh_pub`, `receiver_iv`, `v_gov`, `c_gov`, `iv_gov`) before touching `self.conns`. Raise `ValueError` if invalid.
> 2. In `receive_message`, perform all session initialization, DH ratchet steps, and symmetric ratchet steps on a local candidate copy of `conn` (avoid `copy.deepcopy` on PyCryptodome ECC key objects; shallow-copy the dict safely instead) rather than mutating `self.conns[name]` in-place.
> 3. Commit the candidate state back to `self.conns[name]` ONLY after `decrypt_with_gcm` succeeds. If validation or decryption fails, leave `self.conns` completely unchanged (and do not leave a partial session entry for a new contact).
> 4. Do NOT implement Section 2.6 out-of-order skipped message keys (`MKSKIPPED`, `Ns`, `Nr`, `PN`) yet—save that for `v3`.
>
> Output the complete, runnable `messenger.py` file only.

## AI Response (verbatim)

> Full generated implementation saved verbatim to `v2/messenger.py`.

## Decision / Notes
- Saved the generated code directly as `v2/messenger.py` without modification.
- Verified that `receive_message` now validates `REQUIRED_HEADER_FIELDS`, operates on a shallow copy (`self.conns[name].copy()` or a fresh local dict), and commits `self.conns[name] = conn` only after `decrypt_with_gcm` succeeds.
- Next step: run `python run_tests.py v2` to verify `test_messenger.py` remains 18/18 OK and `E01` in `test_experiments.py` now passes (leaving only `E03` for `v3`).