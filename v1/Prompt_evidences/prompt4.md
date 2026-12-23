# Prompt Evidence – P04 (v1: Baseline `messenger.py` Implementation)

- **Version:** `v1` (Baseline Double Ratchet implementation)
- **Date:** 2026-12-24
- **Tool:** Gemini
- **Attached files:** `Lab-Double-Ratchet-Chat.pdf`, `lib.py`, `messenger.py`, `test_messenger.py`
- **Share link:** *(paste chat share link if available)*

## Prompt (verbatim)

> Now implement the baseline version (v1) of `messenger.py` based on the design decisions from P02 and the starter files (`lib.py`, `messenger.py`, `test_messenger.py`).
>
> Requirements for v1:
> 1. Implement all four required methods: `generate_certificate`, `receive_certificate`, `send_message`, and `receive_message`.
> 2. Use only the cryptographic primitives from `lib.py` (`generate_eg`, `compute_dh`, `hkdf`, `hmac_to_aes_key`, `hmac_to_hmac_key`, `encrypt_with_gcm`, `decrypt_with_gcm`, `gen_random_salt`, `verify_with_ecdsa`, `gov_encryption_data_str`).
> 3. Raise `ValueError("Tampering detected!")` on invalid CA certificate signatures.
> 4. Populate the message header completely (sender's ratchet public key + `receiver_iv`, `v_gov`, `c_gov`, `iv_gov`) before calling `encrypt_with_gcm`, and pass `str(header)` as authenticated data. Encrypt `c_gov` with empty authenticated data to match `gov_decrypt`.
> 5. Delete/overwrite old chain keys, root keys, and message keys immediately so per-contact storage stays O(1).
> 6. Keep this v1 implementation strictly focused on passing the required in-order tests in `test_messenger.py`: do NOT implement out-of-order skipped message keys (Section 2.6) or atomic state rollback yet.
>
> Output the complete, runnable `messenger.py` file only.

## AI Response (verbatim)

> Full generated implementation saved verbatim to `v1/messenger.py`.

## Decision / Notes
- Saved the generated code directly as `v1/messenger.py` without modification.
- `receive_message` currently mutates `self.conns[name]` (DH ratchet and symmetric chain advancement) **before** calling `decrypt_with_gcm`, and does not cache skipped message keys (`MKSKIPPED`).
- Next step: run `python run_tests.py v1` to verify the required tests in `test_messenger.py` and observe which security/robustness experiments fail in `test_experiments.py` (expected: `E01` session desync on tampered header and `E03` out-of-order delivery).