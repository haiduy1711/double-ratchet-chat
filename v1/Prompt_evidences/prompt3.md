# Prompt Evidence – P03 (v0: Security & Robustness Experiment Script)

- **Version:** `v0` (Experiment suite setup)
- **Date:** 2026-12-24
- **Tool:** Gemini
- **Attached files:** `Lab-Double-Ratchet-Chat.pdf`, `lib.py`, `messenger.py`, `test_messenger.py`
- **Share link:** *(paste chat share link if available)*

## Prompt (verbatim)

> Based on the design decisions above and the existing starter code (`lib.py`, `messenger.py`, `test_messenger.py`), do NOT implement `messenger.py` yet.
>
> Write a separate Python `unittest` script named `test_experiments.py` (do not modify `test_messenger.py` or `lib.py`). Reuse the same CA/government key setup pattern as `test_messenger.py` (`generate_ecdsa`, `generate_eg`, `sign_with_ecdsa`, `stringify_cert`).
>
> Include four focused security & robustness experiment tests:
> - `test_E01_header_tampering_and_session_survival`: Establish a session between Alice and Bob, tamper with a field in the message header (e.g., `receiver_iv` or `v_gov`) on a copy of the message, verify `receive_message` raises an exception, AND verify that delivering the next valid message in the same session still decrypts normally (testing atomic state rollback / no session desync).
> - `test_E02_replay_attack_rejected`: Deliver a valid message from Alice to Bob, decrypt it successfully, then re-deliver the exact same `(header, ciphertext)` and verify `receive_message` raises an exception.
> - `test_E03_out_of_order_delivery`: Test Section 2.6 out-of-order delivery by sending 3 messages across a conversation (including across a DH ratchet turn) and delivering them in order 3 -> 1 -> 2, verifying all three decrypt to their original plaintexts.
> - `test_E04_bounded_storage`: Exchange 300 messages (alternating turns) between Alice and Bob, and verify that the per-contact state stored in `self.conns` remains bounded (O(1) size, not growing linearly with the number of messages).
>
> Output the complete, runnable `test_experiments.py` file only.

## AI Response (verbatim)

 > test_experiments.py


