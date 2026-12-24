# Prompt Evidence – P09 (v3: Out-of-Order Delivery / E03 Implementation)

- **Version:** `v3` (Section 2.6 – Out-of-Order Delivery / Bonus)
- **Date:** 2026-12-24
- **Tool:** Opus 5.5
- **Attached files:** `Lab-Double-Ratchet-Chat.pdf`, `starter_support/lib.py`, `v2/messenger.py`, `starter_support/test_messenger.py`, `starter_support/test_experiments.py`
- **Share link:** *(paste chat share link if available)*

## Prompt (verbatim)

> Now implement `v3/messenger.py` starting from the working `v2/messenger.py` to support out-of-order message delivery (Section 2.6 / `E03`), while keeping `E01`, `E02`, `E04`, and all 18 tests in `test_messenger.py` passing.
>
> Requirements for v3:
> 1. Only modify `v3/messenger.py` (do not touch `lib.py`, `starter_support/`, `run_tests.py`, or the test files).
> 2. Add per-session ratchet counters `Ns`, `Nr`, `PN` and a skipped message key table `MKSKIPPED` (keyed by `(sender_dh_pub, msg_num)` or equivalent so keys never collide across DH ratchet steps).
> 3. Include `n` and `pn` in the message header alongside the existing fields (`receiver_iv`, `v_gov`, `c_gov`, `iv_gov`, and the sender's current ratchet public key), keeping `str(header)` as AES-GCM authenticated data.
> 4. Implement out-of-order handling: skip and cache intermediate message keys in `MKSKIPPED` when `n > Nr` (and for remaining keys of the previous receiving chain up to `pn` during a DH ratchet step), and consume/delete the matching key when a delayed message arrives.
> 5. Keep **atomic state rollback** from v2: do not commit updated counters, root/chain keys, or delete/store `MKSKIPPED` entries until `decrypt_with_gcm` succeeds, so tampered headers (`E01`) and replays (`E02`) fail cleanly without corrupting session state.
> 6. Enforce a `MAX_SKIP` limit (and bound `MKSKIPPED` size) so per-contact storage stays `O(1)` (`E04`).
>
> Output the complete, runnable `messenger.py` file only.

## AI Response (verbatim)

> I've written v3/messenger.py, starting from v2. It passes all 18 tests in test_messenger.py and all 4 experiments (E01–E04). I only changed that file; nothing is committed.
>
> What changed from v2:
> - Counters and skipped-key table: each session now keeps Ns, Nr, PN and MKSKIPPED. Skipped keys are stored under (sender_dh_pub, n), so keys from different DH ratchet steps can't collide.
> - Header: now includes n and pn. They're set before encryption, so str(header) still covers every field as AES-GCM authenticated data. Headers where n or pn is missing, negative, or not an int are rejected.
> - Out-of-order delivery: a delayed message first checks the skipped-key table. On a DH ratchet step, the rest of the old chain's keys up to pn are saved before the ratchet runs. Then any keys up to n in the new chain are saved too.
> - Replays: a message with n < Nr in the current chain is rejected. A delayed message's key is deleted once it's used, so replaying it also fails.
> - Rollback: all changes happen on a working copy of the session, including its own copy of the skipped-key table. Nothing is saved unless decrypt_with_gcm succeeds.
> - Size limits:
  - MAX_SKIP = 100: at most 100 keys can be skipped per chain in one receive.
  - MAX_MKSKIPPED = 200: at most 200 keys are kept per contact. When it's full, the oldest are dropped.

> Extra checks I ran (not part of the test suite):
- Changing n or pn to a wrong value, a huge number, -1 or True makes the receive fail and leaves Bob's session exactly as it was.
- Replaying a delayed message after it was read is rejected.
- After 5 DH ratchet rounds of 100 skipped messages each, the table holds exactly 200 keys.

> Trade-off: if a delayed message's key has been dropped to stay under the 200 cap, it can no longer be decrypted and is rejected like a replay.

> I also ran python3 run_tests.py v3, which created v3/test_messenger_output.txt and v3/test_experiments_output.txt, the same as for v1 and v2.

## Decision / Notes
- Saved the generated implementation directly to `v3/messenger.py` (only `v3/messenger.py` was modified; `lib.py`, `starter_support/`, `run_tests.py`, and existing test files were untouched).
- Ran `python3 run_tests.py v3` and confirmed all **18/18** tests in `test_messenger.py` and **4/4** experiments in `test_experiments.py` (`E01`–`E04`) pass. Outputs saved to `v3/test_messenger_output.txt` and `v3/test_experiments_output.txt`.
- Accepted the bounded-storage trade-off (`MAX_SKIP = 100` per chain, `MAX_MKSKIPPED = 200` per contact with oldest-key eviction) so memory stays `O(1)`; keys evicted under this cap can no longer be decrypted and are rejected like replays.
- Next step: commit `v3/`, tag `v3`, and push to GitHub.