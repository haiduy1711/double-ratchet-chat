# Prompt Evidence – P01 (v0: Problem & Starter Code Review)

- **Version:** `v0` (Starter code baseline)
- **Date:** 2026-12-24
- **Tool:** Gemini
- **Attached files:** `Lab-Double-Ratchet-Chat.pdf`, `lib.py`, `messenger.py`, `test_messenger.py`
- **Share link:** *(paste chat share link if available)*

## Prompt (verbatim)

> Review the lab handout and starter code only. List the four required methods and identify which ones are unfinished. Do not write implementation code in this step.

## AI Response (verbatim)

> All four required methods in `MessengerClient` (`messenger.py`) are currently **unfinished**—each is a stub that immediately raises `NotImplementedError("not implemented!")`:
>
> 1. `generate_certificate(self, username: str) -> dict` — **Unfinished.** Needs to create the client's initial ElGamal key pair and return a certificate containing the public key and a `"username"` field.
> 2. `receive_certificate(self, certificate: dict, signature: bytes) -> None` — **Unfinished.** Needs to verify the CA's ECDSA signature on the certificate, store the certificate if valid, and raise an exception if invalid.
> 3. `send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]` — **Unfinished.** Needs to initialize a session if one does not exist, run the Double Ratchet and government-access encryption, and return `(header, ciphertext)`.
> 4. `receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str` — **Unfinished.** Needs to initialize a session if one does not exist, verify/decrypt the incoming `[header, ciphertext]` using the Double Ratchet, raise an exception if tampered with, and return the plaintext.

## Decision / Notes
- Confirmed the problem scope and the four required methods to implement in `messenger.py`.
- Consistent with the `v0` baseline run of `test_messenger.py` (`18 errors` caused by `NotImplementedError`).
