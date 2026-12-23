# Prompt Evidence – P02 (v0: Design Decisions Before Coding)

- **Version:** `v0` (Design specification)
- **Date:** 2026-12-24
- **Tool:** Gemini
- **Attached files:** `Lab-Double-Ratchet-Chat.pdf`, `lib.py`, `messenger.py`, `test_messenger.py`
- **Share link:** *(paste chat share link if available)*

## Prompt (verbatim)

> List the key design decisions we must make before coding `messenger.py` (covering CA certificate verification, initial session setup asymmetry, Symmetric & DH Ratchet state transitions, header Authenticated Data, government key escrow, and key deletion / O(1) storage).

## AI Response (verbatim)

> Before writing `messenger.py`, here are the key design decisions to lock down:
>
> **1. CA Certificate Generation & Verification**
> - **Certificate schema:** `generate_certificate(username)` generates an ElGamal key pair via `generate_eg()`, stores the client's own key pair on `self`, and returns a dict with `"username"` and the public key (e.g., `"public_key"`).
> - **Exact serialization:** `test_messenger.py` signs certificates using `stringify_cert(cert)` (`str(cert)`), so `receive_certificate` must pass `str(certificate)` into `verify_with_ecdsa(self.ca_public_key, str(certificate), signature)`.
> - **Exact exception on failure:** `test_06_invalid_certificates_are_rejected` asserts both the exception type and message, so an invalid signature must raise `ValueError("Tampering detected!")`. Valid certificates are stored in `self.certs[certificate["username"]]`.
>
> **2. Initial Session Setup Asymmetry**
> - **Shared initial root key:** Both parties derive `rk0 = compute_dh(own_cert_priv, peer_cert_pub)`.
> - **First sender (`send_message` when `name` not in `self.conns`):** Generates a new ratchet key pair `DHs = generate_eg()`, sets `DHr` to the peer's certificate public key, and runs one DH ratchet step (`hkdf`) to derive `(rk, CKs)` with `CKr = None`.
> - **First receiver (`receive_message` when `name` not in `self.conns`):** Sets `DHs` to its own certificate key pair, `rk = rk0`, and `DHr = CKs = CKr = None`. When processing the first incoming message, seeing the sender's new ratchet public key triggers the standard DH ratchet step to derive `CKr` (using its cert private key) and then rotate `DHs` to derive `CKs`.
>
> **3. Symmetric & DH Ratchet State Transitions**
> - **Per-contact state (`self.conns[name]`):** Track five fields: `rk`, `DHs` (own ratchet key pair), `DHr` (peer's latest ratchet public key), `CKs`, and `CKr`.
> - **Consistent KDF constants:** Fix two distinct constants `c1, c2` for the symmetric ratchet—using `hmac_to_aes_key(ck, c1)` for `mk` and `hmac_to_hmac_key(ck, c2)` for `ck'`—and a fixed `info_str` for `hkdf(dh_out, rk, info_str)`.
> - **When to ratchet:**
>   - On `send_message`: Advance only the symmetric sending chain (`CKs -> mk, CKs'`).
>   - On `receive_message`: If the incoming header's ratchet public key differs from `DHr`, run the two-step DH ratchet: (1) update `DHr` and derive `(rk, CKr)` with the current `DHs`; (2) generate a fresh `DHs` and derive `(rk, CKs)`. Then advance the symmetric receiving chain (`CKr -> mk, CKr'`).
>
> **4. Header Structure & Authenticated Data (AD)**
> - **Required fields:** Every header dict must contain the sender's current ratchet public key plus the four exact keys: `receiver_iv`, `v_gov`, `c_gov`, and `iv_gov`.
> - **AD serialization constraint:** `gov_decrypt` in `test_messenger.py` verifies the message using `authenticated_data=str(header)`. Therefore, the header dict must be completely populated (including the government escrow fields and `receiver_iv`) before calling `encrypt_with_gcm(mk, plaintext, receiver_iv, str(header))`, and `receive_message` must pass `str(header)` as the AD to `decrypt_with_gcm`.
>
> **5. Government Key Escrow**
> - **Per-message ephemeral key:** For every sent message, generate a fresh `gov_eg = generate_eg()`, compute `dh_gov = compute_dh(gov_eg["private"], self.gov_public_key)`, and derive `k_gov = hmac_to_aes_key(dh_gov, gov_encryption_data_str)`.
> - **Encrypting `mk`:** Generate a fresh `iv_gov = gen_random_salt()` and compute `c_gov = encrypt_with_gcm(k_gov, mk, iv_gov)` with no authenticated data (matching `gov_decrypt` in `test_messenger.py`, which calls `decrypt_with_gcm` with default empty AD and `decode_bytes=False`). Place `v_gov = gov_eg["public"]`, `c_gov`, and `iv_gov` into the header.
>
> **6. Key Deletion & O(1) Storage**
> - **Constant per-contact memory:** Overwrite `CKs`/`CKr` immediately after deriving `mk`, overwrite `rk` and `DHs` on each DH ratchet step, and never retain past message keys, chain keys, or ephemeral government private keys.
> - **Security side effect:** Deleting used keys keeps storage `O(1)` per contact regardless of conversation length and ensures replayed messages (`test_07`) fail decryption because the old `mk`/`CKr` no longer exists.

## Decision / Notes
- Locked down the core design decisions before writing code, especially `test_messenger.py` compatibility details (`ValueError("Tampering detected!")`, `str(header)` as AD, and empty AD for `c_gov`).
- Notice that this baseline design intentionally does **not** yet cover atomic state rollback on tampered headers or out-of-order delivery (Section 2.6)—these will be tested and added in later versions.
- Next step: write `test_experiments.py` (E01–E04) and then implement the baseline `v1` of `messenger.py`.