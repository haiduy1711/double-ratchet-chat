###############################################################################
# CS 255
# 1/12/25
# 
# messenger.py
# ______________
# v2 Double Ratchet MessengerClient implementation
# Adds header validation and atomic state transitions in receive_message.
###############################################################################
from lib import (
    gen_random_salt,
    generate_eg,
    compute_dh,
    verify_with_ecdsa,
    hmac_to_aes_key,
    hmac_to_hmac_key,
    hkdf,
    encrypt_with_gcm,
    decrypt_with_gcm,
    gov_encryption_data_str
)

KDF_INFO = "ratchet-info"
MK_CONST = "mk"
CK_CONST = "ck"
REQUIRED_HEADER_FIELDS = ("dh_pub", "receiver_iv", "v_gov", "c_gov", "iv_gov")


class MessengerClient:
    def __init__(self, cert_authority_public_key: bytes, gov_public_key: bytes):
        """
        The certificate authority DSA public key is used to
        verify the authenticity and integrity of certificates
        of other users (see handout and receive_certificate)
        """
        self.ca_public_key = cert_authority_public_key
        self.gov_public_key = gov_public_key
        self.conns = {}  # data for each active connection
        self.certs = {}  # certificates of other users
        self.eg_key_pair = None

    def generate_certificate(self, username: str) -> dict:
        """
        Generate a certificate to be stored with the certificate authority.
        The certificate must contain the field "username".

        Inputs:
            username: str

        Returns:
            certificate: dict
        """
        self.eg_key_pair = generate_eg()
        certificate = {
            "username": username,
            "public_key": self.eg_key_pair["public"],
        }
        return certificate

    def receive_certificate(self, certificate: dict, signature: bytes) -> None:
        """
        Receive and store another user's certificate.

        Inputs:
            certificate: dict
            signature: bytes

        Returns:
            None
        """
        if not verify_with_ecdsa(self.ca_public_key, str(certificate), signature):
            raise ValueError("Tampering detected!")
        self.certs[certificate["username"]] = certificate

    def send_message(self, name: str, plaintext: str) -> tuple[dict, tuple[bytes, bytes]]:
        """
        Generate the message to be sent to another user.

        Inputs:
            name: str
            plaintext: str

        Returns:
            (header, ciphertext): tuple(dict, tuple(bytes, bytes))
        """
        if name not in self.conns:
            peer_pub = self.certs[name]["public_key"]
            rk0 = compute_dh(self.eg_key_pair["private"], peer_pub)
            dhs = generate_eg()
            dh_out = compute_dh(dhs["private"], peer_pub)
            rk, cks = hkdf(dh_out, rk0, KDF_INFO)
            self.conns[name] = {
                "rk": rk,
                "DHs": dhs,
                "DHr": peer_pub,
                "CKs": cks,
                "CKr": None,
            }

        conn = self.conns[name]

        # Symmetric ratchet step on the sending chain
        mk = hmac_to_aes_key(conn["CKs"], MK_CONST)
        conn["CKs"] = hmac_to_hmac_key(conn["CKs"], CK_CONST)

        # Government key escrow
        gov_eg = generate_eg()
        dh_gov = compute_dh(gov_eg["private"], self.gov_public_key)
        k_gov = hmac_to_aes_key(dh_gov, gov_encryption_data_str)
        iv_gov = gen_random_salt()
        c_gov = encrypt_with_gcm(k_gov, mk, iv_gov)

        # Populate complete header before encrypting with header as AD
        receiver_iv = gen_random_salt()
        header = {
            "dh_pub": conn["DHs"]["public"],
            "receiver_iv": receiver_iv,
            "v_gov": gov_eg["public"],
            "c_gov": c_gov,
            "iv_gov": iv_gov,
        }

        ciphertext = encrypt_with_gcm(mk, plaintext, receiver_iv, str(header))
        return header, ciphertext

    def receive_message(self, name: str, message: tuple[dict, tuple[bytes, bytes]]) -> str:
        """
        Decrypt a message received from another user.

        Inputs:
            name: str
            message: tuple(dict, tuple(bytes, bytes))

        Returns:
            plaintext: str
        """
        header, ciphertext = message

        if not isinstance(header, dict) or not all(k in header for k in REQUIRED_HEADER_FIELDS):
            raise ValueError("Invalid message header!")

        # Work on a local candidate copy so failed decryption never mutates self.conns
        if name in self.conns:
            conn = self.conns[name].copy()
        else:
            peer_pub = self.certs[name]["public_key"]
            rk0 = compute_dh(self.eg_key_pair["private"], peer_pub)
            conn = {
                "rk": rk0,
                "DHs": self.eg_key_pair,
                "DHr": None,
                "CKs": None,
                "CKr": None,
            }

        # DH ratchet step if sender's ratchet public key has changed
        if header["dh_pub"] != conn["DHr"]:
            conn["DHr"] = header["dh_pub"]
            dh_recv = compute_dh(conn["DHs"]["private"], conn["DHr"])
            conn["rk"], conn["CKr"] = hkdf(dh_recv, conn["rk"], KDF_INFO)

            conn["DHs"] = generate_eg()
            dh_send = compute_dh(conn["DHs"]["private"], conn["DHr"])
            conn["rk"], conn["CKs"] = hkdf(dh_send, conn["rk"], KDF_INFO)

        # Symmetric ratchet step on the receiving chain
        mk = hmac_to_aes_key(conn["CKr"], MK_CONST)
        conn["CKr"] = hmac_to_hmac_key(conn["CKr"], CK_CONST)

        # Authenticate and decrypt before committing state
        plaintext = decrypt_with_gcm(mk, ciphertext, header["receiver_iv"], str(header))

        # Commit candidate state only after decryption succeeds
        self.conns[name] = conn
        return plaintext