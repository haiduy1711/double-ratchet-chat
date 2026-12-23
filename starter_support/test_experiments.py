###############################################################################
# test_experiments.py
#
# Security & robustness experiment tests for MessengerClient (messenger.py).
# Does not modify test_messenger.py or lib.py.
###############################################################################
import copy
import os
import sys
import unittest


sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "../src")))

from messenger import MessengerClient
from lib import (
    generate_ecdsa,
    generate_eg,
    sign_with_ecdsa,
)


def stringify_cert(cert: dict) -> str:
    return str(cert)


def deep_size(obj, seen=None) -> int:
    """Recursively estimate memory footprint (in bytes) of a Python object."""
    if seen is None:
        seen = set()
    obj_id = id(obj)
    if obj_id in seen:
        return 0
    seen.add(obj_id)

    size = sys.getsizeof(obj)
    if isinstance(obj, dict):
        size += sum(deep_size(k, seen) + deep_size(v, seen) for k, v in obj.items())
    elif isinstance(obj, (list, tuple, set, frozenset)):
        size += sum(deep_size(item, seen) for item in obj)
    elif hasattr(obj, "__dict__"):
        size += deep_size(obj.__dict__, seen)
    return size


class TestMessengerExperiments(unittest.TestCase):
    def setUp(self):
        self.ca_key_pair = generate_ecdsa()
        self.gov_key_pair = generate_eg()
        self.alice = MessengerClient(self.ca_key_pair["public"], self.gov_key_pair["public"])
        self.bob = MessengerClient(self.ca_key_pair["public"], self.gov_key_pair["public"])

        self.alice_cert = self.alice.generate_certificate("alice")
        self.bob_cert = self.bob.generate_certificate("bob")

        alice_sig = sign_with_ecdsa(self.ca_key_pair["private"], stringify_cert(self.alice_cert))
        bob_sig = sign_with_ecdsa(self.ca_key_pair["private"], stringify_cert(self.bob_cert))

        self.alice.receive_certificate(self.bob_cert, bob_sig)
        self.bob.receive_certificate(self.alice_cert, alice_sig)

    def test_E01_header_tampering_and_session_survival(self):
        """
        E01: Tampering with a header field must cause receive_message to raise
        an exception without corrupting/desyncing the session state.
        """
        # Establish an active session between Alice and Bob
        init_msg = "Hello Bob, starting session."
        init_ct = self.alice.send_message("bob", init_msg)
        self.assertEqual(self.bob.receive_message("alice", init_ct), init_msg)

        # Alice sends a second message; tamper with receiver_iv on a copy
        msg2 = "Second message before tamper test."
        header2, ciphertext2 = self.alice.send_message("bob", msg2)

        tampered_header = copy.deepcopy(header2)
        orig_iv = tampered_header["receiver_iv"]
        tampered_header["receiver_iv"] = bytes([orig_iv[0] ^ 0xFF]) + orig_iv[1:]

        with self.assertRaises(Exception):
            self.bob.receive_message("alice", (tampered_header, ciphertext2))

        # Original untampered message must still decrypt cleanly (atomic rollback)
        self.assertEqual(self.bob.receive_message("alice", (header2, ciphertext2)), msg2)

        # Subsequent valid message in the same session must also decrypt normally
        msg3 = "Session survived header tampering."
        ct3 = self.alice.send_message("bob", msg3)
        self.assertEqual(self.bob.receive_message("alice", ct3), msg3)

    def test_E02_replay_attack_rejected(self):
        """
        E02: Re-delivering an already-decrypted (header, ciphertext) must raise
        an exception.
        """
        msg = "Transfer $100 to Bob."
        packet = self.alice.send_message("bob", msg)

        # First delivery succeeds
        self.assertEqual(self.bob.receive_message("alice", packet), msg)

        # Exact replay must be rejected
        with self.assertRaises(Exception):
            self.bob.receive_message("alice", packet)

    def test_E03_out_of_order_delivery(self):
        """
        E03: Out-of-order delivery across a DH ratchet turn (Section 2.6).
        Send 3 messages from Alice to Bob with a DH ratchet turn in between,
        deliver in order 3 -> 1 -> 2, and verify all decrypt accurately.
        """
        # Establish initial session
        setup_msg = "Session init"
        setup_ct = self.alice.send_message("bob", setup_msg)
        self.assertEqual(self.bob.receive_message("alice", setup_ct), setup_msg)

        # Alice sends messages 1 and 2 (held in transit)
        msg1 = "Out-of-order message 1"
        ct1 = self.alice.send_message("bob", msg1)

        msg2 = "Out-of-order message 2"
        ct2 = self.alice.send_message("bob", msg2)

        # Bob replies to Alice, triggering a DH ratchet turn on Alice's side
        bob_reply = "Bob's reply triggering DH ratchet"
        bob_ct = self.bob.send_message("alice", bob_reply)
        self.assertEqual(self.alice.receive_message("bob", bob_ct), bob_reply)

        # Alice sends message 3 under her new DH ratchet key
        msg3 = "Out-of-order message 3 (post-ratchet)"
        ct3 = self.alice.send_message("bob", msg3)

        # Deliver to Bob in order: 3 -> 1 -> 2
        self.assertEqual(self.bob.receive_message("alice", ct3), msg3)
        self.assertEqual(self.bob.receive_message("alice", ct1), msg1)
        self.assertEqual(self.bob.receive_message("alice", ct2), msg2)

    def test_E04_bounded_storage(self):
        """
        E04: Exchanging 300 alternating messages must keep per-contact state in
        self.conns bounded at O(1) size (old keys deleted).
        """
        alice_size_after_warmup = None
        bob_size_after_warmup = None

        # 150 alternating rounds = 300 messages total
        for i in range(150):
            a_msg = f"Alice message {i}"
            a_ct = self.alice.send_message("bob", a_msg)
            self.assertEqual(self.bob.receive_message("alice", a_ct), a_msg)

            b_msg = f"Bob message {i}"
            b_ct = self.bob.send_message("alice", b_msg)
            self.assertEqual(self.alice.receive_message("bob", b_ct), b_msg)

            if i == 4:  # After 10 messages (warmup complete)
                alice_size_after_warmup = deep_size(self.alice.conns["bob"])
                bob_size_after_warmup = deep_size(self.bob.conns["alice"])

        alice_size_final = deep_size(self.alice.conns["bob"])
        bob_size_final = deep_size(self.bob.conns["alice"])

        # O(1) storage: size after 300 messages should stay close to warmup size
        self.assertLessEqual(
            alice_size_final,
            alice_size_after_warmup + 1024,
            f"Alice's per-contact state grew unexpectedly: {alice_size_after_warmup} -> {alice_size_final} bytes",
        )
        self.assertLessEqual(
            bob_size_final,
            bob_size_after_warmup + 1024,
            f"Bob's per-contact state grew unexpectedly: {bob_size_after_warmup} -> {bob_size_final} bytes",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)