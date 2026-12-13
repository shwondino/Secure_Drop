# Constants shared by send.py and receive.py so the two halves cannot drift apart.
#
# After the handshake every message is AES-GCM encrypted and framed with send_msg / recv_msg.
#
# Sender -> receiver:
#   1. Header  (AAD HEADER_AAD):  start_seq (8) | file_size (8) | name_len (2) | file name
#   Receiver -> sender:
#   2. Answer  (AAD ACCEPT_AAD):  ACCEPT or DECLINE (1 byte)
#   Sender -> receiver:
#   3. Chunks  (AAD = sequence number, 8 bytes big-endian, starts at start_seq, +1 per chunk)
#   4. Digest  (AAD = next sequence number): SHA-256 of the whole file (32 bytes)
#   Receiver -> sender:
#   5. Reply   (AAD ACK_AAD):     ACK_OK or ACK_FAIL (1 byte)

CHUNK_SIZE = 64 * 1024
SEQ_LEN = 8
SEQ_MOD = 1 << (8 * SEQ_LEN)
SIZE_LEN = 8
NAME_LEN_BYTES = 2
MAX_NAME_BYTES = 255

HEADER_AAD = b"SDFILE-HEADER"
ACCEPT_AAD = b"SDFILE-ACCEPT"
ACK_AAD = b"SDFILE-ACK"

ACCEPT = b"\x01"
DECLINE = b"\x00"
ACK_OK = b"\x01"
ACK_FAIL = b"\x00"

GCM_OVERHEAD = 12 + 16  # nonce + tag added by encrypt()
HEADER_MAX_FRAME = SEQ_LEN + SIZE_LEN + NAME_LEN_BYTES + MAX_NAME_BYTES + GCM_OVERHEAD
MAX_CHUNK_FRAME = CHUNK_SIZE + GCM_OVERHEAD
DIGEST_FRAME = 32 + GCM_OVERHEAD
SMALL_FRAME = 1 + GCM_OVERHEAD

# The sender waits this long for accept/decline. It must be longer than the receiver's
# two prompt timeouts combined (see receive.py).
ACCEPT_TIMEOUT = 120.0


class TransferError(Exception):
    pass


class TransferDeclined(TransferError):
    pass
