"""Public NTLMv2 test vectors from Microsoft MS-NLMP, section 4.2.

These are fixed sample values published in the open [MS-NLMP] specification so
that any implementation can validate itself byte-for-byte. They contain no real
credentials. Source sections:

- 4.2.1 Common Values:
  https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp/7fc694c9-397a-446a-bd80-4635000f2c0f
- 4.2.4.1.1 NTOWFv2:
  https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp/7795bd0e-fd5e-43ec-bd9c-994704d8ee26
- 4.2.4.1.3 temp:
  https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp/946f54bd-76b5-4b18-ace8-6e8c992d5847
- 4.2.4.2.2 NTLMv2 Response (NTProofStr):
  https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp/fa2bc0f0-9efa-40d7-a165-adfccd7f6da7
- 4.2.4.3 Messages (CHALLENGE / AUTHENTICATE):
  https://learn.microsoft.com/openspecs/windows_protocols/ms-nlmp/bc612491-fb0b-4829-91bc-7c6b95ff67fe
"""


def _hx(dump: str) -> bytes:
    """Parse a hex dump, ignoring whitespace and newlines."""
    return bytes.fromhex("".join(dump.split()))


# --- 4.2.1 Common Values -------------------------------------------------
USER = "User"
DOMAIN = "Domain"
PASSWORD = "Password"
SERVER = "Server"
WORKSTATION = "COMPUTER"

CLIENT_CHALLENGE = _hx("aaaaaaaaaaaaaaaa")
SERVER_CHALLENGE = _hx("0123456789abcdef")
TIMESTAMP = _hx("0000000000000000")

# NT hash = MD4(PASSWORD in UTF-16LE). Not printed in 4.2.1, but fixed by the
# password; verified independently to produce the NTOWFv2 below.
NT_HASH = _hx("a4f49c406510bdcab6824ee7c30fd852")

# --- 4.2.4.1.1 NTOWFv2 ---------------------------------------------------
NTOWFV2 = _hx("0c868a403bfd7a93a3001ef22ef02e3f")

# --- 4.2.4.1.3 temp ------------------------------------------------------
# AV pairs (target info): MsvAvNbDomainName "Domain", MsvAvNbComputerName
# "Server", MsvAvEOL.
TARGET_INFO = _hx(
    """
    02 00 0c 00 44 00 6f 00 6d 00 61 00 69 00 6e 00
    01 00 0c 00 53 00 65 00 72 00 76 00 65 00 72 00
    00 00 00 00
    """
)

TEMP = _hx(
    """
    01 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00
    aa aa aa aa aa aa aa aa 00 00 00 00
    02 00 0c 00 44 00 6f 00 6d 00 61 00 69 00 6e 00
    01 00 0c 00 53 00 65 00 72 00 76 00 65 00 72 00
    00 00 00 00 00 00 00 00
    """
)

# --- 4.2.4.2.2 NTLMv2 Response -------------------------------------------
NT_PROOF_STR = _hx("68cd0ab851e51c96aabc927bebef6a1c")
NT_CHALLENGE_RESPONSE = NT_PROOF_STR + TEMP  # 16 + 68 = 84 bytes

# --- 4.2.4.3 Messages ----------------------------------------------------
# NegotiateFlags from each message header (little-endian dword).
CHALLENGE_FLAGS = 0xE28A8233
AUTH_FLAGS = 0xE2888235

CHALLENGE_MESSAGE = _hx(
    """
    4e 54 4c 4d 53 53 50 00 02 00 00 00 0c 00 0c 00
    38 00 00 00 33 82 8a e2 01 23 45 67 89 ab cd ef
    00 00 00 00 00 00 00 00 24 00 24 00 44 00 00 00
    06 00 70 17 00 00 00 0f 53 00 65 00 72 00 76 00
    65 00 72 00 02 00 0c 00 44 00 6f 00 6d 00 61 00
    69 00 6e 00 01 00 0c 00 53 00 65 00 72 00 76 00
    65 00 72 00 00 00 00 00
    """
)

AUTHENTICATE_MESSAGE = _hx(
    """
    4e 54 4c 4d 53 53 50 00 03 00 00 00 18 00 18 00
    6c 00 00 00 54 00 54 00 84 00 00 00 0c 00 0c 00
    48 00 00 00 08 00 08 00 54 00 00 00 10 00 10 00
    5c 00 00 00 10 00 10 00 d8 00 00 00 35 82 88 e2
    05 01 28 0a 00 00 00 0f 44 00 6f 00 6d 00 61 00
    69 00 6e 00 55 00 73 00 65 00 72 00 43 00 4f 00
    4d 00 50 00 55 00 54 00 45 00 52 00 86 c3 50 97
    ac 9c ec 10 25 54 76 4a 57 cc cc 19 aa aa aa aa
    aa aa aa aa 68 cd 0a b8 51 e5 1c 96 aa bc 92 7b
    eb ef 6a 1c 01 01 00 00 00 00 00 00 00 00 00 00
    00 00 00 00 aa aa aa aa aa aa aa aa 00 00 00 00
    02 00 0c 00 44 00 6f 00 6d 00 61 00 69 00 6e 00
    01 00 0c 00 53 00 65 00 72 00 76 00 65 00 72 00
    00 00 00 00 00 00 00 00 c5 da d2 54 4f c9 79 90
    94 ce 1c e9 0b c9 d0 3e
    """
)
