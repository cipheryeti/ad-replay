"""A tiny Domain Controller: user store plus NTLMv2 verification.

The DC stores an NT hash per account, never a plaintext password. To check a
login it repeats the client's calculation with its own stored hash and compares
the resulting NTProofStr in constant time. A wrong hash yields a different proof
and is rejected.

Everything here is for a local educational lab with fictional accounts only.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass

from ad_replay import ntlm


@dataclass
class AuthResult:
    accepted: bool
    reason: str


class DC:
    def __init__(self, ntlm_enabled: bool = True) -> None:
        # keyed by (UPPER(user), domain) -> nt_hash
        self._users: dict[tuple[str, str], bytes] = {}
        # Defence policy knobs (used by scenarios):
        self.ntlm_enabled = ntlm_enabled
        self._protected: set[tuple[str, str]] = set()

    def protect_user(self, user: str, domain: str) -> None:
        """Mark an account as Protected Users: NTLM is refused for it."""
        self._protected.add((user.upper(), domain))

    def add_user(self, user: str, domain: str, password: str) -> None:
        """Register a user by password; only the NT hash is kept."""
        self.add_user_by_hash(user, domain, ntlm.nt_hash(password))

    def add_user_by_hash(self, user: str, domain: str, nt_hash: bytes) -> None:
        self._users[(user.upper(), domain)] = nt_hash

    def verify(self, authenticate: ntlm.Authenticate, server_challenge: bytes) -> AuthResult:
        """Verify an AUTHENTICATE message against the stored NT hash.

        The client's ``temp`` (timestamp + client challenge + target info) is
        taken straight from the incoming NtChallengeResponse, so verification
        works regardless of what clock or challenge the client used.
        """
        account = (authenticate.user.upper(), authenticate.domain)
        if account in self._protected:
            return AuthResult(accepted=False, reason="account is in Protected Users")

        key = self._users.get(account)
        if key is None:
            # Do not reveal whether the user or the domain was the problem.
            return AuthResult(accepted=False, reason="unknown account or bad credentials")

        ntcr = authenticate.nt_challenge_response
        if len(ntcr) < 16:
            return AuthResult(accepted=False, reason="malformed response")
        presented_proof = ntcr[:16]
        temp = ntcr[16:]

        response_key = ntlm.ntowfv2(authenticate.user, authenticate.domain, key)
        expected_proof, _ = ntlm.ntlmv2_response(response_key, server_challenge, temp)

        if hmac.compare_digest(presented_proof, expected_proof):
            return AuthResult(accepted=True, reason="ok")
        return AuthResult(accepted=False, reason="unknown account or bad credentials")
