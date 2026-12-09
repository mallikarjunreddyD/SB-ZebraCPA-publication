from typing import Protocol
from sb_zebracpa.common.models import Ring, Message, Signature, VerificationContext, VerificationOutcome

class StateBoundVerifier(Protocol):
    def verify(self, ring: Ring, message: Message, signature: Signature,
               context: VerificationContext) -> VerificationOutcome: ...
