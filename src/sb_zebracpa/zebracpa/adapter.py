"""Phase-1 opaque-object interface backed by an owned native TSet context."""
import json
from .backend import ZebraCPA, KeyPair, I32
from .serialization import unpack_values, Q
from sb_zebracpa.common.models import VehicleKey, Signature

class ZebraCPAAuthentication:
    def __init__(self): self.context=None
    def setup(self, parameters):
        """JSON parameters: N, tau_a, tau_rs. Production OS randomness only."""
        self.close()
        config=json.loads(parameters)
        self.context=ZebraCPA(config["N"],config["tau_a"],config["tau_rs"])
        return self.context.public_parameters
    def _check(self,pp):
        if self.context is None or pp!=self.context.public_parameters:
            raise ValueError("Public parameters do not match this TSet context")
        return self.context
    def keygen(self,public_parameters):
        c=self._check(public_parameters);key=c.keygen()
        return VehicleKey(key.public_key,key.secret_key)
    def sign(self,public_parameters,key,ring,message):
        c=self._check(public_parameters)
        indices=[i for i,pk in enumerate(ring.public_keys) if pk==key.public_key]
        if len(indices)!=1 or key.secret_key is None:raise ValueError("Signer must occur exactly once")
        signer=indices[0]
        native=KeyPair((I32*1024)(*unpack_values(key.public_key,1024,0,Q-1)),
                       (I32*2048)(*unpack_values(key.secret_key,2048,-1,1)))
        keys=list(ring.public_keys);keys[signer]=native
        return Signature(c.sign(message.payload,keys,signer).signature)
    def verify(self,public_parameters,ring,message,signature):
        try:c=self._check(public_parameters)
        except ValueError:return False
        return c.verify(message.payload,ring.public_keys,signature.encoded)[0]
    def close(self):
        if self.context is not None:self.context.close();self.context=None
