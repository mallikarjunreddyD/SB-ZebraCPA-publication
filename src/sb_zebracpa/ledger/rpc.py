"""Small bounded JSON-RPC transport; rejects malformed responses."""
import itertools
import json
from urllib.request import Request, urlopen
from urllib.error import URLError

class RpcError(RuntimeError):
    pass

def quantity(value):
    if not isinstance(value, str) or not value.startswith("0x") or len(value) < 3:
        raise ValueError("invalid RPC quantity")
    if len(value) > 3 and value[2] == "0":
        raise ValueError("noncanonical RPC quantity")
    if any(c not in "0123456789abcdef" for c in value[2:]):
        raise ValueError("noncanonical RPC quantity")
    return int(value[2:], 16)

def hexbytes(value, size=None):
    if not isinstance(value, str) or not value.startswith("0x") or len(value) % 2:
        raise ValueError("invalid RPC bytes")
    result = bytes.fromhex(value[2:])
    if size is not None and len(result) != size:
        raise ValueError("wrong RPC byte length")
    return result

class JsonRpc:
    def __init__(self, url, timeout=2):
        self.url, self.timeout = url, timeout
        self._ids = itertools.count(1)
    def call(self, method, params=()):
        ident = next(self._ids)
        body = json.dumps(dict(jsonrpc="2.0", id=ident, method=method, params=list(params))).encode()
        try:
            with urlopen(Request(self.url, body, {"Content-Type": "application/json"}), timeout=self.timeout) as response:
                data = response.read(4_000_001)
            if len(data) > 4_000_000:
                raise RpcError("oversized RPC response")
            result = json.loads(data)
            if not isinstance(result, dict) or result.get("jsonrpc") != "2.0" or type(result.get("id")) is not int or result["id"] != ident:
                raise RpcError("malformed/mismatched RPC response")
            if "error" in result or "result" not in result:
                raise RpcError(str(result.get("error", "missing result")))
            return result["result"]
        except (URLError, OSError, ValueError) as exc:
            raise RpcError(f"{method}: {exc}") from exc
