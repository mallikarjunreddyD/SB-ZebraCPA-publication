"""Configuration boundary and four-node network health."""
from time import sleep
from .rpc import JsonRpc, quantity, hexbytes

def endpoints(config):
    return {v["id"]: JsonRpc(v["rpc_url"]) for v in config["validators"]}

def healthcheck(config, contract_address=None):
    rpcs = endpoints(config)
    expected = {v["address"].lower() for v in config["validators"]}
    initial = {}
    genesis = set()
    for ident, rpc in rpcs.items():
        if quantity(rpc.call("eth_chainId")) != config["chain_id"]:
            raise RuntimeError(f"{ident}: chain ID mismatch")
        genesis.add(hexbytes(rpc.call("eth_getBlockByNumber", ["0x0",False])["hash"],32))
        validators = rpc.call("qbft_getValidatorsByBlockNumber", ["latest"])
        if not isinstance(validators,list) or len(validators)!=4 or set(v.lower() for v in validators)!=expected:
            raise RuntimeError(f"{ident}: unexpected validators")
        initial[ident] = quantity(rpc.call("eth_blockNumber"))
        if contract_address and not hexbytes(rpc.call("eth_getCode", [contract_address,"latest"])):
            raise RuntimeError(f"{ident}: missing contract")
    if len(genesis) != 1:
        raise RuntimeError("genesis hashes disagree")
    sleep(3)
    heads = {i: quantity(r.call("eth_blockNumber")) for i,r in rpcs.items()}
    if any(heads[i] <= initial[i] for i in heads):
        raise RuntimeError("not all heads advance")
    height = max(0, min(heads.values())-1)
    blocks = [r.call("eth_getBlockByNumber",[hex(height),False]) for r in rpcs.values()]
    if any(quantity(b["number"])!=height for b in blocks) or len({b["hash"] for b in blocks})!=1:
        raise RuntimeError("recent block hashes disagree")
    return dict(status="PASS",genesis_hash="0x"+next(iter(genesis)).hex(),
                heads=heads,converged_height=height,converged_hash=blocks[0]["hash"])
