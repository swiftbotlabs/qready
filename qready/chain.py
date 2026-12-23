"""Read-only Solana RPC access: fetch a program's deployed ELF and its upgrade authority.

Only getAccountInfo is called. Nothing is signed or sent.
"""
import base64
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from .util import b58encode, is_on_curve, parse_pubkey

DEFAULT_RPC = os.environ.get("QREADY_RPC", "https://api.mainnet-beta.solana.com")

LOADER_UPGRADEABLE = "BPFLoaderUpgradeab1e11111111111111111111111"
LOADER_V2 = "BPFLoader2111111111111111111111111111111111"
LOADER_V1 = "BPFLoader1111111111111111111111111111111111"
LOADER_V4 = "LoaderV411111111111111111111111111111111111"
NATIVE_LOADER = "NativeLoader1111111111111111111111111111111"


class ChainError(RuntimeError):
    pass


class Rpc:
    def __init__(self, url=DEFAULT_RPC, cache_dir=None, timeout=90):
        self.url, self.timeout = url, timeout
        self.cache_dir = cache_dir
        if cache_dir:
            os.makedirs(cache_dir, exist_ok=True)

    def call(self, method, params, retries=4):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        key = hashlib.sha256(self.url.encode() + body).hexdigest()[:24]
        path = os.path.join(self.cache_dir, key + ".json") if self.cache_dir else None
        if path and os.path.exists(path):
            with open(path) as f:
                return json.load(f)
        delay = 1.5
        for attempt in range(retries):
            try:
                req = urllib.request.Request(self.url, body, {"Content-Type": "application/json",
                                                              "User-Agent": "qready/0.1"})
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    out = json.load(r)
                if "error" in out:
                    raise ChainError("RPC error: %s" % out["error"].get("message", out["error"]))
                if path:
                    with open(path, "w") as f:
                        json.dump(out["result"], f)
                return out["result"]
            except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
                if attempt == retries - 1:
                    raise ChainError("RPC unreachable (%s): %s" % (self.url, e))
                time.sleep(delay)
                delay *= 2

    def account(self, address):
        res = self.call("getAccountInfo", [address, {"encoding": "base64", "commitment": "confirmed"}])
        v = res.get("value") if res else None
        slot = (res.get("context") or {}).get("slot") if res else None
        if v is None:
            return None
        return {"owner": v["owner"], "executable": v["executable"], "lamports": v["lamports"],
                "data": base64.b64decode(v["data"][0]), "read_slot": slot}


@dataclass
class Deployed:
    program_id: str
    loader: str
    elf: bytes
    authority: str | None          # None = immutable (or loader without authority)
    authority_kind: str            # "none", "ed25519 key", "program-derived address", "unknown"
    authority_owner: str | None
    last_deploy_slot: int | None
    programdata: str | None
    read_slot: int | None = None   # ledger slot the bytecode read was answered at (getAccountInfo context.slot)


def _authority_kind(rpc, authority):
    if authority is None:
        return "none", None
    raw = parse_pubkey(authority)
    owner = None
    try:
        acct = rpc.account(authority)
        owner = acct["owner"] if acct else None
    except ChainError:
        pass
    return ("ed25519 key" if is_on_curve(raw) else "program-derived address"), owner


def fetch_program(program_id, rpc: Rpc) -> Deployed:
    parse_pubkey(program_id)  # validates before any network call
    acct = rpc.account(program_id)
    if acct is None:
        raise ChainError("no account at %s on this cluster" % program_id)
    owner, data = acct["owner"], acct["data"]
    if owner == LOADER_UPGRADEABLE:
        if len(data) < 36 or int.from_bytes(data[:4], "little") != 2:
            raise ChainError("%s is owned by the upgradeable loader but is not a Program account" % program_id)
        pd_addr = b58encode(data[4:36])
        pd = rpc.account(pd_addr)
        if pd is None:
            raise ChainError("program data account %s is missing (closed program?)" % pd_addr)
        d = pd["data"]
        slot = int.from_bytes(d[4:12], "little")
        authority = b58encode(d[13:45]) if d[12] == 1 else None
        kind, a_owner = _authority_kind(rpc, authority)
        return Deployed(program_id, "upgradeable (BPFLoaderUpgradeable)", d[45:], authority, kind, a_owner, slot,
                        pd_addr, read_slot=pd.get("read_slot"))
    if owner == LOADER_V4:
        slot = int.from_bytes(data[0:8], "little")
        authority = b58encode(data[8:40])
        status = int.from_bytes(data[40:48], "little")
        if status == 2:  # finalized: the field names the next version, not an authority
            return Deployed(program_id, "loader-v4 (finalized)", data[48:], None, "none", None, slot, None,
                            read_slot=acct.get("read_slot"))
        kind, a_owner = _authority_kind(rpc, authority)
        return Deployed(program_id, "loader-v4", data[48:], authority, kind, a_owner, slot, None,
                        read_slot=acct.get("read_slot"))
    if owner in (LOADER_V2, LOADER_V1):
        return Deployed(program_id, "non-upgradeable (%s)" % owner[:10], data, None, "none", None, None, None,
                        read_slot=acct.get("read_slot"))
    if owner == NATIVE_LOADER:
        raise ChainError("%s is a native (builtin) program: it has no deployed bytecode to scan" % program_id)
    raise ChainError("%s is not a program (owner %s)" % (program_id, owner))
