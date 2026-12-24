"""Replay a single real instruction in LiteSVM to see whether a flagged syscall actually executes.

Static reachability (`qready.reach`) proves a call site *can* be reached in the code. This answers the
next question: when a real instruction runs, does the flagged syscall actually fire? We measure it by
compute units. A syscall such as `sol_secp256k1_recover` has a fixed, large cost (25,000 CU each). We
run the same instruction twice -- against the deployed program, and against a copy whose flagged CALL
instructions are patched to `mov r0, 0` (a no-op that leaves "success" in the return register) -- and
take the difference. A gap of about one syscall cost per execution means the syscall ran on that path.

Nothing is sent to any network: LiteSVM executes the program in-process over account state we supply,
read-only, with no signatures. Requires `solders` (LiteSVM); callers should treat ImportError as
"replay not available here", the same way the live-RPC tests are optional.
"""
import struct

RECOVER_CU = 25_000          # sol_secp256k1_recover, per call (Solana compute budget)
CALL = 0x85


def patch_syscall_calls(elf: bytes, text_file_offsets):
    """Return a copy of `elf` with each 8-byte CALL at the given .text file offsets replaced by
    `mov r0, 0` (opcode 0xB7, dst r0, imm 0). Raises if an offset is not a CALL, so a wrong offset
    can never silently no-op the wrong instruction."""
    b = bytearray(elf)
    MOV_R0_0 = bytes([0xB7, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    for off in text_file_offsets:
        if b[off] != CALL:
            raise ValueError("offset 0x%x is opcode 0x%02x, not a CALL (0x85)" % (off, b[off]))
        b[off:off + 8] = MOV_R0_0
    return bytes(b)


def _svm(program_id, elf, accounts, clock_unix=None, cu_limit=1_400_000):
    from solders.litesvm import LiteSVM
    from solders.account import Account
    from solders.pubkey import Pubkey
    svm = (LiteSVM()
           .with_sigverify(False)
           .with_blockhash_check(False)
           .with_mainnet_features())
    svm.add_program(Pubkey.from_string(program_id), elf)
    for pk, acc in accounts.items():
        svm.set_account(Pubkey.from_string(pk),
                        Account(lamports=acc["lamports"], data=acc["data"],
                                owner=Pubkey.from_string(acc["owner"]),
                                executable=acc["executable"], rent_epoch=0))
    if clock_unix is not None:
        c = svm.get_clock()
        c.unix_timestamp = clock_unix
        svm.set_clock(c)
    return svm


def _run(svm, program_id, metas, data, signers):
    from solders.instruction import Instruction, AccountMeta
    from solders.pubkey import Pubkey
    from solders.message import Message
    from solders.transaction import Transaction
    ams = [AccountMeta(Pubkey.from_string(pk), is_signer=s, is_writable=w) for pk, s, w in metas]
    ix = Instruction(Pubkey.from_string(program_id), data, ams)
    fee_payer = signers[0]
    msg = Message.new_with_blockhash([ix], fee_payer.pubkey(), svm.latest_blockhash())
    tx = Transaction(signers, msg, svm.latest_blockhash())
    res = svm.send_transaction(tx)
    val = lambda x: x() if callable(x) else x
    if hasattr(res, "compute_units_consumed"):           # TransactionMetadata (success)
        return {"cu": val(res.compute_units_consumed), "logs": list(val(res.logs) or []), "err": None}
    meta = val(res.meta)                                 # FailedTransactionMetadata
    return {"cu": val(meta.compute_units_consumed), "logs": list(val(meta.logs) or []),
            "err": str(val(res.err))}


def recover_ran(program_id, elf, recover_file_offsets, accounts, metas, data, signers,
                clock_unix=None, cu_limit=1_400_000):
    """Replay one instruction against the real program and against a recover-patched copy.

    accounts: {pubkey: {lamports,data(bytes),owner,executable}}; metas: [(pubkey,is_signer,is_writable)];
    data: raw instruction bytes; signers: the Keypairs that sign (first is fee payer). Returns the two
    runs, the CU delta, and whether the syscall ran (delta of at least ~one recover cost)."""
    real = _svm(program_id, elf, accounts, clock_unix, cu_limit)
    patched = _svm(program_id, patch_syscall_calls(elf, recover_file_offsets), accounts, clock_unix, cu_limit)
    r_real = _run(real, program_id, metas, data, signers)
    r_patched = _run(patched, program_id, metas, data, signers)
    delta = None
    if r_real["cu"] is not None and r_patched["cu"] is not None:
        delta = r_real["cu"] - r_patched["cu"]
    return {"real": r_real, "patched": r_patched, "cu_delta": delta,
            "ran": (delta is not None and delta >= RECOVER_CU - 3_000),
            "approx_calls": (round(delta / RECOVER_CU) if delta else 0)}
