"""Audit chain verifier (C5).

    python -m app.audit.verify --tenant t1 [--checkpoint-file PATH]

Checks every entry's hash, signature, seq continuity and prev_hash link, then
every checkpoint (from the table and from the external file) against the entry
at its seq. Findings name a seq and what is wrong with it; they never print
record content, digests or user ids, so the output can go into a ticket.

Exit status: 0 intact, 1 findings, 2 verification could not run. Status 2 never
means "probably fine": the caller treats it as a failed check.

Trust: public keys come from the token's public objects of the matching role.
Adding a public object needs write access to the token directory, and anyone
with that access can already use the keys, so this adds no new trust.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import os
import sys
from collections.abc import Mapping
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import Engine, create_engine, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool

from app.audit.canonical import canonical_bytes, check_digests, format_timestamp
from app.audit.checkpointer import Checkpoint, read_checkpoint_file
from app.audit.signing import SigningError
from app.config import database_url
from app.contracts.audit import GENESIS_HASH, SCHEMA_VERSION, ProhibitedAuditField
from app.db.models import AuditChainHead, AuditCheckpoint, AuditEntry

PublicKeys = Mapping[str, Ed25519PublicKey]


def _signature_ok(keys: PublicKeys, key_id: str, signature: str, data: bytes) -> str | None:
    key = keys.get(key_id)
    if key is None:
        return "signed by an unknown key"
    try:
        key.verify(base64.b64decode(signature, validate=True), data)
    except (InvalidSignature, binascii.Error, ValueError):
        return "signature does not verify"
    return None


def _entry_bytes(row: AuditEntry) -> bytes:
    return canonical_bytes(
        {
            "schema_version": row.schema_version,
            "tenant": row.tenant,
            "seq": row.seq,
            "prev_hash": row.prev_hash,
            "created_at": format_timestamp(row.created_at),
            "request_id": str(row.request_id),
            "user_id": row.user_id,
            "decision": row.decision,
            "rule_id": row.rule_id,
            "digests": check_digests(row.digests),
            "key_id": row.key_id,
        }
    )


def verify_tenant(
    engine: Engine,
    tenant: str,
    entry_keys: PublicKeys,
    checkpoint_keys: PublicKeys,
    checkpoint_file: str | os.PathLike[str] | None = None,
) -> list[str]:
    findings: list[str] = []
    with Session(engine) as session:
        db_checkpoints = [
            Checkpoint(
                tenant=c.tenant,
                seq=c.seq,
                entry_hash=c.entry_hash,
                created_at=format_timestamp(c.entry_created_at),
                key_id=c.key_id,
                signature=c.signature,
            )
            for c in session.scalars(
                select(AuditCheckpoint).where(AuditCheckpoint.tenant == tenant)
            )
        ]
        file_checkpoints = (
            read_checkpoint_file(checkpoint_file, tenant) if checkpoint_file is not None else []
        )
        wanted = {c.seq for c in db_checkpoints} | {c.seq for c in file_checkpoints}
        at_checkpoint: dict[int, tuple[str, str]] = {}

        expected_seq = 1
        prev_hash = GENESIS_HASH
        last_seq = 0
        rows = session.scalars(
            select(AuditEntry)
            .where(AuditEntry.tenant == tenant)
            .order_by(AuditEntry.seq)
            .execution_options(yield_per=1000)
        )
        for row in rows:
            seq = row.seq
            if seq != expected_seq:
                findings.append(f"seq {seq}: expected seq {expected_seq}, entries are missing")
            if row.prev_hash != prev_hash:
                findings.append(f"seq {seq}: prev_hash does not link to the previous entry")
            if row.schema_version != SCHEMA_VERSION:
                findings.append(f"seq {seq}: unknown schema version")
            try:
                body = _entry_bytes(row)
            except ProhibitedAuditField:
                findings.append(f"seq {seq}: entry does not match the audit schema")
            else:
                if hashlib.sha256(body).hexdigest() != row.entry_hash:
                    findings.append(f"seq {seq}: entry hash does not match its content")
                problem = _signature_ok(entry_keys, row.key_id, row.signature, body)
                if problem:
                    findings.append(f"seq {seq}: {problem}")
            if seq in wanted:
                at_checkpoint[seq] = (row.entry_hash, format_timestamp(row.created_at))
            prev_hash = row.entry_hash
            expected_seq = seq + 1
            last_seq = seq

        head = session.get(AuditChainHead, tenant)
        if last_seq and head is None:
            findings.append("chain head is missing")
        elif head is not None and (head.seq != last_seq or head.entry_hash != prev_hash):
            findings.append(f"chain head at seq {head.seq} does not match the last entry")

    findings.extend(
        _check_checkpoints(
            db_checkpoints, file_checkpoints, checkpoint_file, at_checkpoint, checkpoint_keys
        )
    )
    return findings


def _check_checkpoints(
    db_checkpoints: list[Checkpoint],
    file_checkpoints: list[Checkpoint],
    checkpoint_file: str | os.PathLike[str] | None,
    at_checkpoint: Mapping[int, tuple[str, str]],
    keys: PublicKeys,
) -> list[str]:
    findings: list[str] = []
    in_db = set(db_checkpoints)
    in_file = set(file_checkpoints)
    for cp in sorted(in_db | in_file, key=lambda c: (c.seq, c.signature)):
        where = f"checkpoint at seq {cp.seq}"
        if cp.seq < 1:
            findings.append("checkpoint file has a line that does not parse")
            continue
        problem = _signature_ok(keys, cp.key_id, cp.signature, cp.signed_bytes())
        if problem:
            findings.append(f"{where}: {problem}")
            continue
        entry = at_checkpoint.get(cp.seq)
        if entry is None:
            findings.append(f"{where}: the checkpointed entry is missing")
        elif entry != (cp.entry_hash, cp.created_at):
            findings.append(f"{where}: the checkpointed entry was changed")
        if checkpoint_file is not None and cp not in in_file:
            findings.append(f"{where}: missing from the external checkpoint file")
        if cp not in in_db:
            findings.append(f"{where}: missing from the checkpoint table")
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.audit.verify")
    parser.add_argument("--tenant", required=True)
    parser.add_argument(
        "--checkpoint-file",
        default=os.environ.get("AUDIT_CHECKPOINT_FILE"),
        help="external checkpoint file; defaults to $AUDIT_CHECKPOINT_FILE",
    )
    args = parser.parse_args(argv)

    from app.audit.hsm_signer import AUDIT_SIGNING, CHECKPOINT_SIGNING, load_public_keys
    from app.crypto.hsm import HsmConfig, HsmError, HsmSession

    engine = create_engine(database_url(), poolclass=NullPool)
    try:
        hsm = HsmSession(HsmConfig.from_env(), login=False)
        try:
            entry_keys = load_public_keys(hsm, AUDIT_SIGNING)
            checkpoint_keys = load_public_keys(hsm, CHECKPOINT_SIGNING)
        finally:
            hsm.close()
        if args.checkpoint_file is not None and not Path(args.checkpoint_file).exists():
            print("external checkpoint file not found", file=sys.stderr)
        findings = verify_tenant(
            engine, args.tenant, entry_keys, checkpoint_keys, args.checkpoint_file
        )
    except (HsmError, SigningError, SQLAlchemyError, OSError) as exc:
        print(f"verification could not run: {type(exc).__name__}", file=sys.stderr)
        return 2
    finally:
        engine.dispose()
    if args.checkpoint_file is None:
        print(
            "no external checkpoint file: tail deletion is checked against the table only",
            file=sys.stderr,
        )
    for finding in findings:
        print(finding)
    print(f"{len(findings)} findings", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
