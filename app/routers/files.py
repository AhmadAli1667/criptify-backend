"""
File routes.
Upload:   hash -> sign -> AES-encrypt -> store. The file never leaves the server unencrypted
          except through an authorised download or preview.
Download: owner, or a user with a valid download token (one download only).
Preview:  owner, or a user with a valid preview token. Shown in the app's viewer, never saved.
Both:     decrypt -> re-hash -> verify signature.
"""
from urllib.parse import quote
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Response, UploadFile

from app.core.auth import current_user
from app.core.config import BUCKET, MAX_TIER, MAX_UPLOAD_BYTES
from app.core.db import supabase
from app.crypto import aes
from app.crypto.encoding import from_b64, to_b64
from app.crypto.hashing import sha256
from app.crypto.rsa_keys import unwrap_key, wrap_key
from app.crypto.signatures import sign, verify
from app.services import audit, suspicious, tokens
from app.services.keys import user_private_key
from app.services.preview import can_preview
from app.services.lookup import get_row

router = APIRouter(prefix="/files", tags=["files"])


@router.get("")
def list_files(user=Depends(current_user)):
    """Everyone sees file names. Owners are hidden; only 'mine' is shown."""
    rows = (
        supabase.table("files").select("id, name, mime_type, size, owner_id, created_at")
        .order("created_at", desc=True).execute().data
    )
    return [
        {**{k: v for k, v in f.items() if k != "owner_id"}, "mine": f["owner_id"] == user["id"]}
        for f in rows
    ]


@router.post("")
def upload(file: UploadFile, user=Depends(current_user)):
    # Plain def: runs on a worker thread, so a large upload never blocks other requests.
    data = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, f"File too large (max {MAX_UPLOAD_BYTES // 1024 // 1024} MB)")
    digest = sha256(data)
    signature = sign(user_private_key(user), digest.encode())

    key = aes.new_key()
    path = f"{uuid4()}.bin"
    supabase.storage.from_(BUCKET).upload(
        path, aes.encrypt(key, data), {"content-type": "application/octet-stream"}
    )

    saved = supabase.table("files").insert({
        "owner_id": user["id"],
        "name": file.filename,
        "mime_type": file.content_type or "application/octet-stream",
        "size": len(data),
        "storage_path": path,
        "sha256": digest,
        "signature": to_b64(signature),
        "wrapped_key": to_b64(wrap_key(key)),
    }).execute().data[0]

    audit.log("UPLOAD", user["id"], saved["id"], file.filename)
    return {"id": saved["id"], "name": saved["name"]}


def check_access(f: dict, user: dict, token: str | None, mode: str) -> dict | None:
    """Owner always passes. Anyone else needs a live token for a request of this mode."""
    if f["owner_id"] == user["id"]:
        return None
    r = tokens.request_for(token, f["id"], user["id"]) if token else None
    if not r:
        audit.log("INVALID_TOKEN", user["id"], f["id"])
        suspicious.check(user["id"])
        raise HTTPException(403, "A valid access token is required")
    if r["access_mode"] != mode:
        raise HTTPException(403, f"This access is for {r['access_mode']} only")
    return r


def open_file(f: dict, user: dict, action: str):
    """Decrypt, re-hash and verify the signature. Returns the data and the check headers."""
    blob = supabase.storage.from_(BUCKET).download(f["storage_path"])
    try:
        data = aes.decrypt(unwrap_key(from_b64(f["wrapped_key"])), blob)
    except Exception:
        audit.log("INTEGRITY_FAILED", user["id"], f["id"], "Decryption failed, file was altered")
        raise HTTPException(409, "File was tampered with")

    hash_ok = sha256(data) == f["sha256"]
    owner = get_row("profiles", f["owner_id"])
    signature_ok = verify(owner["public_key"], f["sha256"].encode(), from_b64(f["signature"]))

    result = f"hash {'ok' if hash_ok else 'MISMATCH'}, signature {'valid' if signature_ok else 'INVALID'}"
    audit.log(action if hash_ok and signature_ok else "INTEGRITY_FAILED", user["id"], f["id"], result)
    return data, {
        "X-Integrity": "ok" if hash_ok else "mismatch",
        "X-Signature": "valid" if signature_ok else "invalid",
    }


@router.get("/{file_id}/download")
def download(file_id: str, user=Depends(current_user), x_access_token: str | None = Header(None)):
    f = get_row("files", file_id)
    r = check_access(f, user, x_access_token, "download")
    if r and not tokens.use_once(r["id"]):
        raise HTTPException(410, "Already downloaded. Request the file again for another copy.")

    data, checks = open_file(f, user, "DOWNLOAD")
    return Response(data, media_type=f["mime_type"], headers={
        **checks, "Content-Disposition": f"attachment; filename*=UTF-8''{quote(f['name'])}",
    })


@router.get("/{file_id}/preview")
def preview(file_id: str, user=Depends(current_user), x_access_token: str | None = Header(None)):
    f = get_row("files", file_id)
    if not can_preview(f["mime_type"]):
        raise HTTPException(400, "This file type cannot be previewed")
    check_access(f, user, x_access_token, "preview")

    data, checks = open_file(f, user, "PREVIEW")
    return Response(data, media_type=f["mime_type"], headers={
        **checks, "Content-Disposition": "inline", "Cache-Control": "no-store",
    })


@router.get("/{file_id}/audit")
def file_audit(file_id: str, user=Depends(current_user)):
    """A file's full history. Owner or admin only."""
    f = get_row("files", file_id)
    if f["owner_id"] != user["id"] and user["tier"] < MAX_TIER:
        raise HTTPException(403, "Only the owner or an admin can view this")
    return (
        supabase.table("audit_logs").select("*, profiles(email), files(name)")
        .eq("file_id", file_id).order("created_at", desc=True).execute().data
    )
