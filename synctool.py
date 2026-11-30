#!/usr/bin/env python3
"""A small command-line Firefox Sync client.

Uses tokenserver (Hawk) credentials (see --login) to upload or download a
file to/from a named Sync collection. Confirms that the
Sync storage API creates collections on first write and accepts client-defined
payloads. The file is encrypted client-side (scrypt + AES-256-GCM) with a
passphrase you provide. Uses your own account and storage quota.

Env vars: SYNC_CREDS (credentials file, default creds.json),
SYNC_SECRET (encryption passphrase, otherwise prompted).
"""

import argparse
import base64
import getpass
import json
import os
import sys
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from requests.exceptions import HTTPError
from syncclient import client as sc

import ui

MAX_ID_BASE = 48
CHUNK_CHARS = 200_000
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1


def sanitize_id(name):
    base = os.path.basename(name)
    out = "".join(c if 0x20 <= ord(c) < 0x7F and c != "/" else "_" for c in base)
    return out[:MAX_ID_BASE] or "file"


def derive_key(passphrase, salt):
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(
        passphrase.encode("utf-8")
    )


def encrypt(passphrase, data):
    salt, nonce = os.urandom(16), os.urandom(12)
    ct = AESGCM(derive_key(passphrase, salt)).encrypt(nonce, data, None)
    return base64.b64encode(salt + nonce + ct).decode("ascii")


def decrypt(passphrase, b64):
    blob = base64.b64decode(b64)
    salt, nonce, ct = blob[:16], blob[16:28], blob[28:]
    return AESGCM(derive_key(passphrase, salt)).decrypt(nonce, ct, None)


def get_passphrase():
    return os.environ.get("SYNC_SECRET") or getpass.getpass("Encryption passphrase: ")


CRED_KEYS = ("uid", "api_endpoint", "hashalg", "id", "key")


def _no_content_hash(client):
    # syncclient builds HawkAuth with always_hash_content=True, which makes
    # mohawk refuse to sign bodyless GET requests. Hawk content hashing is
    # optional for the storage server, so disable it.
    client.auth.always_hash_content = False
    return client


DEFAULT_CREDS = "creds.json"


def creds_file(path=None):
    return path or os.environ.get("SYNC_CREDS") or DEFAULT_CREDS


def connect(creds_path=None):
    # Tokenserver Hawk credentials, as written by --login.
    creds_path = creds_file(creds_path)
    try:
        with open(creds_path) as f:
            creds = json.load(f)
    except FileNotFoundError:
        ui.fatal("No credentials file (%s)." % creds_path,
                 "Run ./synctool.py --login to create it.")
    except ValueError:
        ui.fatal("Credentials file %s is not valid JSON." % creds_path,
                 "Run ./synctool.py --login to create a fresh one.")
    missing = [k for k in CRED_KEYS if k not in creds]
    if missing:
        ui.fatal("Credentials file %s is missing keys: %s"
                 % (creds_path, ", ".join(missing)),
                 "Run ./synctool.py --login to create a fresh one.")
    ui.info("Using credentials for uid %s" % ui.bold(creds["uid"], sys.stderr))
    return _no_content_hash(sc.SyncClient(**{k: creds[k] for k in CRED_KEYS}))


def manifest_id(base):
    return "%s__manifest" % base


def upload(client, collection, path):
    with open(path, "rb") as f:
        data = f.read()
    b64 = encrypt(get_passphrase(), data)
    base = sanitize_id(path)
    chunks = [b64[i:i + CHUNK_CHARS] for i in range(0, len(b64), CHUNK_CHARS)] or [""]
    for i, chunk in enumerate(chunks):
        client.put_record(collection, {"id": "%s__%d" % (base, i), "payload": chunk})
    client.put_record(collection, {
        "id": manifest_id(base),
        "payload": json.dumps({"name": os.path.basename(path),
                               "size": len(data), "chunks": len(chunks)}),
    })
    ui.ok("Uploaded %s to collection %s (%s, %d chunk(s))"
          % (ui.bold(os.path.basename(path), sys.stderr), ui.bold(collection, sys.stderr),
             human_size(len(data)), len(chunks)))


def download(client, collection, name, path):
    base = sanitize_id(name)
    try:
        manifest = json.loads(client.get_record(collection, manifest_id(base))["payload"])
    except HTTPError:
        ui.fatal("No file named %r in collection %r." % (base, collection),
                 "Use --list to see the stored files.")
    b64 = "".join(
        client.get_record(collection, "%s__%d" % (base, i))["payload"]
        for i in range(manifest["chunks"])
    )
    try:
        data = decrypt(get_passphrase(), b64)
    except InvalidTag:
        ui.fatal("Decryption failed: wrong passphrase (or corrupted data).")
    if len(data) != manifest["size"]:
        ui.warn("Size mismatch (got %d, expected %d)."
                % (len(data), manifest["size"]))
    with open(path, "wb") as f:
        f.write(data)
    ui.ok("Downloaded %s (%s) to %s"
          % (ui.bold(manifest["name"], sys.stderr), human_size(len(data)),
             ui.bold(path, sys.stderr)))


def record_ids(client, collection):
    # full=False: only ids, not the (large) encrypted payloads.
    try:
        return client.get_records(collection, full=False)
    except HTTPError as e:
        ui.fatal("Could not list collection %r: %s" % (collection, e),
                 *(["Credentials expired? Run ./synctool.py --login."]
                   if e.response is not None and e.response.status_code == 401 else []))


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024


def list_records(client, collection):
    suffix = manifest_id("")
    ids = [rid for rid in record_ids(client, collection) if rid.endswith(suffix)]
    files = []
    for i in range(0, len(ids), 100):  # server accepts at most 100 ids per query
        for rec in client.get_records(collection, ids=ids[i:i + 100]):
            try:
                m = json.loads(rec["payload"])
            except ValueError:
                continue
            files.append((m.get("name", rec["id"][:-len(suffix)]),
                          m.get("size", 0), rec.get("modified", 0)))
    if not files:
        ui.info("No files in collection %r." % collection)
        return
    files.sort(key=lambda f: f[2])
    width = max(len(f[0]) for f in files)
    for name, size, modified in files:
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(modified))
        print("%s  %s  %s" % (ui.bold("%-*s" % (width, name)),
                              ui.cyan("%10s" % human_size(size)), ui.dim(when)))


def delete(client, collection, name):
    base = sanitize_id(name)
    deleted = 0
    for rid in record_ids(client, collection):
        if rid == manifest_id(base) or rid.startswith(base + "__"):
            client.delete_record(collection, rid)
            deleted += 1
    if deleted:
        ui.ok("Deleted %s (%d record(s))" % (ui.bold(base, sys.stderr), deleted))
    else:
        ui.warn("Nothing to delete: no file named %r." % base)


def login(creds_path, firefox=None, profile=None):
    import fxlogin
    token = fxlogin.fetch_credentials(firefox=firefox,
                                      profile=profile or fxlogin.DEFAULT_PROFILE)
    creds = {"uid": token["uid"], "api_endpoint": token["api_endpoint"],
             "hashalg": "sha256", "id": token["id"], "key": token["key"]}
    fd = os.open(creds_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(creds, f, indent=2)
        f.write("\n")
    ui.ok("Wrote credentials to %s (valid for ~%d minutes)"
          % (ui.bold(creds_path, sys.stderr), (token.get("duration") or 0) // 60))


def main():
    p = argparse.ArgumentParser(description="Command-line Firefox Sync client.")
    p.add_argument("-c", "--collection", help="collection name")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--login", action="store_true",
                   help="open Firefox, sign in, and write the credentials file")
    g.add_argument("-f", "--upload", metavar="FILE", help="file to upload")
    g.add_argument("-d", "--download", metavar="FILE", help="path to download to")
    g.add_argument("--list", action="store_true", help="list stored files")
    g.add_argument("--del", dest="delete", metavar="NAME", help="delete a stored file")
    p.add_argument("--creds", metavar="FILE",
                   help="credentials file written by --login "
                        "(default: $SYNC_CREDS or creds.json)")
    p.add_argument("--firefox", metavar="PATH",
                   help="Firefox binary for --login (default: auto-detect)")
    p.add_argument("--profile", metavar="DIR",
                   help="Firefox profile dir for --login "
                        "(default: ~/.synctool/firefox-profile)")
    p.add_argument("-n", "--name", metavar="NAME",
                   help="name of the stored file to fetch (required with -d)")
    args = p.parse_args()
    if args.login:
        login(creds_file(args.creds), args.firefox, args.profile)
        return
    if not args.collection:
        p.error("-c/--collection is required")
    if args.download and not args.name:
        p.error("--name is required with -d/--download")

    client = connect(args.creds)
    if args.upload:
        upload(client, args.collection, args.upload)
    elif args.download:
        download(client, args.collection, args.name, args.download)
    elif args.list:
        list_records(client, args.collection)
    elif args.delete:
        delete(client, args.collection, args.delete)


if __name__ == "__main__":
    main()
