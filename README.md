# synctool

Command-line Firefox Sync client. Uses tokenserver (Hawk) credentials to
upload/download a file to/from a named Sync collection.

Proof-of-concept to confirm two properties of the Sync storage API while
reviewing the service's own behaviour:

1. Collections are created on first write (no create endpoint, no server-side
   allowlist of collection names, only the `[a-zA-Z0-9._-]{1,32}` regex).
2. The server stores client-defined payloads it cannot interpret.

The file is encrypted client-side (scrypt key + AES-256-GCM) with a passphrase
you provide, independent of Firefox's sync crypto. Uses your own FxA account and
your own Sync storage quota.

## Setup

    python3 -m venv .venv
    . .venv/bin/activate
    pip install -r requirements.txt

## Credentials

The tool needs a JSON credentials file with tokenserver Hawk credentials
(see `creds.example.json`). The easy way to get one:

    ./synctool.py --login

This opens a Firefox window (driven via Marionette, with its own profile in
`~/.synctool/firefox-profile`). Sign in to your Mozilla account there; once
the sign-in is confirmed, the window closes and `creds.json` is written.
The FxA session stays in that profile, so later runs of `--login` just
refresh the token and close the window without asking again.

The token expires after about an hour: when requests start failing with 401,
run `./synctool.py --login` again.

Options: `--creds FILE` (or `SYNC_CREDS`) chooses where the file is written
and read (default `creds.json` in the current directory),
`--firefox PATH` (or `FIREFOX`) chooses the Firefox binary, `--profile DIR`
chooses the profile directory.

## Use

    ./synctool.py --login       # once per hour, writes creds.json

    export SYNC_SECRET=...      # client-side encryption passphrase (or prompted)

    ./synctool.py -c mydrop -f secret.pdf                  # upload
    ./synctool.py -c mydrop --name secret.pdf -d out.pdf   # download
    ./synctool.py -c mydrop --list                         # list stored files
    ./synctool.py -c mydrop --del secret.pdf               # delete

Large files are split into ~200 KB base64 chunks (`name__0`, `name__1`, ...)
plus a `name__manifest` record holding the original name, size and chunk count.
Download looks up records by `--name`, which must match the base name used at
upload; the `-d` path only sets where the file is written locally.

`--list` reads only the manifests and prints one line per stored file (name,
size, upload time), e.g.:

    README.md      3.5 KB  2026-11-30 21:53

`--del NAME` removes the file's manifest and all its chunks.

Output is colored when writing to a terminal; set `NO_COLOR=1` to disable it.

## How it works

1. `--login` starts Firefox with `-marionette -remote-allow-system-access`,
   opens the FxA sign-in page and, once the account is verified, calls
   Firefox's own `Weave.Service.identity._ensureValidToken()` in chrome
   context to get a fresh tokenserver token (OAuth `oldsync` token + key ID,
   exchanged at the tokenserver by Firefox itself).
2. The Hawk credentials from the credentials file are used to sign requests
   to the storage node at `api_endpoint`.
3. Records are written with `PUT /storage/<collection>/<id>`; the collection is
   created implicitly on the first write.
4. Records are read back with `GET /storage/<collection>/<id>` and decrypted
   locally.

## Caveats

- There is no direct email/password login: the FxA edge returns HTTP 406 to
  non-browser clients, so the sign-in goes through a real Firefox (`--login`).
- `--login` relies on Firefox internals (`_ensureValidToken`, `gSync`), so it
  may need adjusting if those change.
- For authorized security research on your own account only.
