"""Obtain Sync tokenserver credentials by driving a real Firefox via Marionette.

Firefox is started with a dedicated profile (kept between runs, so the FxA
login is only needed the first time) and Marionette enabled. The user signs in
on the normal FxA page in that window; once the account is signed in and
verified, the script asks Firefox's own Sync auth manager for a fresh
tokenserver token and returns it in the creds-file format.

Talks the Marionette wire protocol directly (length-prefixed JSON over TCP),
so it needs neither geckodriver nor any extra Python package.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import time

import ui

DEFAULT_PROFILE = os.path.expanduser("~/.synctool/firefox-profile")
LOGIN_TIMEOUT = 15 * 60
POLL_INTERVAL = 2

# Prefs written to the profile's user.js on every start.
PREFS = {
    # Marionette's "recommended prefs" point identity.fxaccounts.auth.uri at a
    # dummy server, which would break the login. Turn them off.
    "remote.prefs.recommended": False,
    # Pick a free port; Firefox writes it to <profile>/MarionetteActivePort.
    "marionette.port": 0,
    "browser.shell.checkDefaultBrowser": False,
    "browser.startup.homepage_override.mstone": "ignore",
    "browser.aboutwelcome.enabled": False,
    "datareporting.policy.dataSubmissionPolicyBypassNotification": True,
    # This profile only exists to hold the FxA session: don't pull the
    # account's data into it.
    "services.sync.engine.addons": False,
    "services.sync.engine.addresses": False,
    "services.sync.engine.bookmarks": False,
    "services.sync.engine.creditcards": False,
    "services.sync.engine.history": False,
    "services.sync.engine.passwords": False,
    "services.sync.engine.prefs": False,
    "services.sync.engine.tabs": False,
}

# Runs in chrome context. Reports the FxA state and, when signed in, returns a
# freshly fetched tokenserver token. arguments[0]: open the FxA login page if
# signed out.
STATUS_SCRIPT = r"""
const [openLogin, done] = arguments;
(async () => {
  const { Weave } = ChromeUtils.importESModule(
    "resource://services-sync/main.sys.mjs");
  const auth = Weave.Service.identity;
  const user = await auth.getSignedInUser();
  if (!user) {
    if (openLogin) {
      const win = Services.wm.getMostRecentWindow("navigator:browser");
      await win.gSync.openFxAEmailFirstPage("synctool");
    }
    return { state: "signed_out" };
  }
  if (!user.verified) {
    return { state: "unverified", email: user.email };
  }
  try {
    const t = await auth._ensureValidToken(true);
    return {
      state: "ok",
      email: user.email,
      token: { uid: t.uid, api_endpoint: t.endpoint, id: t.id, key: t.key,
               duration: t.duration },
    };
  } catch (e) {
    return { state: "error", email: user.email, error: String(e) };
  }
})().then(done, e => done({ state: "error", error: String(e) }));
"""


def find_firefox(explicit=None):
    candidates = [explicit, os.environ.get("FIREFOX")]
    if sys.platform == "darwin":
        candidates.append("/Applications/Firefox.app/Contents/MacOS/firefox")
    candidates += [shutil.which("firefox")]
    for c in candidates:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    ui.fatal("Firefox not found.", "Pass --firefox PATH or set FIREFOX.")


class Marionette:
    def __init__(self, port, host="127.0.0.1"):
        self.sock = socket.create_connection((host, port), timeout=60)
        self.buf = b""
        self.msg_id = 0
        self._read()  # handshake: {"applicationType": ..., "marionetteProtocol": 3}

    def _recv(self):
        data = self.sock.recv(65536)
        if not data:
            raise ConnectionError("Marionette connection closed")
        self.buf += data

    def _read(self):
        # Wire format: "<length>:<json>"
        while b":" not in self.buf:
            self._recv()
        length, _, rest = self.buf.partition(b":")
        length = int(length)
        while len(rest) < length:
            self._recv()
            rest = self.buf.partition(b":")[2]
        self.buf = rest[length:]
        return json.loads(rest[:length])

    def send(self, command, params=None):
        self.msg_id += 1
        body = json.dumps([0, self.msg_id, command, params or {}]).encode()
        self.sock.sendall(b"%d:%s" % (len(body), body))
        while True:
            msg = self._read()
            if msg[0] == 1 and msg[1] == self.msg_id:
                _, _, error, result = msg
                if error:
                    raise RuntimeError("%s: %s" % (error.get("error"), error.get("message")))
                return result

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def _write_prefs(profile):
    os.makedirs(profile, exist_ok=True)
    with open(os.path.join(profile, "user.js"), "w") as f:
        for k, v in PREFS.items():
            f.write("user_pref(%s, %s);\n" % (json.dumps(k), json.dumps(v)))


def _wait_for_port(proc, port_file, timeout=60):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            ui.fatal("Firefox exited early (code %s)." % proc.returncode,
                     "Is another Firefox already using this profile?")
        try:
            with open(port_file) as f:
                port = int(f.read().strip())
            return port
        except (OSError, ValueError):
            time.sleep(0.3)
    ui.fatal("Timed out waiting for Marionette to start.")


def fetch_credentials(firefox=None, profile=DEFAULT_PROFILE, timeout=LOGIN_TIMEOUT):
    firefox = find_firefox(firefox)
    _write_prefs(profile)
    port_file = os.path.join(profile, "MarionetteActivePort")
    if os.path.exists(port_file):
        os.remove(port_file)

    env = dict(os.environ, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS="1")
    proc = subprocess.Popen(
        [firefox, "-marionette", "-remote-allow-system-access",
         "-no-remote", "-new-instance", "-profile", profile],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    m = None
    try:
        port = _wait_for_port(proc, port_file)
        m = Marionette(port)
        m.send("WebDriver:NewSession", {"capabilities": {}})
        m.send("Marionette:SetContext", {"value": "chrome"})
        m.send("WebDriver:SetTimeouts", {"script": 120_000})

        deadline = time.time() + timeout
        opened = False
        last = None
        while time.time() < deadline:
            res = m.send("WebDriver:ExecuteAsyncScript",
                         {"script": STATUS_SCRIPT, "args": [not opened]})["value"]
            state = res.get("state")
            if state == "signed_out":
                opened = True
            if state == "ok":
                ui.ok("Signed in as %s" % ui.bold(res.get("email"), sys.stderr))
                return res["token"]
            if state != last:
                last = state
                if state == "signed_out":
                    ui.info("Sign in to your Mozilla account in the Firefox window ...")
                elif state == "unverified":
                    ui.info("Waiting for sign-in confirmation (check your email) ...")
                elif state == "error":
                    ui.info("Signed in, waiting for Sync keys/token ...")
                    ui.hint(res.get("error") or "")
            time.sleep(POLL_INTERVAL)
        ui.fatal("Timed out waiting for sign-in.")
    finally:
        if m:
            try:
                m.send("Marionette:Quit", {"flags": ["eForceQuit"]})
            except Exception:
                pass
            m.close()
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
