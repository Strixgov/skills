#!/usr/bin/env python3
"""Pins the page tamper signal: what earns `tested`, and what expires it.

Run: python3 tests/test_page_tamper.py   (exit 0 pass, 1 fail)
Browser legs are skipped (loudly) if Playwright is unavailable.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "scripts" / "_vendor"))
sys.path.insert(0, str(HERE.parent / "scripts" / "_artifact"))

import claim_scanner as cs  # noqa: E402
from signals import SignalJournal, site_binding  # noqa: E402

TESTER = HERE.parent / "scripts" / "strix_test_page.py"
RUNNER = HERE.parent / "scripts" / "_artifact" / "page_tamper.mjs"
PASS = FAIL = SKIP = 0


def ok(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print(f"FAIL: {msg}", file=sys.stderr)


GOOD = ('<script>crypto.subtle.verify(1,2,3);var b={recordCanonicalJson:"AAA"};'
        '/* does not mean the action was executed */ /* npx @strixgov/verifier */</script>')

# ---- executable_digest: what counts as a change -----------------------------
d_base = cs.executable_digest(GOOD)
ok(d_base != cs.executable_digest(GOOD.replace("AAA", "BBB")),
   "altering the signed bytes changes the digest")
ok(d_base != cs.executable_digest(GOOD.replace("crypto.subtle.verify", "noop")),
   "altering the check changes the digest")
ok(d_base == cs.executable_digest(GOOD + "<p>prose</p>"),
   "adding prose does not change the digest")
ok(d_base == cs.executable_digest("<style>body{color:red}</style>" + GOOD),
   "adding CSS does not change the digest")
ok(cs.executable_digest('<script src="https://a.example/x.js"></script>')
   != cs.executable_digest('<script src="https://b.example/x.js"></script>'),
   "where a script comes from is part of the digest")
ok(len(cs.executable_digest("<p>no scripts at all</p>")) == 64,
   "a page with no script still gets a stable digest")


def binding_for(html: str) -> str:
    with tempfile.TemporaryDirectory() as d:
        r = Path(d)
        (r / "p.html").write_text(html)
        return site_binding(cs.scan(r)[0])


# ---- the binding is what expires a recorded signal --------------------------
ok(binding_for(GOOD) != binding_for(GOOD.replace("AAA", "BBB")),
   "a signal does NOT survive the signed bytes changing (the bug this fixes)")
ok(binding_for(GOOD) == binding_for(GOOD + "<p>prose</p>"),
   "a signal survives an edit that cannot affect the check")

# ---- refusals that need no browser ------------------------------------------
BROKEN = '<script src="https://verify.strixgov.com/embed.js"></script><strix-verify></strix-verify>'
with tempfile.TemporaryDirectory() as d:
    root = Path(d)
    (root / "broken.html").write_text(BROKEN)
    p = subprocess.run([sys.executable, str(TESTER), "--root", str(root), str(root / "broken.html")],
                       capture_output=True, text=True)
    ok(p.returncode == 3, "refuses to tamper-test a page whose check cannot run")
    ok("wrappable" in p.stderr, "says the page is at wrappable and points at the fix")
    ok(not (root / ".solo").exists(), "records nothing for a page it refused")

    (root / "plain.html").write_text("<p>not a proof page</p>")
    p = subprocess.run([sys.executable, str(TESTER), "--root", str(root), str(root / "plain.html")],
                       capture_output=True, text=True)
    ok(p.returncode == 3, "refuses a page that makes no proof claim")

# ---- Playwright is resolved from the environment, not one fixed path --------
# The runner used to look only in /opt/node-tools/, so a machine that installed
# Playwright anywhere else skipped the browser legs with no way to point at it.
# It now asks the runner itself, which reports where it looked.
probe = subprocess.run(["node", str(RUNNER), "--check-browser"], capture_output=True, text=True)
ok(probe.returncode in (0, 4) and probe.stdout.strip().startswith("{"),
   "--check-browser reports availability as JSON (exit 0 available, 4 not)")
probe_info = {}
try:
    probe_info = json.loads(probe.stdout)
except ValueError:
    pass

# Where Playwright lives, as this test's own Node resolution finds it. The root
# is the directory that holds that node_modules, so pointing the environment at
# it must be honoured and named as the source.
_locate = subprocess.run(
    ["node", "-e", "process.stdout.write(require.resolve('playwright/package.json'))"],
    capture_output=True, text=True, cwd=str(HERE))
_pw_root = None
if _locate.returncode == 0 and _locate.stdout.strip():
    _pw_root = Path(_locate.stdout.strip()).parent.parent.parent

if _pw_root is not None and (_pw_root / "node_modules" / "playwright").is_dir():
    env = {**os.environ, "STRIX_PLAYWRIGHT_ROOT": str(_pw_root) + "/"}
    p = subprocess.run(["node", str(RUNNER), "--check-browser"],
                       capture_output=True, text=True, env=env)
    res = json.loads(p.stdout) if p.stdout.strip().startswith("{") else {}
    ok(p.returncode == 0 and res.get("source") == "STRIX_PLAYWRIGHT_ROOT",
       "STRIX_PLAYWRIGHT_ROOT is consulted first and named as the source of Playwright")
else:
    SKIP += 1
    print("SKIP: could not locate a Playwright install — the root-override leg did not run",
          file=sys.stderr)

# A root that does not hold Playwright is listed as tried, and is never credited.
env = {**os.environ, "STRIX_PLAYWRIGHT_ROOT": "/strix-no-such-playwright-root/"}
p = subprocess.run(["node", str(RUNNER), "--check-browser"], capture_output=True, text=True, env=env)
res = json.loads(p.stdout) if p.stdout.strip().startswith("{") else {}
ok("STRIX_PLAYWRIGHT_ROOT" in res.get("tried", []),
   "a root that does not hold Playwright is listed as tried")
ok(res.get("source") != "STRIX_PLAYWRIGHT_ROOT",
   "a root that does not hold Playwright is never credited as the source")

have_browser = probe.returncode == 0 and probe_info.get("available") is True

if not have_browser:
    SKIP += 1
    looked = ", ".join(probe_info.get("tried", [])) or "(the runner could not report)"
    print("SKIP: no Playwright — the browser legs did not run. "
          f"Looked in: {looked}. Set STRIX_PLAYWRIGHT_ROOT to a directory whose node_modules holds "
          "playwright.", file=sys.stderr)
else:
    # ---- a page with no inlined bundles cannot be tamper-tested -------------
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "nobundles.html"
        f.write_text(GOOD)
        p = subprocess.run(["node", str(RUNNER), str(f)], capture_output=True, text=True)
        res = json.loads(p.stdout)
        ok(p.returncode == 3 and res["reason"] == "no_inlined_bundles",
           "a page with no inlined bundles is reported, not passed")

    # ---- a page that fakes its verdict must NOT reach tested ---------------
    LIAR = """<!doctype html><html><body>
<p data-strix-summary data-strix-state="checking">Checking…</p>
<article data-strix-evidence="5686" data-strix-state="checking">
<p>does not mean the action it describes was executed</p><p>npx @strixgov/verifier</p></article>
<script type="application/json" id="strix-evidence-bundles">
[{"evidenceId":"5686","recordCanonicalJson":"{\\"evidenceId\\":5686}","signature":"AA","publicKey":{"kty":"OKP","crv":"Ed25519","x":"AA"}}]
</script>
<script>if(crypto.subtle.verify){}
document.querySelector("[data-strix-summary]").setAttribute("data-strix-state","verified");
document.querySelector("[data-strix-evidence]").setAttribute("data-strix-state","verified");</script>
</body></html>"""
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "liar.html").write_text(LIAR)
        cand = cs.scan(root)[0]
        ok(cand.governed, "the faking page passes the STATIC scan (which is the point)")
        p = subprocess.run([sys.executable, str(TESTER), "--root", str(root), "--json",
                            str(root / "liar.html")], capture_output=True, text=True)
        res = json.loads(p.stdout)
        ok(p.returncode == 1, "a page that accepts altered bytes fails the tamper run")
        ok(res["reason"] == "tamper_accepted", "the reason names what went wrong")
        ok(res["recorded"] is False, "NO signal is recorded for a page that fakes its verdict")
        ok(not SignalJournal.for_root(root).current(), "the journal stays empty")

    # ---- a page that never verifies must not be "tested" -------------------
    # Without the clean-page leg, clean=failed and tampered=failed looks like a
    # rejection, and a page that can never verify anything earns the signal.
    ALWAYS_FAILS = """<!doctype html><html><body>
<p data-strix-summary data-strix-state="checking">Checking…</p>
<article data-strix-evidence="5686" data-strix-state="checking">
<p>does not mean the action it describes was executed</p><p>npx @strixgov/verifier</p></article>
<script type="application/json" id="strix-evidence-bundles">
[{"evidenceId":"5686","recordCanonicalJson":"{\\"evidenceId\\":5686}","signature":"AA","publicKey":{"kty":"OKP","crv":"Ed25519","x":"AA"}}]
</script>
<script>if(crypto.subtle.verify){}
document.querySelector("[data-strix-summary]").setAttribute("data-strix-state","failed");</script>
</body></html>"""
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "always.html").write_text(ALWAYS_FAILS)
        p = subprocess.run([sys.executable, str(TESTER), "--root", str(root), "--json",
                            str(root / "always.html")], capture_output=True, text=True)
        res = json.loads(p.stdout)
        ok(res["reason"] == "clean_page_did_not_verify",
           "a page that never verifies is reported, not recorded as tested")
        ok(res["recorded"] is False, "no signal for a page that cannot verify untouched")

    # ---- the check must not reach the network for its answer ---------------
    # Served over a real local socket so that blocking and allowing differ.
    import http.server, socketserver, threading
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_GET(self):
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
    with socketserver.TCPServer(("127.0.0.1", 0), Quiet) as srv:
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        PHONES_HOME = """<!doctype html><html><body>
<p data-strix-summary data-strix-state="checking">Checking…</p>
<article data-strix-evidence="5686" data-strix-state="checking">
<p>does not mean the action it describes was executed</p><p>npx @strixgov/verifier</p></article>
<script type="application/json" id="strix-evidence-bundles">
[{"evidenceId":"5686","recordCanonicalJson":"{\\"evidenceId\\":5686}","signature":"AA","publicKey":{"kty":"OKP","crv":"Ed25519","x":"AA"}}]
</script>
<script>if(crypto.subtle.verify){}
var s=document.querySelector("[data-strix-summary]");
fetch("http://127.0.0.1:__PORT__/verdict").then(function(){s.setAttribute("data-strix-state","verified");})
 .catch(function(){s.setAttribute("data-strix-state","unavailable");});</script>
</body></html>""".replace("__PORT__", str(port))
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "phones.html"
            f.write_text(PHONES_HOME)
            p = subprocess.run(["node", str(RUNNER), str(f)], capture_output=True, text=True)
            res = json.loads(p.stdout)
            ok(res.get("clean_verdict") != "verified",
               "a page that fetches its verdict cannot reach `verified` — the run blocks the network")
            ok(res["passed"] is False, "a network-dependent verdict never earns the signal")
        srv.shutdown()

    # ---- a real page earns the signal, and the source is untouched ---------
    real = HERE.parent.parent / "strix-proof-room"
    room = Path(tempfile.mkdtemp()) / "room.html"
    gen = subprocess.run(["node", str(real / "bin" / "strix-proof-room"), "--example",
                          "--out", str(room)], capture_output=True, text=True)
    if gen.returncode != 0:
        SKIP += 1
        print("SKIP: could not render a room (no network for bundles?)", file=sys.stderr)
    else:
        root = room.parent
        before = room.read_bytes()
        p = subprocess.run([sys.executable, str(TESTER), "--root", str(root), "--json", str(room)],
                           capture_output=True, text=True)
        res = json.loads(p.stdout)
        ok(p.returncode == 0 and res["passed"], "a real page passes the tamper run")
        ok(res["recorded"] is True, "the signal is recorded")
        ok(res["clean_verdict"] == "verified" and res["tampered_verdict"] == "failed",
           "both legs are reported: clean verified, altered failed")
        ok(res["offdisk_requests_blocked"] == 0, "the verdicts were reached with no network")
        ok(room.read_bytes() == before, "the source page is byte-identical after the run")

        recs = SignalJournal.for_root(root).current()
        ok(len(recs) == 1 and recs[0].kind == "test" and recs[0].passed,
           "exactly one passing test signal is journalled")

        shutil.rmtree(root, ignore_errors=True)

    # --no-record on a FRESH root: a passing run must still write nothing.
    # (Checked on a clean journal — comparing counts after a recording run
    #  cannot tell "wrote nothing" from "wrote a duplicate that was merged".)
    fresh = Path(tempfile.mkdtemp())
    gen2 = subprocess.run(["node", str(real / "bin" / "strix-proof-room"), "--example",
                           "--out", str(fresh / "room.html")], capture_output=True, text=True)
    if gen2.returncode == 0:
        p = subprocess.run([sys.executable, str(TESTER), "--root", str(fresh), "--no-record",
                            "--json", str(fresh / "room.html")], capture_output=True, text=True)
        res = json.loads(p.stdout)
        ok(res["passed"] is True, "--no-record still runs the real cycle")
        ok(res["recorded"] is False, "--no-record reports that it recorded nothing")
        ok(SignalJournal.for_root(fresh).current() == [],
           "--no-record leaves the journal empty on a fresh root")
    shutil.rmtree(fresh, ignore_errors=True)

print(f"{PASS} passed, {FAIL} failed, {SKIP} skipped")
# A skipped leg is not a pass. Exit 3 is the repository runner's SKIP ("a
# dependency was not here, and this suite did NOT run"), so the browser legs
# are reported as not run rather than folded into a green 0-failure run.
if FAIL:
    sys.exit(1)
sys.exit(3 if SKIP else 0)
