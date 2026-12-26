# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""try-maa.py TREE: the check of Microsoft's token in the two Azure kits (02f), its own Python, run on every recorded
token with the packages installed here. What a record cannot give is put in its place: the keys come from the record by
a server on this machine, and a token's last hour, long past, is not asked of it. A token changed in one place has to
be refused by the same code."""
import base64, http.server, json, pathlib, re, subprocess, sys, tempfile, threading
import cryptography, jwt

tree = pathlib.Path(sys.argv[1]).resolve()
print("python", sys.version.split()[0], "pyjwt", jwt.__version__, "cryptography", cryptography.__version__)
bad = tried = 0


def step(kit):
    text = (tree / f"scripts/hardware-test/{kit}/scripts/02f-capture-maa-jwt.sh").read_text()
    parts = [p for p in re.findall(r"python3 - <<'PYEOF'[^\n]*\n(.*?)\nPYEOF\n", text, re.S) if "import jwt" in p]
    assert len(parts) == 1, (kit, len(parts))
    return parts[0]


def serve(keys):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(keys)

        def log_message(self, *a):
            pass
    s = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


for kit in ("azure-sev-snp", "azure-sgx"):
    code = step(kit)
    for old, new in ((r'jwks_url = [^\n]*', 'jwks_url = sys.argv[1]'), (r'"verify_exp": True', '"verify_exp": False')):
        code, n = re.subn(old, lambda _: new, code)
        assert n == 1, (kit, old, n)
    for token in sorted((tree / f"scripts/hardware-test/{kit}/evidence").rglob("15-maa-jwt.txt")):
        keys = token.with_name("18-maa-signing-certs.json")
        if not keys.exists():
            print("no keys beside", token.relative_to(tree)); continue
        s = serve(keys.read_bytes())
        whole = token.read_text().strip()
        head, body, sig = whole.split(".")
        raw = bytearray(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4))); raw[7] ^= 1
        changed = ".".join((head, body, base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()))
        for name, t, want in (("as recorded", whole, 0), ("its signature changed", changed, 1)):
            with tempfile.TemporaryDirectory() as d:
                (pathlib.Path(d) / "15-maa-jwt.txt").write_text(t + "\n")
                r = subprocess.run([sys.executable, "-", f"http://127.0.0.1:{s.server_port}/certs"], input=code, cwd=d, capture_output=True, text=True)
            tried += 1
            said = [l for l in (r.stdout + r.stderr).splitlines() if "signature" in l or "Error" in l or "✗" in l]
            good = r.returncode == want and any(("signature VALID" if want == 0 else "signature INVALID") in l for l in said)
            bad += not good
            print("ok  " if good else "BAD ", kit, token.parts[-4], name, "rc", r.returncode, said[:2])
        s.shutdown()
print(f"{tried} tried, {bad} not as they should be")
sys.exit(1 if bad or not tried else 0)
