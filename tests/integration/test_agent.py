# SPDX-License-Identifier: GPL-3.0-only
"""The agent end to end: a real socket, a SoftHSM token standing in for the
card, scripted dialogs, and a local mTLS server standing in for the RFB.

Needs softhsm2-util, pkcs11-tool and openssl. Run with `make integration`.
"""

import base64
import ctypes
import gzip
import http.client
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
AGENT = os.environ.get("AGENT_BIN", os.path.join(ROOT, "build", "nfse-agent-test"))
NFSE_DIR = os.environ.get("NFSE_DIR", os.path.join(ROOT, "..", "libnfse"))
NFSE_LIB = os.environ.get("NFSE_LIB", os.path.join(NFSE_DIR, "target", "debug"))
ORIGIN = "https://cascalho.example"
PIN = "1234"
CNPJ = "12345678000195"
OTHER_CNPJ = "11222333000181"


def softhsm_module():
    for p in [os.environ.get("SOFTHSM_MODULE", ""),
              "/usr/lib/softhsm/libsofthsm2.so",
              "/opt/homebrew/lib/softhsm/libsofthsm2.so",
              "/usr/local/lib/softhsm/libsofthsm2.so"]:
        if p and os.path.exists(p):
            return p
    return None


def run(cwd, *args):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True,
                   env=dict(os.environ, SOFTHSM2_CONF=os.path.join(cwd, "softhsm2.conf")))


CA_CONF = """[ca]
default_ca = test
[test]
dir = {d}
database = {d}/index.txt
serial = {d}/serial
new_certs_dir = {d}
certificate = {d}/ca.pem
private_key = {d}/ca.key
default_md = sha256
policy = anything
unique_subject = no
copy_extensions = none
[anything]
commonName = supplied
countryName = optional
"""


def make_token(d):
    """A test CA; on a SoftHSM token, a valid certificate of CNPJ (key 01),
    one of another CNPJ (02) and an expired one of CNPJ (03); and a server
    certificate for localhost."""
    os.makedirs(os.path.join(d, "tokens"))
    with open(os.path.join(d, "softhsm2.conf"), "w") as f:
        f.write(f"directories.tokendir = {d}/tokens\n")
    with open(os.path.join(d, "ca.conf"), "w") as f:
        f.write(CA_CONF.format(d=d))
    open(os.path.join(d, "index.txt"), "w").close()
    with open(os.path.join(d, "serial"), "w") as f:
        f.write("01\n")
    run(d, "softhsm2-util", "--init-token", "--free", "--label", "A3-TEST",
        "--pin", PIN, "--so-pin", "5678")
    with open(os.path.join(d, "client.ext"), "w") as f:
        f.write("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,"
                "nonRepudiation,keyEncipherment\nextendedKeyUsage=clientAuth\n")
    with open(os.path.join(d, "server.ext"), "w") as f:
        f.write("basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,"
                "keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n")
    run(d, "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key",
        "-subj", "/CN=Test CA", "-days", "2", "-out", "ca.pem",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    certs = [("k01", f"/C=BR/CN=EMPRESA TESTE:{CNPJ}", "client", None),
             ("k02", f"/C=BR/CN=OUTRA EMPRESA:{OTHER_CNPJ}", "client", None),
             ("k03", f"/C=BR/CN=EMPRESA TESTE:{CNPJ}", "client", ("20200101000000Z", "20210101000000Z")),
             ("server", "/CN=localhost", "server", None)]
    for name, subject, ext, dates in certs:
        run(d, "openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key",
            "-subj", subject, "-out", f"{name}.csr")
        start, end = dates or ("20200101000000Z", time.strftime("%Y%m%d%H%M%SZ", time.gmtime(time.time() + 2 * 86400)))
        run(d, "openssl", "ca", "-batch", "-config", "ca.conf", "-in", f"{name}.csr",
            "-startdate", start, "-enddate", end, "-extfile", f"{ext}.ext", "-out", f"{name}.pem",
            "-notext")
    for key_id, name in [("01", "k01"), ("02", "k02"), ("03", "k03")]:
        run(d, "openssl", "pkey", "-in", f"{name}.key", "-outform", "DER", "-out", f"{name}.key.der")
        run(d, "openssl", "x509", "-in", f"{name}.pem", "-outform", "DER", "-out", f"{name}.der")
        for file, kind in [(f"{name}.key.der", "privkey"), (f"{name}.der", "cert")]:
            run(d, "pkcs11-tool", "--module", softhsm_module(), "--login", "--pin", PIN,
                "--write-object", file, "--type", kind, "--id", key_id, "--label", name)
    run(d, "openssl", "x509", "-in", "k01.pem", "-pubkey", "-noout", "-out", "k01.pub")


def unsigned_dps(n_dps="42"):
    """An unsigned DPS built by libnfse, as the server would build it."""
    lib = ctypes.CDLL(os.path.join(NFSE_LIB, "libnfse.dylib" if os.uname().sysname == "Darwin"
                                   else "libnfse.so"))
    lib.nfse_build_dps.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.nfse_free.argtypes = [ctypes.c_void_p]
    with open(os.path.join(NFSE_DIR, "nfse", "tests", "fixtures", "nfse-ibscbs.xml")) as f:
        reuse = f.read()
    req = json.dumps({"environment": "staging", "serie": "2026", "n_dps": n_dps,
                      "reuse_xml": reuse}).encode()
    out = ctypes.c_void_p()
    code = lib.nfse_build_dps(req, ctypes.byref(out))
    resp = json.loads(ctypes.string_at(out).decode())
    lib.nfse_free(out)
    assert code == 0, resp
    return resp["id"], resp["xml"]


def gz(text):
    return base64.b64encode(gzip.compress(text.encode())).decode()


class Rfb(http.server.BaseHTTPRequestHandler):
    """Sefin and ADN. mode: "issue" issues K1; "reject" rejects; "down"
    answers 503 to every submission; "silent" issues K1 but answers 503."""
    mode = "issue"
    issued = {}  # DPS id -> chave
    seen = []

    def log_message(self, *args):
        pass

    def _send(self, status, ctype, body):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        Rfb.seen.append(("POST", self.path, self.connection.getpeercert() is not None, body))
        dps = gzip.decompress(base64.b64decode(json.loads(body)["dpsXmlGZipB64"])).decode()
        dps_id = dps.split('Id="', 1)[1].split('"', 1)[0]
        if Rfb.mode == "reject":
            self._send(400, "application/json", b'{"erros":[{"codigo":"E0004","descricao":"Id"}]}')
            return
        if Rfb.mode == "down":
            self._send(503, "text/plain", b"busy")
            return
        Rfb.issued[dps_id] = "K1"
        if Rfb.mode == "silent":
            self._send(503, "text/plain", b"busy")
            return
        self._send(201, "application/json",
                   json.dumps({"chaveAcesso": "K1", "nfseXmlGZipB64": gz("<NFSe>K1</NFSe>")}).encode())

    def do_GET(self):
        Rfb.seen.append(("GET", self.path, True, b""))
        if self.path.startswith("/SefinNacional/dps/"):
            chave = Rfb.issued.get(self.path.rsplit("/", 1)[1])
            if chave:
                self._send(200, "application/json", json.dumps({"chaveAcesso": chave}).encode())
            else:
                self._send(404, "application/json", b"{}")
        elif self.path == "/SefinNacional/nfse/K1":
            self._send(200, "application/json", json.dumps({"nfseXmlGZipB64": gz("<NFSe>K1</NFSe>")}).encode())
        elif self.path == "/danfse/K1":
            self._send(200, "application/pdf", b"%PDF-1.4 test")
        elif self.path == "/parametrizacao/3106200/01.01.01.001/2026-12-01/aliquota":
            self._send(200, "application/json", json.dumps({
                "aliquotas": {"01.01.01.001": [{"Incidencia": "SIM", "Aliq": 5.0, "DtIni": "2023-01-02T00:00:00",
                                                "DtFim": None}]},
                "mensagem": "Alíquotas recuperadas com sucesso."}).encode())
        elif self.path == "/parametrizacao/3106200/convenio":
            self._send(200, "application/json", json.dumps({
                "parametrosConvenio": {"aderenteAmbienteNacional": 1, "aderenteEmissorNacional": 1},
                "mensagem": "ok"}).encode())
        elif self.path.startswith("/parametrizacao/"):
            self._send(404, "application/json", json.dumps({"aliquotas": None, "mensagem": "Sem alíquota."}).encode())
        else:
            self._send(404, "text/plain", b"")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(softhsm_module() and shutil.which("pkcs11-tool") and shutil.which("openssl"),
                     "SoftHSM, pkcs11-tool or openssl missing")
class AgentTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        make_token(cls.dir)
        os.environ["SOFTHSM2_CONF"] = os.path.join(cls.dir, "softhsm2.conf")

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(cls.dir, "server.pem"), os.path.join(cls.dir, "server.key"))
        ctx.load_verify_locations(os.path.join(cls.dir, "ca.pem"))
        ctx.verify_mode = ssl.CERT_REQUIRED
        cls.rfb = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Rfb)
        cls.rfb.socket = ctx.wrap_socket(cls.rfb.socket, server_side=True)
        threading.Thread(target=cls.rfb.serve_forever, daemon=True).start()
        base = f"https://localhost:{cls.rfb.server_address[1]}"

        cls.port = free_port()
        cls.log = os.path.join(cls.dir, "dialogs.log")
        cls.data = os.path.join(cls.dir, "data")
        cls.agent = subprocess.Popen(
            [AGENT, "--origin", ORIGIN, "--port", str(cls.port), "--module", softhsm_module(),
             "--data-dir", cls.data, "--language", "en-US",
             "--sefin-url", f"{base}/SefinNacional", "--adn-url", base,
             "--ca-bundle", os.path.join(cls.dir, "ca.pem"), "--recovery-delays-ms", "[10]"],
            env=dict(os.environ, NFSE_AGENT_FAKE_UI_LOG=cls.log, NFSE_AGENT_FAKE_UI_FILE=cls.ui_file()))
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=0.1).close()
                break
            except OSError:
                time.sleep(0.05)
        cls.ui("confirm=yes")
        status, body = cls.call("POST", "/v1/pair", {})
        assert status == 200, body
        cls.token = body["token"]

    @classmethod
    def tearDownClass(cls):
        cls.agent.terminate()
        code = cls.agent.wait()
        cls.rfb.shutdown()
        shutil.rmtree(cls.dir, ignore_errors=True)
        assert code == 0, f"the agent exited with {code} (a sanitizer report?)"

    @classmethod
    def ui_file(cls):
        return os.path.join(cls.dir, "ui")

    @classmethod
    def ui(cls, spec):
        with open(cls.ui_file(), "w") as f:
            f.write(spec)

    @classmethod
    def call(cls, method, path, body=None, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=60)
        headers = {"Origin": ORIGIN, "Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, json.loads(data) if data else None

    def setUp(self):
        Rfb.seen.clear()
        Rfb.mode = "issue"
        Rfb.issued.clear()
        if os.path.exists(self.log):
            os.remove(self.log)
        _, body = self.call("GET", "/v1/journal", token=self.token)
        for entry in body["entries"]:
            self.call("DELETE", f"/v1/journal/{entry['dps_id']}", token=self.token)

    def dialogs(self):
        if not os.path.exists(self.log):
            return []
        with open(self.log) as f:
            return [line.rstrip("\n").split("\t") for line in f]

    def issue(self, n_dps="42"):
        dps_id, xml = unsigned_dps(n_dps)
        status, body = self.call("POST", "/v1/issue", {"environment": "staging", "unsigned_xml": xml},
                                 token=self.token)
        return dps_id, status, body

    def journal(self):
        _, body = self.call("GET", "/v1/journal", token=self.token)
        return {e["dps_id"]: e for e in body["entries"]}

    def test_status_reports_the_pairing(self):
        status, body = self.call("GET", "/v1/status", token=self.token)
        self.assertEqual(status, 200)
        self.assertTrue(body["paired"])

    def test_lists_only_certificates_that_can_sign_now(self):
        status, body = self.call("GET", "/v1/certificates", token=self.token)
        self.assertEqual(status, 200, body)
        listed = sorted((c["id"], c["cnpj"]) for c in body["certificates"])
        self.assertEqual(listed, [("01", CNPJ), ("02", OTHER_CNPJ)], "the expired 03 is left out")
        self.assertEqual({c["token"] for c in body["certificates"]}, {"A3-TEST"})

    def test_login_signs_the_challenge_with_the_preselected_key(self):
        self.ui(f"pick=default;pin={PIN}")
        challenge = os.urandom(32)
        status, body = self.call("POST", "/v1/login",
                                 {"challenge_b64": base64.b64encode(challenge).decode(), "cnpj": CNPJ},
                                 token=self.token)
        self.assertEqual(status, 200, body)
        with open(os.path.join(self.dir, "c.bin"), "wb") as f:
            f.write(body["prefix"].encode() + challenge)
        with open(os.path.join(self.dir, "c.sig"), "wb") as f:
            f.write(base64.b64decode(body["signature_b64"]))
        run(self.dir, "openssl", "dgst", "-sha256", "-verify", "k01.pub", "-signature", "c.sig", "c.bin")
        [(kind, title, detail, certs)] = self.dialogs()
        self.assertEqual((kind, title), ("pick", "Sign in"))
        self.assertIn(ORIGIN, detail)
        self.assertIn("*EMPRESA TESTE|12.345.678/0001-95|", certs)
        self.assertIn("OUTRA EMPRESA|11.222.333/0001-81|", certs)

    def test_a_wrong_pin_is_reported(self):
        self.ui("pick=0;pin=0000")
        status, body = self.call("POST", "/v1/login", {"challenge_b64": base64.b64encode(b"x" * 32).decode()},
                                 token=self.token)
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "pin")

    def test_cancelling_the_dialog(self):
        self.ui("cancel")
        status, body = self.call("POST", "/v1/login", {"challenge_b64": base64.b64encode(b"x" * 32).decode()},
                                 token=self.token)
        self.assertEqual(status, 409, body)
        self.assertEqual(body["error"]["code"], "cancelled")

    def rate(self, c_trib_mun):
        return self.call("POST", "/v1/municipal_rate",
                         {"environment": "staging", "cnpj": CNPJ, "municipality": "3106200", "c_trib_nac": "010101",
                          "c_trib_mun": c_trib_mun, "date": "2026-12-01"}, token=self.token)

    def test_checks_a_municipal_service_code_with_the_card(self):
        self.ui(f"pick=default;pin={PIN}")
        status, body = self.rate("001")
        self.assertEqual(status, 200, body)
        self.assertEqual(body, {"service": "01.01.01.001", "found": True, "incidence": "SIM", "rate": 5.0,
                                "valid_from": "2023-01-02", "valid_to": None,
                                "message": "Alíquotas recuperadas com sucesso."})
        [(kind, title, detail, certs)] = self.dialogs()
        self.assertEqual((kind, title), ("pick", "Check municipal service code"))
        self.assertIn("01.01.01.001", detail)
        self.assertIn("3106200", detail)
        self.assertIn(ORIGIN, detail)
        self.assertIn("*EMPRESA TESTE|", certs)

    def test_a_code_the_municipality_does_not_have(self):
        self.ui(f"pick=default;pin={PIN}")
        status, body = self.rate("009")
        self.assertEqual(status, 200, body)
        self.assertFalse(body["found"])
        self.assertEqual(body["message"], "Sem alíquota.")

    def test_finds_a_municipality_s_codes_with_one_pin(self):
        self.ui(f"pick=default;pin={PIN}")
        status, body = self.call("POST", "/v1/municipal_codes",
                                 {"environment": "staging", "cnpj": CNPJ, "municipality": "3106200",
                                  "c_trib_nac": "010101", "date": "2026-12-01"}, token=self.token)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["agreement"], {"aderenteAmbienteNacional": 1, "aderenteEmissorNacional": 1})
        self.assertEqual([(c["code"], c["rate"]) for c in body["codes"]], [("001", 5.0)])
        [(kind, title, detail, certs)] = self.dialogs()
        self.assertEqual((kind, title), ("pick", "Find municipal service codes"))
        self.assertIn("01.01.01", detail)
        self.assertIn("3106200", detail)

    def test_issue_signs_submits_journals_and_fetches_the_pdf(self):
        self.ui(f"pick=default;pin={PIN}")
        dps_id, status, body = self.issue()
        self.assertEqual(status, 200, body)
        self.assertEqual(body["dps_id"], dps_id)
        self.assertEqual(body["chave_acesso"], "K1")
        self.assertEqual(body["nfse_xml"], "<NFSe>K1</NFSe>")
        self.assertEqual(base64.b64decode(body["pdf_b64"]), b"%PDF-1.4 test")
        self.assertIn("<Signature", body["signed_xml"])
        posts = [s for s in Rfb.seen if s[0] == "POST"]
        self.assertEqual(len(posts), 1)
        self.assertTrue(posts[0][2], "client certificate presented")
        [(kind, title, detail, certs)] = self.dialogs()
        self.assertEqual(title, "Issue NFS-e")
        for words in ["Example Corp", "DPS 42", "staging", ORIGIN]:
            self.assertIn(words, detail)
        self.assertTrue(certs.startswith("*EMPRESA TESTE"), certs)

        # Kept until the page says the server has it.
        self.assertEqual(self.journal()[dps_id]["status"], "authorized")
        status, _ = self.call("DELETE", f"/v1/journal/{dps_id}", token=self.token)
        self.assertEqual(status, 204)
        self.assertEqual(self.journal(), {})

    def test_a_certificate_of_another_cnpj_is_refused(self):
        self.ui(f"pick=1;pin={PIN}")
        _, status, body = self.issue()
        self.assertEqual(status, 403, body)
        self.assertEqual(body["error"]["code"], "certificate_mismatch")
        self.assertEqual(Rfb.seen, [])
        self.assertEqual(self.journal(), {})

    def test_a_rejection_returns_the_messages_and_the_signed_dps(self):
        Rfb.mode = "reject"
        self.ui(f"pick=default;pin={PIN}")
        dps_id, status, body = self.issue()
        self.assertEqual(status, 422, body)
        self.assertEqual(body["error"]["code"], "rejected")
        self.assertEqual(body["messages"], ["E0004 - Id"])
        self.assertIn("<Signature", body["signed_xml"])
        self.assertEqual(self.journal()[dps_id]["status"], "rejected")

    def test_a_tampered_dps_is_not_signed(self):
        self.ui(f"pick=default;pin={PIN}")
        _, xml = unsigned_dps()
        status, body = self.call("POST", "/v1/issue",
                                 {"environment": "staging", "unsigned_xml": xml.replace("</infDPS>", "<x></x></infDPS>")},
                                 token=self.token)
        self.assertEqual(status, 400, body)
        self.assertEqual(Rfb.seen, [])
        self.assertEqual(self.dialogs(), [], "no dialog for a DPS that cannot be read")

    def test_an_unknown_outcome_is_settled_by_sending_the_same_bytes(self):
        Rfb.mode = "down"
        self.ui(f"pick=default;pin={PIN}")
        dps_id, status, body = self.issue("43")
        self.assertEqual(status, 504, body)
        self.assertEqual(body["error"]["code"], "unknown_outcome")
        self.assertEqual(body["dps_id"], dps_id)
        self.assertEqual(self.journal()[dps_id]["status"], "unknown")
        sent = {s[3] for s in Rfb.seen if s[0] == "POST"}

        Rfb.mode = "issue"
        Rfb.seen.clear()
        status, body = self.call("POST", "/v1/settle", {"dps_id": dps_id}, token=self.token)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["chave_acesso"], "K1")
        self.assertEqual({s[3] for s in Rfb.seen if s[0] == "POST"}, sent, "the same signed bytes")
        self.assertEqual(self.journal()[dps_id]["status"], "authorized")
        self.assertEqual(self.dialogs()[-1][1], "Look up NFS-e")

    def test_an_nfse_issued_behind_an_error_is_found_by_settling(self):
        Rfb.mode = "silent"
        self.ui(f"pick=default;pin={PIN}")
        dps_id, status, body = self.issue("44")
        # libnfse looks it up itself after the 503, and finds it.
        self.assertEqual(status, 200, body)
        self.assertEqual(body["chave_acesso"], "K1")

        Rfb.mode = "down"
        Rfb.issued.clear()
        dps_id, status, body = self.issue("45")
        self.assertEqual(status, 504, body)
        Rfb.issued[dps_id] = "K1"  # the RFB issued it after all
        Rfb.seen.clear()
        status, body = self.call("POST", "/v1/settle", {"dps_id": dps_id}, token=self.token)
        self.assertEqual(status, 200, body)
        self.assertEqual(body["nfse_xml"], "<NFSe>K1</NFSe>")
        self.assertEqual([s for s in Rfb.seen if s[0] == "POST"], [], "found, so nothing was sent")


if __name__ == "__main__":
    unittest.main()


class SilentConnectionTest(unittest.TestCase):
    """Browsers open connections ahead of time and may send nothing on them.
    Such a connection must neither hold up other requests nor keep the
    agent from stopping."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.port = free_port()
        self.agent = subprocess.Popen(
            [AGENT, "--origin", ORIGIN, "--port", str(self.port), "--module", "/nonexistent.so",
             "--data-dir", os.path.join(self.dir, "data"), "--language", "en-US"],
            stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.1).close()
                break
            except OSError:
                time.sleep(0.05)
        self.silent = socket.create_connection(("127.0.0.1", self.port))
        time.sleep(0.2)

    def tearDown(self):
        self.silent.close()
        if self.agent.poll() is None:
            self.agent.kill()
            self.agent.wait()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_other_requests_are_still_answered(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request("GET", "/v1/status", headers={"Origin": ORIGIN})
        self.assertEqual(conn.getresponse().status, 200)
        conn.close()

    def test_a_signal_stops_the_agent_promptly(self):
        self.agent.terminate()
        self.assertEqual(self.agent.wait(timeout=5), 0)
