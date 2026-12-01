# nfse-agent

Lets the Cascalho web page use the A3 card on this Mac. It listens on
`http://127.0.0.1:1917` only, and for every signature it shows a native
dialog where you pick a certificate and type the PIN. Signing, the RFB's
mutual TLS and PKCS#11 happen in [libnfse](../libnfse); this program is the
HTTP layer (civetweb), the dialogs and a journal.

## Build

Needs a C compiler, `../libnfse` built with `cargo build -p nfse-ffi`, and
GTK 4 on Linux (Cocoa on macOS). civetweb 1.16 and cJSON 1.7.17 are in
`vendor/` (MIT).

```bash
make agent
./build/nfse-agent --origin https://cascalho.example
```

Options: `--origin` (repeatable; only these pages are served), `--module`
(the PKCS#11 module; OpenSC's by default), `--port` (1917), `--language`
(`pt-BR`, the default, or `en-US`), `--data-dir` (the pairings and the
journal; `~/Library/Application Support/nfse-agent` on macOS).
`--sefin-url`, `--adn-url`, `--ca-bundle` and `--recovery-delays-ms` point
at a stand-in RFB, for tests.

## Protocol

Every request must come from an allowed `Origin` with `Host:
127.0.0.1:1917` (or `localhost:1917`), which also stops DNS rebinding.
Preflights are answered, with Chrome's private network access header.
Paired requests send `Authorization: Bearer <token>`.

| Method and path | Body | Response |
| --- | --- | --- |
| `GET /v1/status` | | `{"version", "nfse", "paired"}` |
| `POST /v1/pair` | `{}` | `{"token"}`, once you allow the site |
| `GET /v1/certificates` | | `{"certificates": [{"token", "id", "label", "holder", "cnpj", "cpf", "not_after"}]}`, only those that can sign now |
| `POST /v1/login` | `{"challenge_b64", "cnpj"?}` | `{"signature_b64", "certificate_b64", "algorithm", "prefix"}` |
| `POST /v1/issue` | `{"environment", "unsigned_xml"}` | `{"dps_id", "signed_xml", "chave_acesso", "nfse_xml", "pdf_b64"}` |
| `POST /v1/settle` | `{"dps_id"}` | as `issue` |
| `POST /v1/municipal_rate` | `{"environment", "municipality", "c_trib_nac", "c_trib_mun", "date", "cnpj"?}` | `{"service", "found", "incidence", "rate", "valid_from", "valid_to", "message"}`: ADN's municipal parameters for that code (`found` false when the municipality has no such code) |
| `POST /v1/municipal_codes` | `{"environment", "municipality", "c_trib_nac", "date", "cnpj"?}` | `{"agreement", "codes": [{"code", "service", "incidence", "rate", "valid_from", "valid_to"}]}`: the municipal codes (cTribMun) under that cTribNac, found by asking ADN for 001 and on, and the municipality's convênio, with one PIN |
| `GET /v1/journal` | | `{"entries": [{"dps_id", "environment", "status", "signed_xml", ...}]}` |
| `DELETE /v1/journal/<dps_id>` | | 204 |

The issue dialog shows the DPS number, the customer, the amount, the
competence and the service read from the DPS itself (`nfse_dps_summary`),
never text from the page, and preselects the certificate of the DPS's CNPJ.
A certificate of another CNPJ is refused (`certificate_mismatch`).

Each signed DPS is journaled before it is sent, and stays in the journal
until the page deletes it, once the server has the outcome. After a closed
tab or a crash, the page reads the journal. `settle` looks a DPS up and,
when the RFB has no NFS-e for it, sends the same signed bytes again; it
never makes a new DPS.

Errors are `{"error": {"code", "message"}}`:

| Status | `code` |
| --- | --- |
| 400 | `input`: a bad request, or a DPS libnfse did not build |
| 401 | `unpaired` |
| 403 | `forbidden` (origin or host), `pin`, `pin_locked`, `certificate_mismatch` |
| 404 | `not_found` |
| 409 | `cancelled`: you said no |
| 422 | `rejected`, with `messages` |
| 502 | `token` (no card, no module, no usable certificate), `network` |
| 504 | `unknown_outcome`: settle it before anything else |

On 422, 502 and 504 after signing, the response also carries `dps_id` and
`signed_xml`.

## Tests

```bash
make test
```

`make unit` runs the C tests under AddressSanitizer and UBSan. `make
integration` starts the agent with scripted dialogs (`src/ui_fake.c`)
against a SoftHSM token (a valid certificate, one of another CNPJ and an
expired one) and a local mTLS server standing in for the RFB; it needs
`softhsm2`, OpenSC's `pkcs11-tool`, `openssl` and Python 3.

## License

GPL-3.0-only. See `LICENSE`. civetweb and cJSON keep their MIT licenses
(`vendor/*/LICENSE*`).
