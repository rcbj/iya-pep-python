# iya-pep

The [iya-sts](https://github.com/rcbj/iya-sts) remote Policy Enforcement Point, embedded in a Python application.

It is the shared PEP for the Python authentication libraries: [`oidc-caep-risc-python`](https://github.com/rcbj/oidc-caep-risc-python), [`saml2-sp-python`](https://github.com/rcbj/saml2-sp-python), [`wsfed-caep-python`](https://github.com/rcbj/wsfed-caep-python) and [`gnap-caep-risc-python`](https://github.com/rcbj/gnap-caep-risc-python). Each library depends on it and enables it from its own configuration, so an application does not normally use this package directly. The design is in [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206). The Java counterpart is [`iya-pep-java`](https://github.com/rcbj/iya-pep-java) and the Rust counterpart is [`iya-pep-rust`](https://github.com/rcbj/iya-pep-rust).

## Modes

- **`central`:** every decision is an AuthZEN evaluation (`POST /access/v1/evaluation`) at iya-sts. An optional Permit cache (`permitCacheMs`, at most 60 s) is off by default.
- **`local`:** a lightweight XACML 3.0 engine decides in process. It holds only the bound application's policies (`GET /xacml/pep/policies?scope=bound-application`) and the realm's AuthZEN catalogue. It refreshes them when a `pep-policies-changed` Shared Signals event arrives, at `fallbackPollMs` (5 minutes) otherwise, or at `pollIntervalMs` (15 s) when the host has no signal stream.

Both modes take the same AuthZEN-shaped request and give the same answer. `local` maps an evaluation through the catalogue exactly as the service does, and its engine is held to the service's conformance corpus.

## Use

```python
from iya_pep import Access, Mode, Pep, PepConfig, Subject

config = PepConfig("pep-orders", Mode.LOCAL, "/etc/app/pep-key.pem",
                   "https://sts.example/realm/shop", "orders")
pep = Pep.create(config)
pep.start()

subject = Subject.user("alice", claims)
decision = pep.decide(subject, Access.of("read", "order", "42"))
status = decision.http_status()  # 200 for a Permit, 403 for anything else

pep.on_policy_event(event_payload)
pep.stop()
```

- **The subject** is a claims map the host library builds from its own sign-in. Only the claims the realm's catalogue declares are sent, because the service refuses an evaluation that names any other.
- **`decide` never fails, and every failure is a 403.** No policy held yet, a service that cannot be reached or answers badly, an engine fault, or a failure while deciding is `Unavailable`, never a Permit. `Decision.http_status()` is 403 for it as for a Deny (200 only for a Permit). A missing attribute is a Deny. A processing or syntax error is `Unavailable`. An obligation the host did not declare turns a Permit into a Deny.
- **A cached Permit does not outlive an outage.** In `central` mode with `permitCacheMs`, a failed evaluation or a failed heartbeat drops every cached Permit, and none is served until the service answers an evaluation again.
- **Obligations:** a Permit carries only obligations of the types named in `supportedObligations`. Anything else turns the Permit into a Deny.

## The PEP's credential

The PEP has a key of its own: EC P-256, or RSA of 2048 bits or more. With it, the PEP signs an RFC 7523 self-assertion through the `sts-remote-pep` client and gets a DPoP-bound token for each audience: `xacml:pep`, `xacml:pep-audit` and `authzen:evaluate`.

The key is certified, and the PEP bound to its application, with iya-sts's `issue-pep-credential`. `key_thumbprint()` lets the host library refuse a configuration where the PEP's key is one of its own. `reload_key()` reads a rotated key at once; otherwise the file is checked every 30 s.

## Configuration

`PepConfig.from_json` reads a library's `pep` section. Members and defaults match the Rust and Java packages: `name` and `assertionKey` are required, `mode` defaults to `local`, `clientId` defaults to `sts-remote-pep`, `pollIntervalMs` 15000, `fallbackPollMs` 300000, `heartbeatIntervalMs` 30000, `decisionRecords` true, `permitCacheMs` 0, `signals` false, `timeoutMs` 10000. An unknown member is refused. JSON keys stay camelCase.

## API

Import `iya_pep`. The distribution name is `iya-pep`. Python 3.11.

`Pep.create(config)` reads the configuration and the key and sends nothing. `start()` registers and pulls before it returns, then keeps a daemon thread. `stop()` ends that thread and sends queued decision records once more. `decide(subject, access)` returns a `Decision` and does not raise for a PEP failure. `on_policy_event(payload)` hands over a verified `pep-policies-changed` event; an event naming another PEP is ignored, and a matching event drops cached Permits and pulls. `set_event_stream(state)` tells the heartbeat what the host's signal stream can deliver (`EventStream.NONE`, `REQUESTED`, `EXCLUDED`, or `DOWN`). `pull_now()` pulls and waits. `status()` returns a `Status` with no secret. `key_thumbprint()` is the RFC 7638 thumbprint. `reload_key()` returns whether the key material changed. The package also exports `jwk_thumbprint(jwk)` and `pem_thumbprint(pem)`, the RFC 7638 thumbprints of a public JWK (EC, RSA or OKP) and of a PEM private key's public half, each `None` for a key it cannot read, so a library compares its own keys with the PEP's.

`Decision.kind()` is `Kind.PERMIT`, `Kind.DENY`, or `Kind.UNAVAILABLE`. `http_status()` is 200 only for a Permit. `why()` explains a Deny or an Unavailable. `obligations()` and `advice()` are lists of `Obligation` (`id`, `kind`, `properties`) and are empty unless the decision is a Permit. `is_permit()` is the same test as the status.

`Subject.user(id, properties)` builds a user. `Access.of(action, resource_type, resource_id)` builds the access; `action_properties`, `resource_properties`, and `context` are optional maps. `PepConfig.from_json(section, default_pdp_url, default_application)` is how a library reads its `pep` object. `Mode.LOCAL` is the default.

## Tests

```sh
docker build --target test .
```

Do not run pytest on the host. The image is `python:3.11-slim`.

## License

MIT, in `LICENSE`. `src/test/resources/corpus/oasis/` is Apache-2.0 (`LICENSES/Apache-2.0.txt`). `src/test/resources/corpus/PROVENANCE.md` says why.
