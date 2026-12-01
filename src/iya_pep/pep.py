# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""The embedded PEP: its lifecycle, the control plane, and decide."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
from datetime import datetime, timezone

from iya_pep.access import Access
from iya_pep.authzen import Trusted
from iya_pep.bodies import evaluation_body, pull_subject_roots, root_of
from iya_pep.config import PepConfig
from iya_pep.credential import Audience, Credential
from iya_pep.decision import Decision, Kind
from iya_pep.errors import PepException
from iya_pep.events import EventStream
from iya_pep.http import USER_AGENT, Body, HttpClient
from iya_pep.jsonutil import dumps, is_array, is_bool, is_object, is_text
from iya_pep.local import Held, decide as local_decide, fetch as local_fetch, settle as local_settle
from iya_pep.mode import Mode
from iya_pep.obligation import Obligation
from iya_pep.permit_cache import PermitCache
from iya_pep.records import Records
from iya_pep.signing import random_id
from iya_pep.status import Status
from iya_pep.subject import Subject

PROTOCOL_VERSION = 1
POLICIES_CHANGED_EVENT = "urn:iya:sts:secevent:event-type:pep-policies-changed"
_RECORDS_NS = 5_000_000_000
_KEY_CHECK_NS = 30_000_000_000
_TICK_NS = 1_000_000_000
_REGISTER_FIRST_NS = 2_000_000_000
_RETRY_FLOOR_NS = 1_000_000_000

_log = logging.getLogger("iya_pep")


class Pep:
    def __init__(self, config: PepConfig, credential: Credential) -> None:
        self._config = config
        self._credential = credential
        self._records = Records(random_id())
        self._registered = False
        self._service_failing = False
        self._flags = threading.Lock()
        self._counters = _Counters()
        self._timing_lock = threading.Lock()
        self._timing = _Timing()
        self._problems_lock = threading.Lock()
        self._problems: dict[str, str] = {}
        self._stream_lock = threading.Lock()
        self._event_stream = EventStream.DOWN if config.signals else EventStream.NONE
        self._wake = _Wake()
        self._permits = PermitCache(lambda: self._config.permit_cache_max_entries, lambda: self._config.permit_cache_ms)
        self._roots_lock = threading.Lock()
        self._catalogue_token = ""
        self._subject_roots: set[str] = set()
        self._identity_lock = threading.Lock()
        self._identity = ""
        # _held is replaced, never changed in place. A pull installs by
        # compare-and-set under _held_lock: it weighs its answer against the
        # set it read, and installs only if that set is still the one held,
        # weighing again otherwise. So the revision compare and the install
        # are one step, whichever pull finishes first.
        self._held_lock = threading.Lock()
        self._held: Held | None = None
        # One pull at a time, the worker's and pull_now()'s alike, so a pull
        # that started earlier can never install its older answer over a
        # newer one.
        self._pull_lock = threading.Lock()
        # start() and stop() hold _lifecycle for their whole run, so they
        # never interleave; _worker_lock guards only the reference that
        # status() reads, so status() never waits on a join.
        self._lifecycle = threading.Lock()
        self._worker_lock = threading.Lock()
        self._worker: threading.Thread | None = None
        self._worker_stop: threading.Event | None = None

    @staticmethod
    def create(config: PepConfig | None) -> "Pep":
        if config is None:
            raise PepException("config", "pep must be an object")
        config.validate()
        client = HttpClient.create(config.tls_ca, config.timeout_ms / 1000.0)
        return Pep(config, Credential.create(config, client))

    def config(self) -> PepConfig:
        return self._config

    def key_thumbprint(self) -> str:
        return self._credential.thumbprint()

    def reload_key(self) -> bool:
        return self._credential.reload_key()

    def start(self) -> None:
        with self._lifecycle:
            with self._worker_lock:
                if self._worker is not None:
                    return
            with self._timing_lock:
                self._timing.started = time.monotonic_ns()
            self._register()
            self._pull()
            # Each worker has a stop event of its own: a stop() meant for an
            # earlier worker can never end this one, and this start() can
            # never un-stop an earlier worker that is still finishing.
            stopping = threading.Event()
            thread = threading.Thread(target=self._run, args=(stopping,), name="iya-pep " + self._config.name, daemon=True)
            try:
                thread.start()
            except RuntimeError as error:
                raise PepException("config", "the PEP's thread could not start: " + str(error)) from None
            with self._worker_lock:
                self._worker = thread
                self._worker_stop = stopping

    def stop(self) -> None:
        with self._lifecycle:
            with self._worker_lock:
                thread = self._worker
                stopping = self._worker_stop
                self._worker = None
                self._worker_stop = None
            if thread is None:
                return
            with self._wake.condition:
                stopping.set()
                self._wake.condition.notify_all()
            if thread is threading.current_thread():
                return
            # The worker may be inside a network call when asked to stop;
            # each is bounded by timeoutMs, and a tick makes at most a few.
            # A join that still times out leaves a daemon thread whose own
            # event is set: it ends after its call and touches no later
            # worker.
            thread.join(self._join_timeout())

    def _join_timeout(self) -> float:
        return 5.0 + 4 * self._config.timeout_ms / 1000.0

    def close(self) -> None:
        self.stop()

    def decide(self, subject: Subject, access: Access) -> Decision:
        began = time.monotonic_ns()
        if self._config.mode is Mode.CENTRAL:
            action = lambda: self._decide_central(subject, access)
        else:
            action = lambda: self._decide_local(subject, access)
        decision = guarded(action, lambda why: self._note("decide", why))
        micros = (time.monotonic_ns() - began) // 1_000
        if micros < 0:
            micros = 2**63 - 1
        self._counters.add_micros(micros)
        self._counters.inc("decisions")
        if decision.kind() is Kind.PERMIT:
            self._counters.inc("allowed")
        elif decision.kind() is Kind.DENY:
            self._counters.inc("refused")
        else:
            self._counters.inc("unavailable")
        return decision

    # The asyncio API. The control plane's HTTP client is synchronous
    # (urllib), so each call runs the blocking call on the default executor
    # with asyncio.to_thread, as Rust's tokio feature runs it with
    # spawn_blocking (pep.rs async_api). The event loop is never blocked: a
    # central decision is a network call, and a local one may ask the PIP.

    async def start_async(self) -> None:
        """start(), off the event loop's thread."""
        await asyncio.to_thread(self.start)

    async def decide_async(self, subject: Subject, access: Access) -> Decision:
        """decide(), off the event loop's thread. Never raises for a PEP
        failure: a call that cannot be run on the executor is Unavailable."""
        try:
            return await asyncio.to_thread(self.decide, subject, access)
        except asyncio.CancelledError:
            raise
        except Exception as error:
            return Decision.unavailable("the blocking call did not complete: " + str(error))

    async def stop_async(self) -> None:
        """stop(), off the event loop's thread."""
        try:
            await asyncio.to_thread(self.stop)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

    def on_policy_event(self, payload) -> bool:
        if is_object(payload):
            pep = payload.get("pep")
            if is_text(pep) and pep != self._config.name:
                self._counters.inc("events_ignored")
                return False
        self._counters.inc("events_received")
        with self._timing_lock:
            self._timing.last_event = time.monotonic_ns()
        self._permits.clear()
        with self._wake.condition:
            self._wake.pull = True
            self._wake.condition.notify_all()
        return True

    def set_event_stream(self, state: EventStream | None) -> None:
        with self._stream_lock:
            self._event_stream = EventStream.NONE if state is None else state

    def pull_now(self) -> None:
        """Pulls and waits. Serialised with the worker's own pulls."""
        self._pull_counted()

    def status(self) -> Status:
        with self._worker_lock:
            running = self._worker is not None
        with self._held_lock:
            current = self._held
        holds_policy = current is not None
        policy_count = 0 if current is None else current.policies.size()
        sync_token = "" if current is None else current.policy_token
        policy_revision = None if current is None else current.revision
        if current is not None:
            catalogue = current.catalogue_token
            roots = set()
            for row in current.catalogue.rows:
                if row.object == "subject":
                    roots.add(root_of(row.property))
            catalogue_properties = len(roots)
        else:
            with self._roots_lock:
                catalogue = self._catalogue_token
                catalogue_properties = len(self._subject_roots)
        decisions = self._counters.get("decisions")
        shipped, dropped = self._records.counts()
        status = Status()
        status.name = self._config.name
        status.mode = self._config.mode
        status.application = self._config.application
        with self._flags:
            status.registered = self._registered
        status.running = running
        status.holds_policy = holds_policy
        status.policy_count = policy_count
        status.sync_token = sync_token
        status.policy_revision = policy_revision
        status.decisions = decisions
        status.allowed = self._counters.get("allowed")
        status.refused = self._counters.get("refused")
        status.unavailable = self._counters.get("unavailable")
        status.undischargeable = self._counters.get("undischargeable")
        status.records_queued = self._records.queued()
        status.key_thumbprint = self._credential.thumbprint()
        with self._problems_lock:
            status.last_error = "; ".join(self._problems[key] for key in sorted(self._problems))
        status.pdp_url = self._config.base()
        status.protocol_version = PROTOCOL_VERSION
        with self._stream_lock:
            status.event_stream = self._event_stream
        now = time.monotonic_ns()
        with self._timing_lock:
            status.uptime = _since(self._timing.started, now)
            status.since_policy_update = _since(self._timing.last_change, now)
            status.since_last_pull = _since(self._timing.last_pull, now)
            status.until_next_pull = _until(self._timing.next_pull, now) if running else None
            status.since_last_heartbeat = _since(self._timing.last_heartbeat, now)
            status.until_next_heartbeat = _until(self._timing.next_heartbeat, now) if running else None
            status.since_last_event = _since(self._timing.last_event, now)
        status.catalogue_token = catalogue
        status.catalogue_subject_properties = catalogue_properties
        status.pulls = self._counters.get("pulls")
        status.pulls_changed = self._counters.get("pulls_changed")
        status.pull_failures = self._counters.get("pull_failures")
        status.heartbeats = self._counters.get("heartbeats")
        status.heartbeat_failures = self._counters.get("heartbeat_failures")
        status.registrations = self._counters.get("registrations")
        status.events_received = self._counters.get("events_received")
        status.events_ignored = self._counters.get("events_ignored")
        status.records_shipped = shipped
        status.records_dropped = dropped
        status.permit_cache_entries = len(self._permits)
        status.permit_cache_hits = self._counters.get("permit_cache_hits")
        total = self._counters.get("decision_micros_total")
        status.mean_decision_micros = 0 if decisions == 0 else total // decisions
        status.max_decision_micros = self._counters.get("decision_micros_max")
        return status

    def _run(self, stopping: threading.Event) -> None:
        now = time.monotonic_ns()
        next_heartbeat = now
        next_records = now + _RECORDS_NS
        next_key = now + _KEY_CHECK_NS
        next_register = now
        register_retry = _REGISTER_FIRST_NS
        register_retry_max = max(self._config.heartbeat_interval_ms * 1_000_000, _REGISTER_FIRST_NS)
        next_pull = now + self._poll_period_ns()
        while True:
            with self._wake.condition:
                deadline = time.monotonic_ns() + _TICK_NS
                while not stopping.is_set() and not self._wake.pull and time.monotonic_ns() < deadline:
                    remain = deadline - time.monotonic_ns()
                    if remain <= 0:
                        break
                    self._wake.condition.wait(remain / 1_000_000_000)
                if stopping.is_set():
                    break
                pull_asked = self._wake.pull
                self._wake.pull = False
            now = time.monotonic_ns()
            if now >= next_key:
                next_key = now + _KEY_CHECK_NS
                try:
                    self._credential.reload_key()
                    self._note("key", "")
                except PepException as error:
                    self._note("key", "the assertion key: " + str(error))
            with self._flags:
                registered = self._registered
            if not registered and now >= next_register:
                self._register()
                with self._flags:
                    registered = self._registered
                if registered:
                    register_retry = _REGISTER_FIRST_NS
                else:
                    next_register = now + register_retry
                    register_retry = min(register_retry * 2, register_retry_max)
            period = self._poll_period_ns()
            if next_pull > now + period:
                next_pull = now + period
            with self._timing_lock:
                retry_at = self._timing.retry_at
                self._timing.retry_at = None
            if retry_at is not None and retry_at < next_pull:
                next_pull = retry_at
            pull_due = pull_asked or now >= next_pull
            if now >= next_heartbeat:
                next_heartbeat = now + self._config.heartbeat_interval_ms * 1_000_000
                pull_due = self._heartbeat() or pull_due
            if pull_due:
                next_pull = time.monotonic_ns() + self._poll_period_ns()
                self._pull()
            if now >= next_records:
                next_records = now + _RECORDS_NS
                self._ship_records()
            if self._config.permit_cache_ms > 0:
                self._permits.sweep(time.monotonic_ns())
            with self._timing_lock:
                self._timing.next_pull = next_pull
                self._timing.next_heartbeat = next_heartbeat
        self._ship_records()

    def _poll_period_ns(self) -> int:
        with self._stream_lock:
            state = self._event_stream
        millis = self._config.fallback_poll_ms if state is EventStream.REQUESTED else self._config.poll_interval_ms
        return millis * 1_000_000

    def _caller(self) -> str:
        with self._identity_lock:
            if not self._identity:
                return self._config.name
            return self._identity

    def _note(self, area: str, problem: str) -> None:
        with self._problems_lock:
            if not problem:
                self._problems.pop(area, None)
            else:
                self._problems[area] = problem

    def _identity_body(self) -> dict:
        return {
            "name": self._config.name,
            "kind": "embedded",
            "application": self._config.application,
            "mode": self._config.mode.as_string(),
            "protocolVersion": PROTOCOL_VERSION,
            "version": USER_AGENT,
        }

    def _register(self) -> None:
        url = self._config.base() + "/xacml/pep/register"
        try:
            answer = self._credential.call(Audience.PEP, "POST", url, "application/json", [], Body.json(self._identity_body()))
        except PepException as error:
            self._note("register", "registration: " + str(error))
            return
        if answer.status == 200 or answer.status == 201:
            json = answer.json()
            if is_object(json) and is_text(json.get("identity")) and json.get("identity"):
                with self._identity_lock:
                    self._identity = json.get("identity")
            self._counters.inc("registrations")
            with self._flags:
                self._registered = True
            self._note("register", "")
        else:
            json = answer.json()
            error = json.get("error") if is_object(json) and is_text(json.get("error")) else ""
            description = json.get("error_description") if is_object(json) and is_text(json.get("error_description")) else ""
            self._note("register", "registration answered " + str(answer.status) + " " + error + " " + description)

    def _service_failed(self) -> None:
        if self._config.mode is Mode.CENTRAL and self._config.permit_cache_ms > 0:
            with self._flags:
                self._service_failing = True
            self._permits.clear()

    def _heartbeat(self) -> bool:
        url = self._config.base() + "/xacml/pep/heartbeat"
        body = self._identity_body()
        with self._held_lock:
            if self._held is not None:
                body["syncToken"] = self._held.policy_token
                body["policyCount"] = self._held.policies.size()
            if self._config.mode is Mode.LOCAL:
                # The repository revision held, or null for none: a PEP that
                # reports one is current only at the token AND the revision.
                body["policyRevision"] = None if self._held is None else self._held.revision
        body["decisions"] = self._counters.get("decisions")
        body["allowed"] = self._counters.get("allowed")
        body["refused"] = self._counters.get("refused") + self._counters.get("unavailable")
        body["undischargeable"] = self._counters.get("undischargeable")
        with self._stream_lock:
            body["policyEvents"] = self._event_stream.as_string()
        try:
            answer = self._credential.call(Audience.PEP, "POST", url, "application/json", [], Body.json(body))
        except PepException as error:
            self._counters.inc("heartbeat_failures")
            self._service_failed()
            self._note("heartbeat", "the heartbeat: " + str(error))
            return False
        if answer.status == 200:
            self._counters.inc("heartbeats")
            with self._timing_lock:
                self._timing.last_heartbeat = time.monotonic_ns()
            self._note("heartbeat", "")
            json = answer.json()
            return is_object(json) and is_bool(json.get("current")) and json.get("current") is False
        self._counters.inc("heartbeat_failures")
        if answer.status == 404:
            with self._flags:
                self._registered = False
            return False
        self._service_failed()
        self._note("heartbeat", "the heartbeat answered " + str(answer.status))
        return False

    def _pull_result(self) -> bool:
        if self._config.mode is Mode.LOCAL:
            with self._held_lock:
                current = self._held
            fetched = local_fetch(self._credential, self._config.base(), self._config.name, current)
            while True:
                weighed = local_settle(fetched, current)
                with self._held_lock:
                    if self._held is current:
                        if weighed.held is not None:
                            self._held = weighed.held
                        break
                    current = self._held
            if weighed.unavailable:
                self._retry_soon(weighed.retry_after_s)
            if weighed.refusal_started:
                self._refused(weighed.refused)
            if weighed.adopted:
                _log.warning("iya-pep %s: %s", self._config.name, weighed.adopted)
            return weighed.changed
        with self._roots_lock:
            token = self._catalogue_token
        fresh_roots = pull_subject_roots(self._credential, self._config.base(), token)
        if fresh_roots is not None:
            with self._roots_lock:
                self._catalogue_token = fresh_roots.token
                self._subject_roots = fresh_roots.roots
        return fresh_roots is not None

    def _retry_soon(self, retry_after_s: int | None) -> None:
        """A 503 temporarily_unavailable: pull again after Retry-After, or at
        the next poll if that is sooner, and never within a second."""
        period = self._poll_period_ns()
        delay = period if retry_after_s is None else min(retry_after_s * 1_000_000_000, period)
        delay = max(delay, _RETRY_FLOOR_NS)
        with self._timing_lock:
            self._timing.retry_at = time.monotonic_ns() + delay

    def _refused(self, why: str) -> None:
        """An older set was discarded and the held one kept. Not an error:
        logged when a run of answers going back to one revision and token
        starts, not on every poll of it."""
        _log.warning("iya-pep %s: %s; the held set is kept", self._config.name, why)

    def _pull_counted(self) -> bool:
        with self._pull_lock:
            try:
                changed = self._pull_result()
            except PepException:
                self._counters.inc("pull_failures")
                raise
        now = time.monotonic_ns()
        self._counters.inc("pulls")
        with self._timing_lock:
            self._timing.last_pull = now
            if changed:
                self._counters.inc("pulls_changed")
                self._timing.last_change = now
        return changed

    def _pull(self) -> None:
        try:
            self._pull_counted()
            self._note("pull", "")
        except PepException as error:
            self._note("pull", "the pull: " + str(error))

    def _ship_records(self) -> None:
        if self._records.queued() == 0:
            return
        url = self._config.base() + "/admin-api/pep-audit"
        try:
            self._records.ship(self._credential, url)
            self._note("records", "")
        except PepException as error:
            self._note("records", "the decision records: " + str(error))

    def _decide_central(self, subject: Subject, access: Access) -> Decision:
        with self._roots_lock:
            roots = set(self._subject_roots)
        body = evaluation_body(_declared_only(subject, roots), access, self._config.application, self._config.supported_obligations)
        cache_for = self._config.permit_cache_ms
        cache_key = dumps(body)
        # Read before the service is asked: a policy event or an outage that
        # clears the cache while the evaluation is in flight moves the
        # generation on, and put() then refuses this answer.
        generation = self._permits.generation()
        with self._flags:
            failing = self._service_failing
        if cache_for > 0 and not failing:
            cached = self._permits.get(cache_key, time.monotonic_ns())
            if cached is not None:
                self._counters.inc("permit_cache_hits")
                return cached
        url = self._config.base() + "/access/v1/evaluation"
        try:
            answer = self._credential.call(Audience.ACCESS, "POST", url, "application/json", [], Body.json(body))
        except PepException as error:
            self._service_failed()
            return Decision.unavailable("the service could not be asked: " + str(error))
        json = answer.json()
        if not is_object(json):
            json = {}
        said = json.get("decision")
        if answer.status == 200 and is_bool(said) and said is True:
            obligations = []
            listed = json.get("context", {}).get("obligations") if is_object(json.get("context")) else None
            if is_array(listed):
                for item in listed:
                    obligation = _obligation(item)
                    if obligation is not None:
                        obligations.append(obligation)
            advice = []
            advice_list = json.get("context", {}).get("advice") if is_object(json.get("context")) else None
            if is_array(advice_list):
                for item in advice_list:
                    obligation = _advice(item)
                    if obligation is not None:
                        advice.append(obligation)
            decision = Decision.permit(obligations, advice)
        elif answer.status == 200 and is_bool(said):
            context = json.get("context")
            undischargeable = context.get("undischargeable_obligations") if is_object(context) else None
            if is_array(undischargeable) and undischargeable:
                self._counters.inc("undischargeable")
            why = _reason(json)
            decision = Decision.deny("the service denied the access" if why is None else why)
        elif answer.status == 400:
            error = _textual(json, "error") or _textual(json, "code")
            description = _textual(json, "error_description") or _textual(json, "message")
            decision = Decision.deny(("the service refused the evaluation: " + error + " " + description).rstrip())
        else:
            self._service_failed()
            decision = Decision.unavailable("the service answered " + str(answer.status) + " to the evaluation")
        if decision.kind() is not Kind.UNAVAILABLE:
            with self._flags:
                self._service_failing = False
        if cache_for > 0 and decision.is_permit():
            self._permits.put(cache_key, generation, decision, time.monotonic_ns())
        return decision

    def _decide_local(self, subject: Subject, access: Access) -> Decision:
        with self._held_lock:
            current = self._held
        if current is None:
            return Decision.unavailable("no policy is held yet")
        roots = set()
        for row in current.catalogue.rows:
            if row.object == "subject":
                roots.add(root_of(row.property))
        body = evaluation_body(_declared_only(subject, roots), access, self._config.application, self._config.supported_obligations)
        fga = self._config.application in current.catalogue.fga_applications
        trusted = Trusted(self._config.realm(), self._caller(), self._config.application, fga)
        made = local_decide(
            self._credential, self._config.base(), current, body, trusted,
            subject.id, subject.kind == "application", datetime.now(timezone.utc),
        )
        if made.outcome is not None:
            if made.outcome.undischargeable:
                self._counters.inc("undischargeable")
            if self._config.decision_records:
                record = {
                    "kind": "authzen",
                    "endpoint": "evaluation",
                    "decision": made.outcome.xacml_decision.as_string(),
                    "allowed": made.decision.is_permit(),
                    "fault": made.outcome.fault,
                    "subject": subject.id,
                    "subjectType": subject.kind,
                    "resource": access.resource_type + ":" + access.resource_id,
                    "action": access.action,
                    "application": self._config.application,
                    "caller": self._config.name,
                    "bias": "deny-biased",
                    "why": made.outcome.why,
                    "discharged": list(made.outcome.discharged),
                    "undischargeable": list(made.outcome.undischargeable),
                }
                self._records.push(record)
        return made.decision


def guarded(decide, note) -> Decision:
    """A fault while deciding becomes Unavailable and is handed to note."""
    try:
        return decide()
    except (KeyboardInterrupt, SystemExit, GeneratorExit):
        raise
    except BaseException as thrown:
        what = str(thrown)
        if not what:
            what = "a panic"
        why = "the PEP failed while deciding: " + what
        note(why)
        return Decision.unavailable(why)


def _declared_only(subject: Subject | None, roots: set[str] | None) -> Subject:
    out = Subject()
    out.kind = "" if subject is None or subject.kind is None else subject.kind
    out.id = "" if subject is None or subject.id is None else subject.id
    out.properties = {}
    if subject is not None and subject.properties and roots is not None:
        for key, value in subject.properties.items():
            if key in roots:
                out.properties[key] = value
    return out


def _reason(json: dict) -> str | None:
    context = json.get("context")
    if not is_object(context):
        return None
    for key in ("reason_admin", "reason_user"):
        value = context.get(key)
        if value is None:
            continue
        if is_text(value):
            if value:
                return value
        elif is_object(value):
            for item in value.values():
                if is_text(item):
                    return item
    return None


def _textual(json: dict, field: str) -> str:
    value = json.get(field)
    return value if is_text(value) else ""


def _obligation(item) -> Obligation | None:
    from iya_pep.bodies import obligation_from
    return obligation_from(item)


def _advice(item) -> Obligation | None:
    from iya_pep.bodies import advice_from
    return advice_from(item)


def _since(at: int | None, now: int) -> int | None:
    if at is None:
        return None
    delta = now - at
    if delta < 0:
        delta = 0
    return delta // 1_000_000


def _until(at: int | None, now: int) -> int | None:
    if at is None:
        return None
    delta = at - now
    if delta < 0:
        delta = 0
    return delta // 1_000_000


class _Timing:
    def __init__(self) -> None:
        self.started = None
        self.last_change = None
        self.last_pull = None
        self.next_pull = None
        self.last_heartbeat = None
        self.next_heartbeat = None
        self.retry_at = None
        self.last_event = None


class _Wake:
    def __init__(self) -> None:
        self.condition = threading.Condition()
        self.pull = False


Pep.guarded = staticmethod(guarded)


class _Counters:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._values = {
            "decisions": 0,
            "allowed": 0,
            "refused": 0,
            "unavailable": 0,
            "undischargeable": 0,
            "pulls": 0,
            "pulls_changed": 0,
            "pull_failures": 0,
            "heartbeats": 0,
            "heartbeat_failures": 0,
            "registrations": 0,
            "events_received": 0,
            "events_ignored": 0,
            "permit_cache_hits": 0,
            "decision_micros_total": 0,
            "decision_micros_max": 0,
        }

    def inc(self, name: str) -> None:
        with self._lock:
            self._values[name] += 1

    def get(self, name: str) -> int:
        with self._lock:
            return self._values[name]

    def add_micros(self, micros: int) -> None:
        with self._lock:
            self._values["decision_micros_total"] += micros
            if micros > self._values["decision_micros_max"]:
                self._values["decision_micros_max"] = micros
