# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
"""What the PEP is doing, for a host's health page. Holds no secret."""

from iya_pep.events import EventStream
from iya_pep.mode import Mode


class Status:
    def __init__(self) -> None:
        self.name = ""
        self.mode = Mode.LOCAL
        self.application = ""
        self.registered = False
        self.running = False
        self.holds_policy = False
        self.policy_count = 0
        self.sync_token = ""
        self.policy_revision = None
        self.decisions = 0
        self.allowed = 0
        self.refused = 0
        self.unavailable = 0
        self.undischargeable = 0
        self.records_queued = 0
        self.key_thumbprint = ""
        self.last_error = ""
        self.pdp_url = ""
        self.protocol_version = 0
        self.event_stream = EventStream.NONE
        self.uptime = None
        self.since_policy_update = None
        self.since_last_pull = None
        self.until_next_pull = None
        self.since_last_heartbeat = None
        self.until_next_heartbeat = None
        self.since_last_event = None
        self.catalogue_token = ""
        self.catalogue_subject_properties = 0
        self.pulls = 0
        self.pulls_changed = 0
        self.pull_failures = 0
        self.heartbeats = 0
        self.heartbeat_failures = 0
        self.registrations = 0
        self.events_received = 0
        self.events_ignored = 0
        self.records_shipped = 0
        self.records_dropped = 0
        self.permit_cache_entries = 0
        self.permit_cache_hits = 0
        self.mean_decision_micros = 0
        self.max_decision_micros = 0
