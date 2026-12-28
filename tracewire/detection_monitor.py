"""Turns security alerts into Threat Center detections as they happen, whichever page is open (see detections.py),
keeps the cases that confirmed detections are investigated in (see cases.py), and gathers evidence for them
(see evidence.py) in the background."""

import threading

from PySide6.QtCore import QObject, Signal

from . import evidence as E
from .cases import CaseStore
from .detections import CONFIRMED, DetectionStore, NEW


class DetectionMonitor(QObject):
    changed = Signal()
    evidence_done = Signal(int, str)   # case number, what happened (shown under the Evidence section)

    def __init__(self, alert_monitor, parent=None):
        super().__init__(parent)
        self.alert_monitor = alert_monitor
        self.store = DetectionStore()
        self.cases = CaseStore()
        self.threat_monitor = None     # set by the main window: its feed hashes, History and DNS names are used
        self.gathering = set()         # case numbers whose evidence is being gathered now
        self.last_evidence_message = None  # (case number, text) from the last gather
        self._lock = threading.Lock()
        alert_monitor.changed.connect(self.observe)
        self.evidence_done.connect(self._evidence_done)

    def observe(self):
        """Called whenever the alert list changes."""
        try:
            self.store.observe(self.alert_monitor.engine.alerts)
        except Exception as problem:  # the Threat Center must never stop the app
            self.store.error = "Detections could not be updated: %s" % problem
        self.changed.emit()

    @property
    def new_count(self):
        return self.store.counts().get(NEW, 0)

    def set_status(self, detection_id, status, reason=""):
        done = self.store.set_status(detection_id, status, reason)
        self.changed.emit()
        return done

    def never_flag_again(self, detection_id, reason):
        """False positive for good: added to the alert rules' ignore list (undo in Settings)."""
        item = self.store.items.get(detection_id)
        if item is None:
            return False
        from .detections import key_from_text, FALSE_POSITIVE
        rules = self.alert_monitor.rules
        label = item["title"] if not rules.can_trust(item["program"]) else "%s (%s)" % (item["title"], item["program"])
        rules.ignore(key_from_text(detection_id), label)
        self.alert_monitor.rules_changed()
        self.store.set_status(detection_id, FALSE_POSITIVE, (reason + " " if reason else "") + "(never flag again)")
        self.changed.emit()
        return True

    def add_findings(self, alerts):
        """Detections found outside the live alert list (past connections in History). Returns the new ones.
        A past connection is skipped when the same program and address is already a live threat detection."""
        from .detections import key_text
        added = []
        for alert in alerts:
            key = alert["key"]
            live_twin = key_text(("threat",) + tuple(key[1:]))
            if live_twin in self.store.items:
                continue
            if self.alert_monitor.rules.hides(alert):
                continue
            if self.store.add_finding(alert):
                added.append(alert)
        if added:
            self.changed.emit()
        return added

    def confirm(self, detection_id, case_id=None, title=""):
        """Confirm a detection as a real threat: into an existing case, or a new one. Returns the case number."""
        item = self.store.items.get(detection_id)
        if item is None:
            return None
        if case_id is None:
            case_id = self.cases.create(title or item["title"], item["severity"], [detection_id])
        else:
            self.cases.link(case_id, detection_id, item["title"])
        if case_id is not None:
            self.store.set_status(detection_id, CONFIRMED, "case #%d" % case_id)
            self.gather_evidence(case_id, quiet=True)  # while the program may still be running
        self.changed.emit()
        return case_id

    def link(self, case_id, detection_id):
        item = self.store.items.get(detection_id)
        added = self.cases.link(case_id, detection_id, item["title"] if item else "")
        self.changed.emit()
        return added

    def case_changed(self):
        """Called after a case is edited, so pages showing it refresh."""
        self.changed.emit()

    def set_notes(self, detection_id, notes):
        done = self.store.set_notes(detection_id, notes)
        self.changed.emit()
        return done

    # ---- evidence ----

    @property
    def history(self):
        return getattr(self.threat_monitor, "history", None)

    @property
    def names(self):
        return getattr(self.threat_monitor, "dns", None)

    def case_programs(self, case_id):
        case = self.cases.get(case_id)
        if case is None:
            return []
        programs = []
        for detection_id in case["detections"]:
            item = self.store.items.get(detection_id)
            program = item["program"] if item else ""
            if program and program not in ("-", "Network", "System") and program not in programs:
                programs.append(program)
        return programs

    def case_detections(self, case_id):
        case = self.cases.get(case_id)
        if case is None:
            return []
        return [self.store.items[d] for d in case["detections"] if d in self.store.items]

    def gather_evidence(self, case_id, quiet=False):
        """Examines the case's program files in the background (hashes, signature, folder, threat-list check).
        quiet: when a case is opened, nothing is said if the program is no longer running.
        Returns False if a gather is already running for this case."""
        with self._lock:
            if case_id in self.gathering:
                return False
            self.gathering.add(case_id)
        programs = self.case_programs(case_id)
        rows = list(getattr(self.alert_monitor, "rows", None) or [])
        matcher = getattr(self.threat_monitor, "matcher", None)
        threading.Thread(target=self._gather, args=(case_id, programs, rows, matcher, quiet), daemon=True).start()
        self.changed.emit()
        return True

    def _gather(self, case_id, programs, rows, matcher, quiet):
        """Runs in a background thread: never touches Qt widgets, only emits evidence_done."""
        try:
            if not programs:
                message = "" if quiet else "This case has no program to examine (its detections are not tied to one)."
            else:
                examined, missing = 0, []
                for program in programs:
                    paths = E.program_paths(program, rows)
                    if not paths:
                        missing.append(program)
                        continue
                    for path in paths:
                        self.cases.add_evidence(case_id, E.examine_file(path, matcher))
                        examined += 1
                parts = []
                if examined:
                    parts.append("%d file%s examined." % (examined, "" if examined == 1 else "s"))
                if missing:
                    parts.append("%s %s not running, so %s file could not be found. Press Examine again while it "
                                 "runs." % (", ".join(missing), "is" if len(missing) == 1 else "are",
                                            "its" if len(missing) == 1 else "their"))
                message = " ".join(parts) if (examined or not quiet) else ""
        except Exception as problem:  # evidence must never stop the app
            message = "Evidence could not be gathered: %s" % problem
        self.evidence_done.emit(case_id, message)

    def _evidence_done(self, case_id, message):
        with self._lock:
            self.gathering.discard(case_id)
        self.last_evidence_message = (case_id, message)
        self.changed.emit()
