"""Single-source rule logic. Instances are private to a single ordered scan."""

from dataclasses import dataclass
from zoneinfo import ZoneInfo

from logsentinel.detection.config import DetectionConfig, Rule, WindowRule
from logsentinel.detection.models import RuleId, SecurityFinding
from logsentinel.detection.windows import Bucket, IncompleteAnalysis, Key, Observation, Windows


@dataclass(frozen=True)
class Guidance:
    title: str
    description: str
    recommendation: str
    limitation: str
    mitre: tuple[str, ...] = ()


GUIDANCE: dict[RuleId, Guidance] = {
    "LS-001": Guidance(
        "Repeated authentication failures",
        "Failed sign-ins share a source, account and host context.",
        "Check client configuration and ask the account owner about retries.",
        "Stale credentials and missing account or host labels can group benign traffic.",
        ("T1110",),
    ),
    "LS-002": Guidance(
        "Possible password spraying",
        "One source reached multiple accounts with failed login or SSH password attempts.",
        "Compare the accounts and client history with authorized shared infrastructure.",
        "Passwords are unavailable. Shared gateways and identity outages can resemble spraying.",
        ("T1110.003",),
    ),
    "LS-003": Guidance(
        "Successful login after repeated failures",
        "A success followed failures for the same source, account and host.",
        "Confirm the session and MFA history with the account owner.",
        "A corrected password is plausible. Valid account misuse (T1078) is only a hypothesis.",
        ("T1110", "T1078"),
    ),
    "LS-004": Guidance(
        "Off-hours authentication",
        "A successful sign-in occurred outside the configured local schedule.",
        "Check shift assignments, travel and approved maintenance.",
        "Time alone is weak evidence. Automated work and on-call access may be legitimate.",
    ),
    "LS-005": Guidance(
        "Repeated SSH authentication failures",
        "Failed SSH password or public-key attempts share a source and target host context.",
        "Check expected key rotation and SSH client logs.",
        "Repeated key selection and shared sources can generate this pattern.",
        ("T1110",),
    ),
    "LS-006": Guidance(
        "Excessive firewall denials",
        "Repeated deny decisions were recorded for one source.",
        "Review policy changes and the source's expected traffic.",
        "Denials alone establish neither port scanning, exploitation nor connection success.",
    ),
}

SSH = {"ssh_password", "ssh_publickey"}
AUTH = SSH | {"login"}


class Detector:
    def __init__(self, config: DetectionConfig, digest: str):
        self.config = config
        self.digest = digest
        self.zone = ZoneInfo(config.hours.timezone)
        self.windows = Windows(config.max_groups)
        self.findings: list[SecurityFinding] = []

    def _emit(
        self,
        rule: RuleId,
        settings: Rule,
        trigger: Observation,
        explanation: str,
        group: Bucket | None = None,
    ) -> None:
        if len(self.findings) >= self.config.max_findings:
            raise IncompleteAnalysis("max_findings")
        guide = GUIDANCE[rule]
        sample = group.sample(trigger, self.config.max_references) if group else (trigger,)
        first = group.records[0] if group else trigger
        observed = len(group.records) + int(group.records[-1] is not trigger) if group else 1
        self.findings.append(
            SecurityFinding(
                rule_id=rule,
                title=guide.title,
                description=guide.description,
                severity=settings.severity,
                first_observed=first.event.timestamp,
                last_observed=trigger.event.timestamp,
                source_ips=tuple(
                    sorted({str(o.event.source_ip) for o in sample if o.event.source_ip})
                ),
                usernames=tuple(sorted({o.event.user for o in sample if o.event.user})),
                hosts=tuple(sorted({o.event.host for o in sample if o.event.host})),
                evidence_sha256=self.digest,
                record_references=tuple(o.ordinal for o in sample),
                observed_count=observed,
                threshold=settings.threshold if isinstance(settings, WindowRule) else 1,
                window_seconds=settings.window_seconds
                if isinstance(settings, WindowRule)
                else None,
                explanation=explanation,
                mitre=guide.mitre,
                recommendations=(guide.recommendation,),
                limitations=(guide.limitation,),
            )
        )

    def _count(self, rule: RuleId, settings: WindowRule, key: Key, item: Observation) -> None:
        group, crossed = self.windows.record(rule, settings, key, item)
        if crossed:
            amount = (
                f"{len(group.latest)} distinct accounts"
                if group.latest
                else f"{len(group.records)} events"
            )
            self._emit(
                rule,
                settings,
                item,
                f"{amount} within {settings.window_seconds}s met threshold {settings.threshold}.",
                group,
            )

    def _off_hours(self, item: Observation) -> None:
        hours = self.config.hours
        try:
            local = item.event.timestamp.astimezone(self.zone)
        except OverflowError:
            raise IncompleteAnalysis("local_time_range") from None
        clock = local.strftime("%H:%M")
        day = local.weekday()
        if hours.start < hours.end:
            working = hours.start <= clock < hours.end
        else:
            working = clock >= hours.start or clock < hours.end
            if clock < hours.end:
                day = (day - 1) % 7
        if not working or (day >= 5 and not hours.weekends_working):
            days = "daily" if hours.weekends_working else "weekdays"
            self._emit(
                "LS-004",
                hours,
                item,
                f"Success at {local.isoformat()} outside {hours.start}–{hours.end} "
                f"{days} in {hours.timezone}.",
            )

    def _sequence(self, item: Observation, ip: str) -> None:
        rule = self.config.recovery
        event = item.event
        if not rule.enabled or not event.user or not event.host:
            return
        key = (ip, event.user, event.host)
        if event.outcome == "failure":
            self.windows.record("LS-003", rule, key, item)
        elif event.outcome == "success":
            prior = self.windows.consume(key)
            if prior and len(prior.records) >= rule.threshold:
                self._emit(
                    "LS-003",
                    rule,
                    item,
                    f"Success after {len(prior.records)} failures in {rule.window_seconds}s "
                    f"for one IP, account and host (threshold {rule.threshold}).",
                    prior,
                )

    def process(self, item: Observation) -> None:
        event = item.event
        self.windows.advance(event.timestamp)
        cfg = self.config
        if cfg.hours.enabled and event.action in AUTH and event.outcome == "success":
            self._off_hours(item)
        if not event.source_ip:
            return
        ip = str(event.source_ip)
        if event.action == "firewall_deny" and cfg.firewall.enabled:
            self._count("LS-006", cfg.firewall, (ip,), item)
        if event.action not in AUTH:
            return
        self._sequence(item, ip)
        if event.outcome != "failure":
            return
        if event.action in SSH and cfg.ssh.enabled:
            self._count("LS-005", cfg.ssh, (ip, event.host), item)
        elif cfg.failures.enabled:
            self._count("LS-001", cfg.failures, (ip, event.user, event.host), item)
        if cfg.spray.enabled and event.user and event.action != "ssh_publickey":
            self._count("LS-002", cfg.spray, (ip,), item)
