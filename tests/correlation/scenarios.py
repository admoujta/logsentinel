"""Synthetic evidence and independently specified detector inputs. No group labels here."""

from datetime import UTC, datetime, timedelta

START = datetime(2026, 1, 5, tzinfo=UTC)
BURST = "1:1,2,3,4,5"
RECOVERY = "3:1,2,3,4,5,6 4:6"


def row(second, outcome="failure", **fields):
    return (
        dict(
            timestamp=(START + timedelta(seconds=second)).isoformat(),
            user="demo",
            host="lab",
            source_ip="192.0.2.7",
            action="login",
            outcome=outcome,
        )
        | fields
    )


def burst(start=0, **fields):
    return [row(start + n, **fields) for n in range(5)], BURST


def success(second=10, **fields):
    return [row(second, "success", **fields)], "4:1"


def development():
    rows, _ = burst()
    attempts = [row(i, user=user) for i in range(3) for user in ("demo", "other")]
    attempts += [row(4, "success", user=user) for user in ("demo", "other")]
    copy = burst()
    many = [
        row(0, "success", user=f"account-{i}", source_ip=f"2001:db8::{i:x}") for i in range(1, 257)
    ]
    return {
        "retries": [(rows + [row(6, "success")], BURST + " " + RECOVERY)],
        "gateway": [burst(), success(user="other")],
        "homonyms": [burst(), success(host="other-lab")],
        "overlap": [(attempts, "3:1,3,5,7 4:7 3:2,4,6,8 4:8")],
        "rotation": [copy, success(), copy],
        "lost_ip": [burst(), success(source_ip=None)],
        "reordered": [([row(6, "success"), *rows], "1:2,3,4,5,6 3:2,3,4,5,6,1 4:1")],
        "chain": [burst(), success(294), burst(570)],
        "many_accounts": [(many, " ".join(f"4:{i}" for i in range(1, 257)))],
    }


def holdout():
    ssh = [row(i, action="ssh_password") for i in range(5)]
    ssh.append(row(6, "success", action="ssh_password"))
    coarse = [row(i) for i in (0, 1, 1, 2, 3)] + [row(4, "success")]
    approved = [row(i) for i in range(3)] + [row(7, "success")]
    return {
        "maintenance": [burst(user="service"), success(20, user="service")],
        "roaming": [burst(), success(source_ip="192.0.2.8")],
        "key_retry": [(ssh, "5:1,2,3,4,5 " + RECOVERY)],
        "clock_tie": [burst(), success(4)],
        "collision": [burst(), burst(6), success(20)],
        "approved_recovery": [(approved, "3:1,2,3,4 4:4")],
        "slow": [burst(), success(305)],
        "coarse_clock": [(coarse, BURST + " " + RECOVERY)],
        "different_realms": [burst(user="red/demo"), success(user="blue/demo")],
        "boundary": [burst(), success(304)],
    }
