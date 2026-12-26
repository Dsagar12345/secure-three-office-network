"""Finds weak settings in the configs of Cisco routers and switches.

    python audit.py configs/before

It takes a folder with one file for each device, as "show running-config" prints it. It needs
nothing but Python 3.11 or newer, and it only reads.
"""

import argparse
import datetime
import os
import pathlib
import sys

import tomllib

from checks import CHECKS, SEVERITIES, audit
from engine import report
from engine.network import read_network
from engine.plan import Plan

HERE = pathlib.Path(__file__).parent


def read_exceptions(path):
    exceptions = tomllib.loads(pathlib.Path(path).read_text(encoding="utf-8")).get("exception", [])
    for exception in exceptions:
        if exception["check"] not in CHECKS:
            sys.exit(f"{path}: there is no check called {exception['check']}.")
        if not exception.get("reason"):
            sys.exit(f"{path}: the exception for {exception['check']} has no reason.")
    return exceptions


def accept(findings, path, today=None):
    """Marks the findings that somebody has decided to live with, unless that has run out."""
    today = today or datetime.date.today()
    for exception in read_exceptions(path):
        if exception.get("until", today) < today:
            continue
        for finding in findings:
            if finding.check.name == exception["check"] and ("*" in exception["devices"] or finding.device.name in exception["devices"]):
                finding.accepted = exception["reason"]


def main():
    parser = argparse.ArgumentParser(description="Finds weak settings in the configs of Cisco routers and switches.")
    parser.add_argument(
        "folders", nargs="*", metavar="folder", help="a folder with configs, or one config. The page can compare several folders"
    )
    parser.add_argument(
        "--plan",
        default=HERE / "network.toml",
        help='what is connected to what, and who may reach what (default: network.toml). "none" for a network without a plan',
    )
    parser.add_argument(
        "--exceptions", help='findings to live with (default: exceptions.toml for the network in the plan, and "none" for others)'
    )
    parser.add_argument("--details", action="store_true", help="show every finding with the commands that repair it")
    parser.add_argument("--html", metavar="FILE", help="write a report to open in a browser")
    parser.add_argument("--json", metavar="FILE", help="write the findings for other programs")
    parser.add_argument("--sarif", metavar="FILE", help="write the findings for GitHub")
    parser.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "never"],
        default="low",
        help="end with an error if something at least this bad is found (default: low)",
    )
    parser.add_argument("--explain", metavar="CHECK", choices=[*CHECKS, "all"], help="explain one check, or all")
    arguments = parser.parse_args()

    if arguments.explain:
        print(report.explain(arguments.explain))
        return 0
    if not arguments.folders:
        parser.error("which folder?")
    for path in (arguments.plan, arguments.exceptions or "none", *arguments.folders):
        if path != "none" and not pathlib.Path(path).exists():
            sys.exit(f"There is no {path}.")
    plan = Plan(arguments.plan) if arguments.plan != "none" else None
    results = {}
    for folder in arguments.folders:
        network = read_network(folder, plan)
        if not network.devices:
            sys.exit(f'There are no configs in {folder}. They need the ending .cfg, .conf or .txt, and a line with "hostname".')
        findings = audit(network)
        # The reasons in exceptions.toml are about the network in the plan, and about no other.
        exceptions = arguments.exceptions or (HERE / "exceptions.toml" if network.plan else "none")
        if exceptions != "none":
            accept(findings, exceptions)
        if len(arguments.folders) > 1:
            print(f"\n=== {folder} ===")
        report.to_console(network, findings, arguments.details)
        name = pathlib.Path(folder).resolve().name
        results[name if name not in results else str(folder)] = network, findings

    every = [finding for _, findings in results.values() for finding in findings]
    for path, write in ((arguments.json, report.to_json), (arguments.sarif, report.to_sarif)):
        if path:
            write(every, path)
    if arguments.html:
        report.to_html(results, arguments.html)
    bad = [] if arguments.fail_on == "never" else SEVERITIES[: SEVERITIES.index(arguments.fail_on) + 1]
    return int(any(finding.check.severity in bad and not finding.accepted for finding in every))


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="replace")  # a file or an old console may not know every letter in a config
    try:
        sys.exit(main())
    except BrokenPipeError:  # "| head" has seen enough
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
