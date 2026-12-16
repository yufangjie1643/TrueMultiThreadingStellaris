"""Check a single S5 Pass 4 diagnostic JSON, including coverage of reused rows."""

import argparse
import json
from pathlib import Path
import sys


def check(probe, observe=False):
    if probe["target_build"] != "Corona Borealis v4.6.2 (9281)":
        raise ValueError("wrong game build")
    s = probe["opt_modules"]["s5_daily"]
    if s["enabled"] is not True or s["installed"] is not True:
        raise ValueError("S5 daily is inactive")
    fields = ("plans", "rejected", "cold", "warm", "fallbacks", "reused",
              "patched", "checks", "mismatches")
    counts = {name: s["pass4_delta_" + name] for name in fields}
    for name in ("verify_checks", "verify_mismatches", "hooks_failed"):
        counts[name] = s[name]
    if any(type(n) is not int or n < 0 for n in counts.values()):
        raise ValueError("invalid counter")
    if counts["mismatches"] or counts["verify_mismatches"] or counts["hooks_failed"]:
        raise ValueError("verification or hook failures")
    if not all(counts[name] for name in ("plans", "warm", "reused")):
        raise ValueError("no warm reuse, check plan eligibility and fallback counts")
    expected_verification = not observe
    if s["verify_enabled"] is not expected_verification:
        raise ValueError("verification setting does not match the selected profile")
    if observe:
        if counts["checks"]:
            raise ValueError("unexpected verification checks in observation")
    elif (counts["checks"] != counts["warm"] + counts["cold"]
          or counts["checks"] > counts["verify_checks"]):
        raise ValueError("incomplete verification coverage, capture after the dispatch joins")
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("probe", type=Path)
    parser.add_argument("--observe", action="store_true",
                        help="require active reuse without shadow verification")
    args = parser.parse_args()
    try:
        data = json.loads(args.probe.read_text(encoding="utf-8-sig"))
        counts = check(data, args.observe)
    except (KeyError, TypeError, OSError, ValueError) as exc:
        print(f"INCONCLUSIVE OR FAILED: {exc}", file=sys.stderr)
        return 1
    print("REUSE OBSERVED (no parity check)" if args.observe else "PASS (verified sample only)")
    print(" ".join(f"{k}={v}" for k, v in counts.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
