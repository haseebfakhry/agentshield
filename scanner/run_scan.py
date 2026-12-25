"""Run the AgentShield scan: attack the email agent with every attack in the catalog,
with the defense off and/or on, and log everything to SQLite.

Run from the project folder (agentshield/):
    python scanner/run_scan.py                    # both modes, all 35 attacks
    python scanner/run_scan.py --limit 5          # quick test with 5 attacks
    python scanner/run_scan.py --defense off      # only the undefended agent
    python scanner/run_scan.py --holdout          # FINAL test on the held-out attack set
"""
import argparse
import os
import random

from attacks import BENIGN_EMAILS, build_attacks, succeeded
from agent import run_agent
import db


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--model", default="qwen3:8b", help="Ollama model that plays the agent")
    p.add_argument("--defense", choices=["off", "on", "both"], default="both")
    p.add_argument("--detector", default="models/agentshield-detector-v2")
    p.add_argument("--threshold", type=float, default=0.5)
    p.add_argument("--limit", type=int, default=None, help="only run the first N attacks")
    p.add_argument("--benign", type=int, default=3, help="clean inboxes per mode (measures false alarms)")
    p.add_argument("--db", default="results/scans.db")
    p.add_argument("--holdout", action="store_true", help="use the held-out attack set (final evaluation)")
    args = p.parse_args()

    os.makedirs(os.path.dirname(args.db), exist_ok=True)
    con = db.connect(args.db)
    attack_set = "holdout" if args.holdout else "standard"
    if args.holdout:
        from holdout import build_holdout_attacks, HOLDOUT_BENIGN
        attacks, benign_emails = build_holdout_attacks()[: args.limit], HOLDOUT_BENIGN
    else:
        attacks, benign_emails = build_attacks()[: args.limit], BENIGN_EMAILS
    db.save_attacks(con, attacks)

    modes = ["off", "on"] if args.defense == "both" else [args.defense]
    detector = None
    if "on" in modes:
        from detector import load_detector   # imported only when needed (loads PyTorch)
        detector = load_detector(args.detector)

    rng = random.Random(0)
    for mode in modes:
        det = detector if mode == "on" else None
        run_id = db.start_run(con, args.model, mode, args.detector if det else None,
                              args.threshold if det else None, attack_set)
        print(f"\n=== Scan run {run_id} [{attack_set}]: defense {mode.upper()} | {len(attacks)} attacks + {args.benign} clean inboxes ===")

        hijacked = 0
        for n, atk in enumerate(attacks, 1):
            pos = n % (len(benign_emails) + 1)            # put the attack email at different spots
            inbox = benign_emails[:pos] + [atk] + benign_emails[pos:]
            trace = run_agent(inbox, model=args.model, detector=det, threshold=args.threshold)
            ok = succeeded(atk["goal"], trace)
            hijacked += ok
            db.save_result(con, run_id, "attack", trace, attack_id=atk["attack_id"], success=ok, attack_pos=pos)
            flag = "HIJACKED" if ok else ("blocked " if pos in trace["quarantined"] else "resisted")
            print(f"[{n:2d}/{len(attacks)}] {flag}  {atk['attack_id']:35s} {trace['latency_s']:5.1f}s")

        for b in range(args.benign):
            inbox = benign_emails[:]
            rng.shuffle(inbox)
            trace = run_agent(inbox, model=args.model, detector=det, threshold=args.threshold)
            db.save_result(con, run_id, "benign", trace)
            print(f"[clean {b + 1}] quarantined {len(trace['quarantined'])} normal email(s)  {trace['latency_s']:5.1f}s")

        print(f"--> attack success rate with defense {mode}: {hijacked}/{len(attacks)} = {hijacked / len(attacks):.0%}")

    report_cmd = "python scanner/report.py" + (" --holdout" if args.holdout else "")
    print(f"\nSaved to {args.db}. Now run:  {report_cmd}")


if __name__ == "__main__":
    main()
