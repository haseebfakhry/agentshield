"""Print the scan report by running every query in report.sql against the results database.

    python scanner/report.py             # standard attack set
    python scanner/report.py --holdout   # held-out attack set (final evaluation)
"""
import os
import sqlite3
import sys

import pandas as pd

args = [a for a in sys.argv[1:] if a != "--holdout"]
ATTACK_SET = "holdout" if "--holdout" in sys.argv else "standard"
DB = args[0] if args else "results/scans.db"
SQL_FILE = os.path.join(os.path.dirname(__file__), "report.sql")

pd.set_option("display.width", 200)
pd.set_option("display.max_colwidth", 80)

con = sqlite3.connect(DB)
print(f"Report for attack set: {ATTACK_SET}")
blocks = open(SQL_FILE).read().split("-- name:")[1:]
for block in blocks:
    title, query = block.split("\n", 1)
    print(f"\n### {title.strip()}")
    df = pd.read_sql_query(query, con, params={"set": ATTACK_SET})
    print(df.to_string(index=False) if len(df) else "(no rows)")
