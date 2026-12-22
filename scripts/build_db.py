"""Build data/ics_project.db from the three raw files, then run the SQL in order.

Usage (from the repository root):
    python scripts/build_db.py

Needs only the Python standard library. Expects in data/raw/:
    CISA_ICS_ADV_Master.csv
    known_exploited_vulnerabilities.csv
    epss_scores-2026-10-12.csv.gz   (or the same file uncompressed, .csv)
Download links: data/raw/SOURCES.md.

The raw tables get the same names and columns that DB Browser for SQLite
created when the data were first imported by hand:
    ics_raw   all columns of the CSV, as text
    kev_raw   all columns of the CSV, as text
    epss_raw  imported WITHOUT header: columns field1, field2, field3,
              including the comment line and the header line (2 junk rows
              that sql/02_clean.sql removes)
"""
import csv
import gzip
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "data" / "raw"
DB = ROOT / "data" / "ics_project.db"

# Order matters. 01_explore.sql only reads (exploration) and 05a_migrate_dq.sql
# was a one-off migration of the hand-built database: neither is needed here.
SQL_STEPS = ["02_clean.sql", "03_verify.sql", "04_sample.sql", "05_data_quality.sql", "06_equal_budget.sql"]

# Rows loaded in the original database (data/raw/SOURCES.md).
EXPECTED = {"ics_raw": 4067, "kev_raw": 1739, "epss_raw": 385989}


def read_csv(path, header=True):
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.reader(f))
    if header:
        return rows[0], rows[1:]
    width = max(len(r) for r in rows)
    return [f"field{i}" for i in range(1, width + 1)], rows


def load(con, table, columns, rows):
    cols = ", ".join(f'"{c}" TEXT' for c in columns)
    con.execute(f'CREATE TABLE "{table}" ({cols})')
    marks = ", ".join("?" for _ in columns)
    padded = [r + [None] * (len(columns) - len(r)) for r in rows]
    con.executemany(f'INSERT INTO "{table}" VALUES ({marks})', padded)


def find(name_options):
    for name in name_options:
        if (RAW / name).exists():
            return RAW / name
    sys.exit(f"Missing file in data/raw/: {name_options[0]} (see data/raw/SOURCES.md)")


def main():
    files = {
        "ics_raw": (find(["CISA_ICS_ADV_Master.csv"]), True),
        "kev_raw": (find(["known_exploited_vulnerabilities.csv"]), True),
        "epss_raw": (find(["epss_scores-2026-10-12.csv.gz", "epss_scores-2026-10-12.csv"]), False),
    }
    if DB.exists():
        DB.unlink()
    con = sqlite3.connect(DB)

    print("1. Loading raw files")
    for table, (path, header) in files.items():
        columns, rows = read_csv(path, header)
        load(con, table, columns, rows)
        flag = "OK" if len(rows) == EXPECTED[table] else f"expected {EXPECTED[table]:,}"
        print(f"   {table:<9} {len(rows):>8,} rows  {flag}")
    con.commit()

    print("2. Running SQL")
    for step in SQL_STEPS:
        con.executescript((ROOT / "sql" / step).read_text(encoding="utf-8"))
        print(f"   {step}")
    con.commit()

    print("3. Key results (compare with the README)")
    q = con.execute
    n, kev = q("SELECT COUNT(*), SUM(en_kev) FROM aviso").fetchone()
    print(f"   advisories: {n:,}  in KEV: {kev}")
    n9, kev9 = q("SELECT COUNT(*), SUM(en_kev) FROM aviso WHERE cvss >= 9").fetchone()
    print(f"   CVSS >= 9: {n9:,} advisories, {kev9} in KEV ({100 * kev9 / n9:.1f} %)")
    for rule, cond in [("CVSS >= 9", "cvss >= 9"), ("EPSS >= 0.1", "epss_max >= 0.1")]:
        # Same logic as sql/03_verify.sql, block 3 (a NULL score means "do not patch").
        a, hit, miss, tot = q(
            f"WITH r AS (SELECT CASE WHEN {cond} THEN 1 ELSE 0 END AS p, en_kev"
            f" FROM aviso WHERE cvss IS NOT NULL)"
            f" SELECT SUM(p), SUM(p * en_kev), SUM((1 - p) * en_kev), SUM(en_kev) FROM r"
        ).fetchone()
        print(f"   {rule:<12} patch {a:,}  in KEV {hit}  missed {miss}  KEV coverage {100 * hit / tot:.1f} %")
    print("   same number of patches (sql/06_equal_budget.sql):")
    for regla, k, _, _, _, lo, hi, exp in q("SELECT * FROM mismo_presupuesto"):
        rng = f"{lo}" if lo == hi else f"{lo}-{hi}, expected {exp}"
        print(f"     {regla:<14} patch {k:,}  in KEV {rng}")
    # Optional: prospective check with the EPSS of one year earlier (sql/07_prospective_check.sql)
    prev = [RAW / n for n in ("epss_scores-2025-10-12.csv.gz", "epss_scores-2025-10-12.csv") if (RAW / n).exists()]
    if prev:
        columns, rows = read_csv(prev[0], header=False)
        load(con, "epss_t0_raw", columns, rows)
        con.executescript((ROOT / "sql" / "07_prospective_check.sql").read_text(encoding="utf-8"))
        r = q("SELECT COUNT(*), SUM(entra_en_kev), SUM(cvss >= 9), SUM((cvss >= 9) * entra_en_kev),"
              " SUM(COALESCE(epss_t0, 0) >= 0.1), SUM((COALESCE(epss_t0, 0) >= 0.1) * entra_en_kev) FROM prospectivo").fetchone()
        print(f"   prospective check (EPSS of 2025-10-12): {r[0]:,} advisories, {r[1]} entered KEV later;"
              f" CVSS >= 9 patches {r[2]:,} and catches {r[3]}; EPSS >= 0.1 patches {r[4]:,} and catches {r[5]}")
    else:
        print("   prospective check skipped (optional file data/raw/epss_scores-2025-10-12.csv.gz not found)")
    print(f"   sample (Part 2): {q('SELECT COUNT(*) FROM muestra').fetchone()[0]} advisories")
    print("   data quality scorecard:")
    for row in q("SELECT * FROM v_scorecard"):
        print("     ", row)
    con.close()
    print(f"Done: {DB.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
