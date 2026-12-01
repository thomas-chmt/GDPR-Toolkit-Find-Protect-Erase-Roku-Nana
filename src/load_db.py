import shutil
from pathlib import Path

import duckdb

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
EXPORTS = ROOT / "exports"
DB = ROOT / "shopfast.duckdb"
EXPORTED_FILES = ["marketing_campaign_export.csv"]


def main() -> None:
    DB.unlink(missing_ok=True)
    con = duckdb.connect(str(DB))
    con.execute("CREATE SCHEMA raw")
    for csv_file in sorted(DATA.glob("*.csv")):
        table = csv_file.stem
        con.execute(
            f"CREATE TABLE raw.{table} AS SELECT * FROM read_csv(?, header = true, all_varchar = true)",
            [str(csv_file)],
        )
        n = con.execute(f"SELECT count(*) FROM raw.{table}").fetchone()[0]
        print(f"raw.{table:<28} {n:>6} rows")
    con.close()

    EXPORTS.mkdir(exist_ok=True)
    for name in EXPORTED_FILES:
        shutil.copy(DATA / name, EXPORTS / name)
        print(f"exports/{name} reset")
    print(f"Database ready: {DB.name}")


if __name__ == "__main__":
    main()
