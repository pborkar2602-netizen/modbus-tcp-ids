"""
Verification and recovery script for CIC Modbus 2023 03-21-2023 attack logs.
Compares 03-21-2023-1-original.csv against 03-21-2023-1-formatted.xlsx.
Recovers full microsecond datetime timestamps into data/processed/cic_log_0321_recovered.csv.

Source Citations:
- Approved Decisions (docs/DECISIONS.md, 2026-11-08)
"""

import csv
import datetime
import os
import sys
import openpyxl

CSV_PATH = os.path.join(
    "E:\\MODBUS\\Modbus Dataset",
    "Modbus Dataset",
    "attack",
    "compromised-scada",
    "attack logs",
    "03-21-2023",
    "03-21-2023-1-original.csv",
)
XLSX_PATH = os.path.join(
    "E:\\MODBUS\\Modbus Dataset",
    "Modbus Dataset",
    "attack",
    "compromised-scada",
    "attack logs",
    "03-21-2023",
    "03-21-2023-1-formatted.xlsx",
)
OUT_PATH = os.path.join("data", "processed", "cic_log_0321_recovered.csv")


def verify_and_recover() -> bool:
    if not os.path.exists(CSV_PATH):
        print(f"Error: CSV file not found at {CSV_PATH}", file=sys.stderr)
        return False
    if not os.path.exists(XLSX_PATH):
        print(f"Error: XLSX file not found at {XLSX_PATH}", file=sys.stderr)
        return False

    with open(CSV_PATH, "r", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        csv_rows = list(reader)

    wb = openpyxl.load_workbook(XLSX_PATH, read_only=True, data_only=True)
    sheet = wb.active

    xlsx_rows = list(sheet.iter_rows(values_only=True))
    xlsx_headers = xlsx_rows[0]
    xlsx_data = xlsx_rows[1:]

    col_idx = {h: i for i, h in enumerate(xlsx_headers)}

    if len(csv_rows) != len(xlsx_data):
        print(f"Mismatch in row counts: CSV={len(csv_rows)}, XLSX={len(xlsx_data)}")
        return False

    mismatches = 0
    for idx in range(len(csv_rows)):
        c_row = csv_rows[idx]
        x_row = xlsx_data[idx]

        if str(c_row["TargetIP"]).strip() != str(x_row[col_idx["TargetIP"]]).strip():
            mismatches += 1
        if str(c_row["Attack"]).strip() != str(x_row[col_idx["Attack"]]).strip():
            mismatches += 1
        if str(c_row["TransactionID"]).strip() != str(x_row[col_idx["TransactionID"]]).strip():
            mismatches += 1

    if mismatches > 0:
        print(f"Non-timestamp column mismatches found: {mismatches}")
        return False

    ts_idx = col_idx["Timestamp"]
    timestamps = [r[ts_idx] for r in xlsx_data]
    target_date = datetime.date(2023, 3, 21)

    all_datetimes = all(isinstance(t, (datetime.datetime, datetime.date)) for t in timestamps)
    all_on_date = all(t.date() == target_date for t in timestamps if isinstance(t, (datetime.datetime, datetime.date)))
    is_monotonic = all(timestamps[i] >= timestamps[i - 1] for i in range(1, len(timestamps)))

    if not (all_datetimes and all_on_date and is_monotonic):
        print(f"Timestamp validation failed: datetimes={all_datetimes}, on_date={all_on_date}, monotonic={is_monotonic}")
        return False

    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    with open(OUT_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(xlsx_headers)
        for r in xlsx_data:
            formatted_row = list(r)
            if isinstance(formatted_row[ts_idx], datetime.datetime):
                formatted_row[ts_idx] = formatted_row[ts_idx].strftime("%Y-%m-%d %H:%M:%S.%f")
            writer.writerow(formatted_row)

    print(f"Successfully verified and wrote {len(xlsx_data)} rows to {OUT_PATH}")
    return True


if __name__ == "__main__":
    success = verify_and_recover()
    if not success:
        sys.exit(1)
