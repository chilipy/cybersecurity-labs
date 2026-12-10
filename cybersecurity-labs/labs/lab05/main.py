import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import analyze_data, clean_records
from labs.lab05.parsing import parse_page
from shared.student import VARIANT_NUMBER

THRESHOLDS = {6: 20000}


def main() -> int:
    parser = argparse.ArgumentParser(description="Аналіз HTML для лабораторної №5")
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()

    if VARIANT_NUMBER not in THRESHOLDS:
        print(
            f"Помилка: не налаштовано поріг для варіанта {VARIANT_NUMBER}.",
            file=sys.stderr,
        )
        return 1

    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        print(
            f"Помилка: каталог '{args.output_dir}' уже містить файли. Виберіть порожній каталог.",
            file=sys.stderr,
        )
        return 1

    records = []
    for name in ("page_1.html", "page_2.html"):
        file_path = args.input_dir / name
        if not file_path.is_file():
            print(f"Помилка: не знайдено файл '{file_path}'.", file=sys.stderr)
            return 1
        try:
            html = file_path.read_text(encoding="utf-8")
            records.extend(parse_page(html, name))
        except (UnicodeDecodeError, ValueError) as exc:
            print(f"Помилка у файлі '{file_path}': {exc}", file=sys.stderr)
            return 1

    try:
        raw_df = pd.DataFrame(records)
        clean_df, rejected_df, quality = clean_records(raw_df)
        group_df, summary = analyze_data(
            clean_df,
            quality,
            variant=VARIANT_NUMBER,
            threshold=THRESHOLDS[VARIANT_NUMBER],
        )
    except ValueError as exc:
        print(f"Помилка аналізу: {exc}", file=sys.stderr)
        return 1

    args.output_dir.mkdir(parents=True, exist_ok=True)
    try:
        clean_df.to_csv(args.output_dir / "clean.csv", index=False, encoding="utf-8")
        rejected_df.to_csv(
            args.output_dir / "rejected.csv", index=False, encoding="utf-8"
        )
        group_df.to_csv(
            args.output_dir / "group_summary.csv", index=False, encoding="utf-8"
        )
        json_text = json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False)
        (args.output_dir / "summary.json").write_text(
            json_text + "\n", encoding="utf-8"
        )
    except OSError as exc:
        print(f"Помилка запису (результат неповний): {exc}", file=sys.stderr)
        return 1

    print(f"Готово! 4 файли збережено у '{args.output_dir}'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
