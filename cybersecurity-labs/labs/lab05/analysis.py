import math
import re
from datetime import datetime

import numpy as np
import pandas as pd
from scipy.stats import pearsonr

ALLOWED_GROUPS = {"group-1", "group-2", "group-3", "group-4"}
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
RAW_COLS = ["source_file", "card_index", "record_id", "observed_at", "group", "x", "y"]


def _parse_number(text: str) -> float:
    val = float(text.strip().replace(",", "."))
    if not math.isfinite(val) or val < 0:
        raise ValueError("Від'ємне або нескінченне число")
    return val


def clean_records(raw_df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    if raw_df.empty:
        raise ValueError("Первинна таблиця порожня.")

    valid_rows = []
    rejected_rows = []

    for _, row in raw_df.iterrows():
        record_id = str(row["record_id"]).strip()
        observed_at = str(row["observed_at"]).strip()
        group = str(row["group"]).strip()
        x_raw = str(row["x"]).strip()
        y_raw = str(row["y"]).strip()

        reason = None
        if not record_id:
            reason = "Порожній record_id"
        elif not DATE_RE.match(observed_at):
            reason = f"Некоректний формат дати: {observed_at}"
        else:
            try:
                datetime.strptime(observed_at, "%Y-%m-%d")
            except ValueError:
                reason = f"Неіснуюча дата: {observed_at}"

        if reason is None and group not in ALLOWED_GROUPS:
            reason = f"Невідома група: {group}"

        x_val = None
        y_val = None
        if reason is None:
            if not x_raw:
                reason = "Відсутній x"
            else:
                try:
                    x_val = _parse_number(x_raw)
                except ValueError:
                    reason = f"Некоректний x: {x_raw}"

        if reason is None:
            if y_raw in {"", "—"}:
                y_val = None
            else:
                try:
                    y_val = _parse_number(y_raw)
                except ValueError:
                    reason = f"Некоректний y: {y_raw}"

        if reason is not None:
            rejected_rows.append({**row.to_dict(), "reason": reason})
        else:
            valid_rows.append(
                {
                    "source_file": row["source_file"],
                    "card_index": int(row["card_index"]),
                    "record_id": record_id,
                    "observed_at": observed_at,
                    "group": group,
                    "x": x_val,
                    "y": y_val if y_val is not None else np.nan,
                }
            )

    rejected_df = pd.DataFrame(rejected_rows, columns=[*RAW_COLS, "reason"])
    if not valid_rows:
        raise ValueError("Після очищення не залишилося жодного придатного рядка.")

    valid_df = pd.DataFrame(valid_rows, columns=RAW_COLS)
    clean_df = valid_df.drop_duplicates(subset=["record_id"], keep="first").reset_index(
        drop=True
    )

    quality = {
        "raw_count": len(raw_df),
        "rejected_count": len(rejected_df),
        "duplicate_count": len(valid_df) - len(clean_df),
        "clean_count": len(clean_df),
        "missing_y_count": int(clean_df["y"].isna().sum()),
    }
    return clean_df, rejected_df, quality


def _calc_corr(x_arr: np.ndarray, y_arr: np.ndarray) -> dict:
    pairs = len(x_arr)
    if pairs < 3:
        return {"pairs": pairs, "r": None, "status": "insufficient_data"}
    if np.ptp(x_arr) == 0 or np.ptp(y_arr) == 0:
        return {"pairs": pairs, "r": None, "status": "constant_input"}

    r = float(pearsonr(x_arr, y_arr).statistic)
    if not math.isfinite(r):
        raise ValueError("Коефіцієнт кореляції нескінченний.")
    return {"pairs": pairs, "r": r, "status": "ok"}


def analyze_data(
    clean_df: pd.DataFrame, quality: dict, variant: int, threshold: float
) -> tuple[pd.DataFrame, dict]:
    summary_rows = []
    for group_name, grp in clean_df.groupby("group", sort=True):
        known = grp["y"].dropna()
        summary_rows.append(
            {
                "group": group_name,
                "rows": len(grp),
                "known_y": len(known),
                "missing_y": int(len(grp) - len(known)),
                "mean_y": float(known.mean()) if len(known) > 0 else "",
                "median_y": float(known.median()) if len(known) > 0 else "",
                "above_count": int((known >= threshold).sum()) if len(known) > 0 else 0,
            }
        )

    group_summary_df = (
        pd.DataFrame(summary_rows).sort_values("group").reset_index(drop=True)
    )

    all_y = clean_df["y"].dropna().to_numpy(dtype=float)
    if len(all_y) > 0:
        mean_y = float(np.mean(all_y))
        std_y = float(np.std(all_y, ddof=0))
        if not (math.isfinite(mean_y) and math.isfinite(std_y)):
            raise ValueError("Помилка обчислення mean_y або std_y.")
    else:
        mean_y = None
        std_y = None

    valid_pairs = clean_df.dropna(subset=["x", "y"])
    overall_corr = _calc_corr(
        valid_pairs["x"].to_numpy(dtype=float),
        valid_pairs["y"].to_numpy(dtype=float),
    )

    by_group_corr = {}
    for group_name, grp in clean_df.groupby("group", sort=True):
        grp_pairs = grp.dropna(subset=["x", "y"])
        by_group_corr[group_name] = _calc_corr(
            grp_pairs["x"].to_numpy(dtype=float),
            grp_pairs["y"].to_numpy(dtype=float),
        )

    summary = {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": {"mean_y": mean_y, "std_y": std_y},
        "correlation": {"overall": overall_corr, "by_group": by_group_corr},
    }
    return group_summary_df, summary
