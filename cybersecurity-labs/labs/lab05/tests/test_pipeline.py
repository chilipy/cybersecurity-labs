import pandas as pd
import pytest

from labs.lab05.analysis import analyze_data, clean_records
from labs.lab05.parsing import parse_page


def test_parse_ignores_outside_container() -> None:
    html = """
    <html><body>
      <aside><span class="y">999999</span>Поза контейнером</aside>
      <main id="measurements">
        <article class="measurement" data-id="V06-001">
          <time datetime="2026-10-19">2026-10-19</time>
          <span class="group">group-1</span>
          <span class="x">5</span>
          <span class="y">25000,50</span>
        </article>
      </main>
    </body></html>
    """
    rows = parse_page(html, "page_1.html")
    assert len(rows) == 1
    assert rows[0]["record_id"] == "V06-001"


def test_cleaning_comma_missing_and_bad_y() -> None:
    raw = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "A1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "3",
                "y": "12500,5",
            },
            {
                "source_file": "page_1.html",
                "card_index": 2,
                "record_id": "A2",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "4",
                "y": "—",
            },
            {
                "source_file": "page_1.html",
                "card_index": 3,
                "record_id": "A3",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "5",
                "y": "abc",
            },
        ]
    )
    clean_df, rejected_df, quality = clean_records(raw)
    assert quality["clean_count"] == 2
    assert quality["rejected_count"] == 1
    assert clean_df.loc[0, "y"] == pytest.approx(12500.5)
    assert pd.isna(clean_df.loc[1, "y"])
    assert list(rejected_df["record_id"]) == ["A3"]


def test_duplicate_id_keeps_first() -> None:
    raw = pd.DataFrame(
        [
            {
                "source_file": "page_1.html",
                "card_index": 1,
                "record_id": "D1",
                "observed_at": "2026-10-19",
                "group": "group-1",
                "x": "2",
                "y": "10000",
            },
            {
                "source_file": "page_2.html",
                "card_index": 2,
                "record_id": "D1",
                "observed_at": "2026-10-20",
                "group": "group-2",
                "x": "9",
                "y": "99999",
            },
        ]
    )
    clean_df, _, quality = clean_records(raw)
    assert quality["duplicate_count"] == 1
    assert clean_df.loc[0, "source_file"] == "page_1.html"


def test_control_example() -> None:
    clean_df = pd.DataFrame(
        {
            "source_file": ["page_1.html"] * 3,
            "card_index": [1, 2, 3],
            "record_id": ["R1", "R2", "R3"],
            "observed_at": ["2026-10-19"] * 3,
            "group": ["group-1"] * 3,
            "x": [1.0, 2.0, 3.0],
            "y": [10.0, float("nan"), 30.0],
        }
    )
    quality = {
        "raw_count": 3,
        "rejected_count": 0,
        "duplicate_count": 0,
        "clean_count": 3,
        "missing_y_count": 1,
    }
    group_df, summary = analyze_data(clean_df, quality, variant=6, threshold=30)
    assert group_df.loc[0, "above_count"] == 1
    assert summary["numpy_summary"]["mean_y"] == pytest.approx(20.0)
    assert summary["numpy_summary"]["std_y"] == pytest.approx(10.0)
    assert summary["correlation"]["overall"]["status"] == "insufficient_data"


def test_negative_correlation() -> None:
    clean_df = pd.DataFrame(
        {
            "source_file": ["page_1.html"] * 3,
            "card_index": [1, 2, 3],
            "record_id": ["C1", "C2", "C3"],
            "observed_at": ["2026-10-19"] * 3,
            "group": ["group-1"] * 3,
            "x": [1.0, 2.0, 3.0],
            "y": [3.0, 2.0, 1.0],
        }
    )
    quality = {
        "raw_count": 3,
        "rejected_count": 0,
        "duplicate_count": 0,
        "clean_count": 3,
        "missing_y_count": 0,
    }
    _, summary = analyze_data(clean_df, quality, variant=6, threshold=20000)
    assert summary["correlation"]["overall"]["r"] == pytest.approx(-1.0)
