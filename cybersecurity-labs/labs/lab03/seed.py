import json
import logging
import sqlite3
from contextlib import closing
from pathlib import Path

from labs.lab03.database import get_connection, initialize_database

SEED_PATH = Path(__file__).resolve().parent / "data" / "seed.json"
VALID_STATUSES = {"new", "in_progress", "done"}

logger = logging.getLogger(__name__)


def _parse_categories(raw_categories: object) -> tuple[list[tuple[int, str]], set[int]]:
    """Перевірити масив категорій із seed.json та повернути рядки й множину id."""
    if not isinstance(raw_categories, list) or not raw_categories:
        raise ValueError("Поле 'categories' має бути непорожнім списком.")

    rows: list[tuple[int, str]] = []
    seen_ids: set[int] = set()
    seen_names: set[str] = set()

    for item in raw_categories:
        if not isinstance(item, dict):
            raise ValueError("Кожна категорія має бути JSON-об'єктом.")
        cat_id = item.get("id")
        name = item.get("name")
        if type(cat_id) is not int or cat_id <= 0:
            raise ValueError("Поле 'id' категорії має бути додатним цілим числом.")
        if not isinstance(name, str) or not (2 <= len(name.strip()) <= 40):
            raise ValueError("Поле 'name' категорії має містити від 2 до 40 символів.")
        clean_name = name.strip()
        if cat_id in seen_ids or clean_name in seen_names:
            raise ValueError("Категорії у початкових даних не повинні дублюватися.")
        seen_ids.add(cat_id)
        seen_names.add(clean_name)
        rows.append((cat_id, clean_name))

    return rows, seen_ids


def _parse_records(
    raw_records: object,
    valid_category_ids: set[int],
) -> list[tuple[str, str, int, int, str]]:
    """Перевірити масив записів для 6-го варіанта (цілий value >= 0, без id)."""
    if not isinstance(raw_records, list) or not raw_records:
        raise ValueError("Поле 'records' має бути непорожнім списком.")

    rows: list[tuple[str, str, int, int, str]] = []
    seen_codes: set[str] = set()

    for item in raw_records:
        if not isinstance(item, dict):
            raise ValueError("Кожен запис має бути JSON-об'єктом.")
        if "id" in item:
            raise ValueError("У seed.json не слід задавати поле 'id' для записів.")

        code = item.get("code")
        title = item.get("title")
        category_id = item.get("category_id")
        value = item.get("value")
        status = item.get("status")

        if not isinstance(code, str) or not (3 <= len(code.strip()) <= 40):
            raise ValueError("Поле 'code' має містити від 3 до 40 символів.")
        clean_code = code.strip()
        if clean_code in seen_codes:
            raise ValueError(f"Дублікат коду '{clean_code}' у початкових даних.")
        seen_codes.add(clean_code)

        if not isinstance(title, str) or not (3 <= len(title.strip()) <= 120):
            raise ValueError("Поле 'title' має містити від 3 до 120 символів.")
        if (
            type(category_id) is not int
            or category_id <= 0
            or category_id not in valid_category_ids
        ):
            raise ValueError(
                "Поле 'category_id' має вказувати на наявну категорію з id > 0."
            )
        if type(value) is not int or value < 0:
            raise ValueError("Поле 'value' має бути цілим числом >= 0.")
        if not isinstance(status, str) or status not in VALID_STATUSES:
            raise ValueError("Поле 'status' має бути одним із: new, in_progress, done.")

        rows.append((clean_code, title.strip(), category_id, value, status))

    return rows


def seed_database(seed_path: Path = SEED_PATH) -> None:
    """Заповнити порожню базу в одній транзакції; не змінювати непорожню базу."""
    initialize_database()
    try:
        payload = json.loads(seed_path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Кореневий елемент seed.json має бути об'єктом.")
        categories_rows, valid_ids = _parse_categories(payload.get("categories"))
        records_rows = _parse_records(payload.get("records"), valid_ids)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        logger.error("Помилка початкових даних: %s", exc)
        raise SystemExit(f"Помилка початкових даних: {exc}") from exc

    with closing(get_connection()) as connection:
        cat_count = connection.execute("SELECT COUNT(*) FROM categories").fetchone()[0]
        rec_count = connection.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        if cat_count > 0 or rec_count > 0:
            print("База вже містить дані — початкове заповнення пропущено.")
            return

        try:
            with connection:
                connection.executemany(
                    "INSERT INTO categories (id, name) VALUES (?, ?)",
                    categories_rows,
                )
                connection.executemany(
                    """
                    INSERT INTO records (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    records_rows,
                )
        except sqlite3.Error as exc:
            logger.error("Помилка транзакції під час seed: %s", exc)
            raise SystemExit("Помилка запису початкових даних у базу.") from exc

    print(f"Додано категорій: {len(categories_rows)}, записів: {len(records_rows)}.")


if __name__ == "__main__":
    seed_database()
