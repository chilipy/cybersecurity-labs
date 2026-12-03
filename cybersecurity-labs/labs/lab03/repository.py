import logging
import sqlite3
from contextlib import closing

from labs.lab03.database import get_connection

logger = logging.getLogger(__name__)


class DatabaseOperationError(Exception):
    """Внутрішня помилка роботи з базою даних."""


class NotFoundError(Exception):
    """Сутність не знайдена."""


class ConflictError(Exception):
    """Конфлікт унікальності або обмеження цілісності."""


def _fetch_record_by_id(connection: sqlite3.Connection, record_id: int) -> dict | None:
    """Повернути запис із назвою категорії через JOIN за id."""
    connection.row_factory = sqlite3.Row
    row = connection.execute(
        """
        SELECT
            r.id,
            r.code,
            r.title,
            r.category_id,
            c.name AS category_name,
            r.value,
            r.status
        FROM records AS r
        INNER JOIN categories AS c ON c.id = r.category_id
        WHERE r.id = ?
        """,
        (record_id,),
    ).fetchone()
    return dict(row) if row is not None else None


def list_categories() -> list[dict]:
    """Повернути список категорій за зростанням id."""
    try:
        with closing(get_connection()) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                "SELECT id, name FROM categories ORDER BY id ASC"
            ).fetchall()
            return [dict(row) for row in rows]
    except sqlite3.Error as exc:
        logger.error("Помилка читання категорій: %s", exc)
        raise DatabaseOperationError("Не вдалося отримати список категорій.") from exc


def create_category(name: str) -> dict:
    """Створити категорію та повернути її запис."""
    try:
        with closing(get_connection()) as connection:
            connection.row_factory = sqlite3.Row
            with connection:
                cursor = connection.execute(
                    "INSERT INTO categories (name) VALUES (?)", (name,)
                )
            row = connection.execute(
                "SELECT id, name FROM categories WHERE id = ?",
                (cursor.lastrowid,),
            ).fetchone()
            return dict(row)
    except sqlite3.IntegrityError as exc:
        raise ConflictError("Категорія з такою назвою вже існує.") from exc
    except sqlite3.Error as exc:
        logger.error("Помилка створення категорії: %s", exc)
        raise DatabaseOperationError("Не вдалося створити категорію.") from exc


def delete_category(category_id: int) -> None:
    """Видалити категорію за id, якщо вона порожня."""
    try:
        with closing(get_connection()) as connection:
            exists = connection.execute(
                "SELECT 1 FROM categories WHERE id = ?", (category_id,)
            ).fetchone()
            if exists is None:
                raise NotFoundError("Категорію не знайдено.")
            with connection:
                connection.execute(
                    "DELETE FROM categories WHERE id = ?", (category_id,)
                )
    except NotFoundError:
        raise
    except sqlite3.IntegrityError as exc:
        raise ConflictError(
            "Категорія містить записи та не може бути видалена."
        ) from exc
    except sqlite3.Error as exc:
        logger.error("Помилка видалення категорії %s: %s", category_id, exc)
        raise DatabaseOperationError("Не вдалося видалити категорію.") from exc


def list_records(
    *,
    category_id: int | None = None,
    status: str | None = None,
    min_value: int | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[dict]:
    """Повернути записи з фільтрами, пошуком через instr(), сортуванням за id та пагінацією."""
    clauses: list[str] = []
    params: list[object] = []

    if category_id is not None:
        clauses.append("r.category_id = ?")
        params.append(category_id)
    if status is not None:
        clauses.append("r.status = ?")
        params.append(status)
    if min_value is not None:
        clauses.append("r.value >= ?")
        params.append(min_value)
    if q is not None:
        clauses.append("instr(r.title, ?) > 0")
        params.append(q)

    sql = """
        SELECT
            r.id,
            r.code,
            r.title,
            r.category_id,
            c.name AS category_name,
            r.value,
            r.status
        FROM records AS r
        INNER JOIN categories AS c ON c.id = r.category_id
    """
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY r.id ASC LIMIT ? OFFSET ?"
    params.extend([limit, offset])

    try:
        with closing(get_connection()) as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(sql, params).fetchall()
            return [dict(row) for row in rows]
    except sqlite3.Error as exc:
        logger.error("Помилка читання записів: %s", exc)
        raise DatabaseOperationError("Не вдалося отримати список записів.") from exc


def get_record(record_id: int) -> dict:
    """Повернути один запис за id."""
    try:
        with closing(get_connection()) as connection:
            record = _fetch_record_by_id(connection, record_id)
            if record is None:
                raise NotFoundError("Запис не знайдено.")
            return record
    except NotFoundError:
        raise
    except sqlite3.Error as exc:
        logger.error("Помилка отримання запису %s: %s", record_id, exc)
        raise DatabaseOperationError("Не вдалося отримати запис.") from exc


def create_record(
    *, code: str, title: str, category_id: int, value: int, status: str
) -> dict:
    """Створити запис та повернути його разом із category_name."""
    try:
        with closing(get_connection()) as connection:
            cat_exists = connection.execute(
                "SELECT 1 FROM categories WHERE id = ?", (category_id,)
            ).fetchone()
            if cat_exists is None:
                raise NotFoundError("Вказану категорію не знайдено.")
            with connection:
                cursor = connection.execute(
                    """
                    INSERT INTO records (code, title, category_id, value, status)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (code, title, category_id, value, status),
                )
            record = _fetch_record_by_id(connection, int(cursor.lastrowid))
            if record is None:
                raise DatabaseOperationError("Не вдалося прочитати створений запис.")
            return record
    except NotFoundError:
        raise
    except sqlite3.IntegrityError as exc:
        raise ConflictError("Запис із таким кодом уже існує.") from exc
    except sqlite3.Error as exc:
        logger.error("Помилка створення запису: %s", exc)
        raise DatabaseOperationError("Не вдалося створити запис.") from exc


def replace_record(
    record_id: int,
    *,
    code: str,
    title: str,
    category_id: int,
    value: int,
    status: str,
) -> dict:
    """Повністю замінити змінювані поля запису зі збереженням id."""
    try:
        with closing(get_connection()) as connection:
            if (
                connection.execute(
                    "SELECT 1 FROM records WHERE id = ?", (record_id,)
                ).fetchone()
                is None
            ):
                raise NotFoundError("Запис не знайдено.")
            if (
                connection.execute(
                    "SELECT 1 FROM categories WHERE id = ?", (category_id,)
                ).fetchone()
                is None
            ):
                raise NotFoundError("Вказану категорію не знайдено.")
            with connection:
                connection.execute(
                    """
                    UPDATE records
                    SET code = ?, title = ?, category_id = ?, value = ?, status = ?
                    WHERE id = ?
                    """,
                    (code, title, category_id, value, status, record_id),
                )
            updated = _fetch_record_by_id(connection, record_id)
            if updated is None:
                raise DatabaseOperationError("Не вдалося прочитати оновлений запис.")
            return updated
    except NotFoundError:
        raise
    except sqlite3.IntegrityError as exc:
        raise ConflictError("Конфлікт коду запису або обмежень даних.") from exc
    except sqlite3.Error as exc:
        logger.error("Помилка оновлення запису %s: %s", record_id, exc)
        raise DatabaseOperationError("Не вдалося оновити запис.") from exc


def delete_record(record_id: int) -> None:
    """Видалити запис за id."""
    try:
        with closing(get_connection()) as connection:
            with connection:
                cursor = connection.execute(
                    "DELETE FROM records WHERE id = ?", (record_id,)
                )
            if cursor.rowcount == 0:
                raise NotFoundError("Запис не знайдено.")
    except NotFoundError:
        raise
    except sqlite3.Error as exc:
        logger.error("Помилка видалення запису %s: %s", record_id, exc)
        raise DatabaseOperationError("Не вдалося видалити запис.") from exc


def create_records_bulk(items: list[dict]) -> list[dict]:
    """Атомарно додати пакет записів в одній транзакції."""
    seen_codes: set[str] = set()
    for item in items:
        code = item["code"]
        if code in seen_codes:
            raise ConflictError(f"Повторюваний код '{code}' у пакеті.")
        seen_codes.add(code)

    try:
        with closing(get_connection()) as connection:
            for cat_id in {item["category_id"] for item in items}:
                if (
                    connection.execute(
                        "SELECT 1 FROM categories WHERE id = ?", (cat_id,)
                    ).fetchone()
                    is None
                ):
                    raise NotFoundError(f"Категорію з id={cat_id} не знайдено.")

            created_ids: list[int] = []
            with connection:
                for item in items:
                    cursor = connection.execute(
                        """
                        INSERT INTO records (code, title, category_id, value, status)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            item["code"],
                            item["title"],
                            item["category_id"],
                            item["value"],
                            item["status"],
                        ),
                    )
                    created_ids.append(int(cursor.lastrowid))

            return [
                record
                for rec_id in created_ids
                if (record := _fetch_record_by_id(connection, rec_id)) is not None
            ]
    except (NotFoundError, ConflictError):
        raise
    except sqlite3.IntegrityError as exc:
        raise ConflictError("Дублікат коду або порушення обмежень у пакеті.") from exc
    except sqlite3.Error as exc:
        logger.error("Помилка транзакції пакетного додавання: %s", exc)
        raise DatabaseOperationError("Не вдалося виконати пакетне додавання.") from exc
