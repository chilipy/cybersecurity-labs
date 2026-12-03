from contextlib import asynccontextmanager

from fastapi import FastAPI

from labs.lab03 import config
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Ініціалізувати таблиці SQLite під час запуску сервера."""
    initialize_database()
    yield


app = FastAPI(
    title=config.DOMAIN_TITLE,
    description=f"{config.DOMAIN_DESCRIPTION} Одиниця вимірювання: {config.UNIT_NAME}.",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(categories.router)
app.include_router(records.router)


@app.get("/ping", summary="Перевірка доступності API")
def ping() -> dict[str, str]:
    """Повернути статус роботи сервісу."""
    return {"status": "ok"}


@app.get("/student", summary="Дані студента та варіанта")
def get_student() -> dict[str, object]:
    """Повернути дані з shared/student.py."""
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }
