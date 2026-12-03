from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class CategoryCreate(BaseModel):
    """Модель створення категорії."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(min_length=2, max_length=40)


class CategoryRead(BaseModel):
    """Модель читання категорії."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str


class RecordCreate(BaseModel):
    """Модель створення запису (варіант 6: кількість подій events, ціле >= 0)."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    code: str = Field(min_length=3, max_length=40)
    title: str = Field(min_length=3, max_length=120)
    category_id: int = Field(gt=0)
    value: int = Field(ge=0)
    status: Literal["new", "in_progress", "done"]


class RecordReplace(RecordCreate):
    """Модель повної заміни змінюваних полів запису (PUT)."""


class RecordRead(RecordCreate):
    """Модель відповіді з id та назвою категорії."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    category_name: str
