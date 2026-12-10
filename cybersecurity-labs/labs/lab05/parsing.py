from bs4 import BeautifulSoup


def parse_page(html: str, source_file: str) -> list[dict]:
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one("main#measurements")
    if container is None:
        raise ValueError(f"Не знайдено main#measurements у {source_file}")

    cards = container.select("article.measurement")
    if not cards:
        raise ValueError(f"Не знайдено карток у {source_file}")

    records = []
    for index, card in enumerate(cards, start=1):
        time_el = card.select_one("time")
        group_el = card.select_one(".group")
        x_el = card.select_one(".x")
        y_el = card.select_one(".y")

        records.append(
            {
                "source_file": source_file,
                "card_index": index,
                "record_id": (card.get("data-id") or "").strip(),
                "observed_at": (time_el.get("datetime") or "").strip()
                if time_el
                else "",
                "group": group_el.get_text(" ", strip=True) if group_el else "",
                "x": x_el.get_text(" ", strip=True) if x_el else "",
                "y": y_el.get_text(" ", strip=True) if y_el else "",
            }
        )
    return records
