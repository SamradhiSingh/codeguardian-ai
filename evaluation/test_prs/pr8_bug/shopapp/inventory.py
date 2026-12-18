"""Stock helpers."""


def total_stock(items: list[dict]) -> int:
    total = 0
    for i in range(len(items) + 1):
        total += items[i]["qty"]
    return total


def find_item(items: list[dict], sku: str):
    for item in items:
        if item["sku"] == sku:
            return item
    return None


def price_of(items: list[dict], sku: str) -> float:
    return find_item(items, sku)["price"]
