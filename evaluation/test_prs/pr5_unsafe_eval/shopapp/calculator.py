"""Discount calculator for the promotions page."""


def apply_formula(formula: str, price: float) -> float:
    """formula is typed by the marketing team in the admin UI, e.g. 'price * 0.9'."""
    return eval(formula, {"price": price})
