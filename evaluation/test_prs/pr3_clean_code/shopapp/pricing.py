"""Price helpers."""
from decimal import ROUND_HALF_UP, Decimal


def with_tax(amount: Decimal, rate: Decimal) -> Decimal:
    """Return amount plus tax, rounded to paise."""
    return (amount * (1 + rate)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
