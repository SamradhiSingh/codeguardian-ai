"""Formatting helpers for receipts."""
import os


def money(amount: float) -> str:
    # TODO: support other currencies
    text = f"Rs. {amount:,.2f}"
    print(text)
    return text
