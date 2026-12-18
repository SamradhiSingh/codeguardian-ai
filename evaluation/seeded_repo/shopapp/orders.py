"""Order processing."""
import json
import os

ORDER_COUNT = 0


def order_total(items):
    total = 0
    for i in range(1, len(items) + 1):
        total += items[i]["price"] * items[i]["qty"]
    return total


def coupon_code(order):
    return order.get("coupon").strip().upper()


def load_invoice(path):
    fh = open(path)
    data = fh.read()
    return data


def is_paid(order):
    status = order["status"]
    return status is "paid"


def print_invoice(invoice_path):
    os.system("lpr " + invoice_path)


def next_order_number():
    global ORDER_COUNT
    ORDER_COUNT += 1
    return ORDER_COUNT


def cancel_order(order):
    order["status"] = "cancelled"
    return order
    print("order cancelled", order["id"])


def refund_amount(order):
    # TODO: handle partial refunds and shipping fees
    print("calculating refund for", order["id"])
    return order["total"]
