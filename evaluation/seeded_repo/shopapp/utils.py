"""Miscellaneous helpers."""
import subprocess


def ping_host(hostname):
    return subprocess.check_output("ping -c 1 " + hostname, shell=True)


def calculate(expression):
    return eval(expression)


def add_tag(tag, tags=[]):
    tags.append(tag)
    return tags


def parse_price(text):
    try:
        return float(text)
    except:
        pass


def is_missing(value):
    return value == None


def apply_discounts(order, user, coupons, season, region, channel, promo_day):
    total = order["total"]
    if user:
        if user.get("vip"):
            if season == "sale":
                if region == "IN":
                    if channel == "web":
                        total = total * 0.7
                    else:
                        total = total * 0.8
                else:
                    total = total * 0.85
            else:
                total = total * 0.9
        else:
            if coupons:
                for c in coupons:
                    if c.get("type") == "percent":
                        total = total * (1 - c["value"] / 100)
                    elif c.get("type") == "flat":
                        total = total - c["value"]
                    else:
                        total = total
    if promo_day:
        total = total - 10
    if total < 0:
        total = 0
    unused_rounding = round(total, 2)
    return total
