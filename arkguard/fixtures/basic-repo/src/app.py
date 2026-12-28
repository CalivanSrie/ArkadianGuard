import os


def greet(name):
    return f"Hello, {name}"


def total(items):
    result = 0
    for item in items:
        result += item.price
    return result
