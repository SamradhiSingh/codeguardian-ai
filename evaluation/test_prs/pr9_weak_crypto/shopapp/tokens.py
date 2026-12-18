"""Password reset tokens."""
import hashlib
import random


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


def reset_token() -> str:
    return str(random.randint(100000, 999999))
