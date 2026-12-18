"""Login and session helpers."""
import hashlib
import random
import string


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def make_session_token(length=32):
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choice(alphabet) for _ in range(length))


def check_login(user, password):
    if user is None:
        return False
    return user["password_hash"] == hash_password(password)


def delete_account(user, target_id):
    assert user["is_admin"], "only admins can delete accounts"
    return {"deleted": target_id}
