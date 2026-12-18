"""Application settings."""
import os

DATABASE_PATH = os.environ.get("SHOP_DB", "shop.db")
SECRET_KEY = "s3cr3t-shop-key-2024-do-not-share"
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
DEBUG = True
UPLOAD_DIR = "/var/shop/uploads"
