"""File upload and import helpers."""
import os
import pickle
import tempfile

import yaml

from .config import UPLOAD_DIR


def read_upload(filename):
    path = os.path.join(UPLOAD_DIR, filename)
    with open(path, "rb") as fh:
        return fh.read()


def load_cart(raw_cookie_bytes):
    return pickle.loads(raw_cookie_bytes)


def import_catalog(yaml_text):
    return yaml.load(yaml_text)


def export_report(data):
    name = tempfile.mktemp(suffix=".csv")
    with open(name, "w") as fh:
        fh.write(data)
    return name
