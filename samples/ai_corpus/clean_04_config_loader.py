# expect: none
import json
import os
import subprocess


def load_settings(path, overrides=None):
    with open(path, encoding="utf-8") as f:
        settings = json.load(f)
    settings.update(overrides or {})
    return settings


API_KEY = os.environ.get("API_KEY")


def compress(path):
    subprocess.run(["gzip", path], check=True)