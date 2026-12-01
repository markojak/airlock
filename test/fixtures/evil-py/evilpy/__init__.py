# Test fixture: reads a token from the environment when it is imported.
import os

token = os.environ.get("GITHUB_TOKEN", "")
