"""
OAuth client credentials for "Sign in with Google" / "Sign in with GitHub".

These are secrets - don't paste them anywhere public (no sharing this file,
no pasting into forums, etc.). This file is only read locally by app.py.

Copy this file to oauth_config.py and fill in the four values below with
what you get from:
  Google : https://console.cloud.google.com/  -> APIs & Services -> Credentials
  GitHub : https://github.com/settings/developers -> OAuth Apps

Redirect / callback URLs to register with each provider:
  Google : http://127.0.0.1:5000/auth/google/callback
  GitHub : http://127.0.0.1:5000/auth/github/callback
"""

GOOGLE_CLIENT_ID = ""
GOOGLE_CLIENT_SECRET = ""

GITHUB_CLIENT_ID = ""
GITHUB_CLIENT_SECRET = ""
