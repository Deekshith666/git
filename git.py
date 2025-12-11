#!/usr/bin/env python3
"""
mirror_repo.py - Flask app to mirror a public GitHub repo into an authenticated user's account.

Supports two authentication options:
  1) OAuth: users sign in with GitHub (recommended UX).
  2) PAT: users paste a Personal Access Token manually.

Requirements:
  pip install Flask requests

Before running (for OAuth):
  - Register a GitHub OAuth App: https://github.com/settings/developers
  - Set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET in env.


Run:
  python3 mirror_repo.py
  Open http://localhost:5000
"""

import os
import tempfile
import shutil
import subprocess
import json
from urllib.parse import urlencode
from flask import Flask, request, session, redirect, url_for, render_template_string, flash

import requests

from dotenv import load_dotenv
load_dotenv()

# -----------------------
# Configuration
# -----------------------
GITHUB_CLIENT_ID = os.environ.get("GITHUB_CLIENT_ID")       # optional (OAuth)
GITHUB_CLIENT_SECRET = os.environ.get("GITHUB_CLIENT_SECRET")  # optional (OAuth)

# Generate a random secret if not provided (OK for local dev). For production set APP_SECRET_KEY env var.
APP_SECRET_KEY = os.environ.get("APP_SECRET_KEY") or os.urandom(24)

OAUTH_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
OAUTH_ACCESS_TOKEN_URL = "https://github.com/login/oauth/access_token"
GITHUB_API = "https://api.github.com"

# -----------------------
# Flask app
# -----------------------
app = Flask(__name__)
app.secret_key = APP_SECRET_KEY

INDEX_HTML = """
<!doctype html>
<title>Git Mirror - choose auth</title>
<h2>Mirror a public GitHub repo into your GitHub account</h2>

{% with messages = get_flashed_messages() %}
  {% if messages %}
    <ul style="color: red">
    {% for m in messages %}
      <li>{{ m }}</li>
    {% endfor %}
    </ul>
  {% endif %}
{% endwith %}

<form action="/start" method="post">
  <label>Public repo URL (HTTPS): <input name="source_repo" size="60" required placeholder="https://github.com/owner/repo.git"></label><br><br>
  <label>New repo name (on your GitHub account): <input name="new_name" required placeholder="new-repo-name"></label><br><br>

  <label><input type="radio" name="auth_method" value="oauth" checked> Authenticate with GitHub (OAuth) — recommended</label><br>
  <label><input type="radio" name="auth_method" value="pat"> Provide Personal Access Token (PAT)</label><br><br>

  <div id="pat_section" style="display:none;">
    <label>Paste your GitHub Personal Access Token (scope: repo):<br>
      <input name="pat_token" size="60" placeholder="ghp_..." autocomplete="off">
    </label>
    <p style="font-size:0.9em;color:#666">
      PAT is sensitive: do not paste tokens you don't trust. This token will be used only for this session and not stored.
    </p>
  </div>

  <input type="submit" value="Mirror Repository">
</form>

<script>
  const radios = document.querySelectorAll('input[name="auth_method"]');
  const patSection = document.getElementById('pat_section');
  radios.forEach(r => r.addEventListener('change', () => {
    patSection.style.display = (document.querySelector('input[name="auth_method"]:checked').value === 'pat') ? 'block' : 'none';
  }));
  // initialize
  patSection.style.display = (document.querySelector('input[name="auth_method"]:checked').value === 'pat') ? 'block' : 'none';
</script>

<p style="font-size:0.9em;color:#666">
OAuth is recommended: you'll be redirected to GitHub to approve the app. If you choose PAT, create one at
<a href="https://github.com/settings/tokens" target="_blank">GitHub Personal Access Tokens</a> with <code>repo</code> scope.
</p>
"""

STATUS_HTML = """
<!doctype html>
<title>Mirroring Result</title>
<h2>Mirroring Result</h2>
<p>{{ message }}</p>
{% if new_repo_url %}
<p>New repo: <a href="{{ new_repo_url }}" target="_blank">{{ new_repo_url }}</a></p>
{% endif %}
<p><a href="/">Mirror another repo</a></p>
"""

# -----------------------
# Utility functions
# -----------------------
def run(cmd, cwd=None, env=None):
    """Run a shell command and raise on failure."""
    print("RUN:", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        print("STDOUT:", proc.stdout)
        print("STDERR:", proc.stderr)
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\nstdout: {proc.stdout}\nstderr: {proc.stderr}")
    return proc.stdout

def create_repo_with_token(token, name, private=False, description=None):
    """Create a new repository for the authenticated user using their token."""
    headers = {"Authorization": f"token {token}", "Accept": "application/vnd.github+json"}
    payload = {"name": name, "private": private}
    if description:
        payload["description"] = description
    r = requests.post(f"{GITHUB_API}/user/repos", headers=headers, data=json.dumps(payload))
    if r.status_code == 201:
        return r.json()
    else:
        # Try to provide helpful message back to user
        raise RuntimeError(f"Failed to create repo: {r.status_code} {r.text}")

# -----------------------
# Routes
# -----------------------
@app.route("/", methods=["GET"])
def index():
    # show warning if OAuth keys missing
    oauth_ready = bool(GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET)
    if not oauth_ready:
        flash("Note: OAuth credentials not configured on server. OAuth option will fail. To use OAuth, set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET.")
    return render_template_string(INDEX_HTML)

@app.route("/start", methods=["POST"])
def start():
    source_repo = request.form.get("source_repo", "").strip()
    new_name = request.form.get("new_name", "").strip()
    auth_method = request.form.get("auth_method", "oauth")

    if not source_repo or not new_name:
        flash("Both repo URL and new repository name are required.")
        return redirect(url_for("index"))

    session["source_repo"] = source_repo
    session["new_name"] = new_name

    if auth_method == "pat":
        pat_token = request.form.get("pat_token", "").strip()
        if not pat_token:
            flash("Please paste a Personal Access Token (PAT) if you selected PAT option.")
            return redirect(url_for("index"))
        # store in session only for the mirroring operation (ephemeral)
        session["auth_type"] = "pat"
        session["pat_token"] = pat_token
        return redirect(url_for("do_mirror"))
    else:
        # OAuth flow
        if not (GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET):
            flash("OAuth is not configured on the server. Please use PAT option or configure OAuth keys.")
            return redirect(url_for("index"))

        # Generate random state in production and store to validate on callback
        state = "mirrorflow"  # in production make random and store per-session
        session["oauth_state"] = state
        params = {
            "client_id": GITHUB_CLIENT_ID,
            "scope": "repo",
            "state": state
        }
        auth_url = OAUTH_AUTHORIZE_URL + "?" + urlencode(params)
        return redirect(auth_url)

@app.route("/callback", methods=["GET"])
def callback():
    """Handle OAuth callback and then proceed to mirroring."""
    code = request.args.get("code")
    state = request.args.get("state")
    if not code:
        flash("No code received from GitHub OAuth.")
        return redirect(url_for("index"))

    # In production verify state matches stored session state
    # if state != session.get("oauth_state"): ...

    data = {
        "client_id": GITHUB_CLIENT_ID,
        "client_secret": GITHUB_CLIENT_SECRET,
        "code": code
    }
    headers = {"Accept": "application/json"}
    r = requests.post(OAUTH_ACCESS_TOKEN_URL, data=data, headers=headers)
    if r.status_code != 200:
        flash("Failed to exchange code for token.")
        return redirect(url_for("index"))
    token_data = r.json()
    access_token = token_data.get("access_token")
    if not access_token:
        flash("No access token received from GitHub.")
        return redirect(url_for("index"))

    session["auth_type"] = "oauth"
    session["oauth_token"] = access_token

    return redirect(url_for("do_mirror"))

@app.route("/do_mirror", methods=["GET"])
def do_mirror():
    """Create repo and mirror the source into the user's account using token from session."""
    source_repo = session.get("source_repo")
    new_name = session.get("new_name")
    auth_type = session.get("auth_type")

    if not source_repo or not new_name or not auth_type:
        flash("Missing session data. Start again.")
        return redirect(url_for("index"))

    # pick token depending on auth method
    if auth_type == "pat":
        token = session.get("pat_token")
    else:
        token = session.get("oauth_token")

    if not token:
        flash("Authentication token not found in session.")
        return redirect(url_for("index"))

    # create repo
    try:
        repo_info = create_repo_with_token(token, new_name, private=False)
    except Exception as e:
        return render_template_string(STATUS_HTML, message=f"Failed to create repo: {e}", new_repo_url=None)

    target_full_name = repo_info["full_name"]  # e.g. username/repo
    new_repo_url = f"https://github.com/{target_full_name}"

    tmpdir = tempfile.mkdtemp(prefix="git-mirror-")
    try:
        # 1. clone --mirror
        run(["git", "clone", "--mirror", source_repo, tmpdir])

        # 2. set remote to target (embedding token in URL for non-interactive push)
        # WARNING: embedding token in the remote URL exposes it to process lists on some systems.
        push_url = f"https://{token}@github.com/{target_full_name}.git"

        run(["git", "remote", "set-url", "origin", push_url], cwd=tmpdir)
        run(["git", "push", "--mirror", push_url], cwd=tmpdir)

        message = "Mirror completed successfully."
        return render_template_string(STATUS_HTML, message=message, new_repo_url=new_repo_url)
    except Exception as e:
        return render_template_string(STATUS_HTML, message=f"Error during mirroring: {e}", new_repo_url=new_repo_url)
    finally:
        # Clear sensitive token from session (best effort)
        session.pop("pat_token", None)
        session.pop("oauth_token", None)
        shutil.rmtree(tmpdir, ignore_errors=True)

# -----------------------
# Run app
# -----------------------
if __name__ == "__main__":
    # debug only for local dev
    app.run(host="0.0.0.0", port=5000, debug=True)
