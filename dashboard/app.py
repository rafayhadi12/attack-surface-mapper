"""
Attack Surface Mapper - Dashboard
--------------------------------------
A Flask web dashboard for the Attack Surface Mapper. Lets you:
  - Trigger a new recon scan from the browser
  - View scan history
  - View detailed results of any past scan
  - Download a PDF report for any scan

Login-protected, same pattern as the Sentinel dashboard.

Run:
    export MAPPER_USERNAME="youradminname"
    export MAPPER_PASSWORD="a-strong-password"
    python3 app.py

Then open http://localhost:5001
"""

import sys
import os
import secrets
from functools import wraps

from flask import Flask, jsonify, render_template, request, redirect, url_for, session, send_file

sys.path.append(os.path.dirname(__file__))
sys.path.append(os.path.join(os.path.dirname(__file__), ".."))

from storage import init_db, save_scan, get_scan_history, get_scan_detail
from recon import run_recon
from report_generator import generate_pdf_report

app = Flask(__name__)
app.secret_key = os.environ.get("MAPPER_SECRET_KEY", secrets.token_hex(32))

DASHBOARD_USERNAME = os.environ.get("MAPPER_USERNAME", "admin")
DASHBOARD_PASSWORD = os.environ.get("MAPPER_PASSWORD", "mapper123")

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "..", "data", "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)


def login_required(view_func):
    @wraps(view_func)
    def wrapped(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)
    return wrapped


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if username == DASHBOARD_USERNAME and password == DASHBOARD_PASSWORD:
            session["logged_in"] = True
            return redirect(url_for("index"))
        else:
            error = "Invalid username or password."
    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    return render_template("index.html")


@app.route("/api/history")
@login_required
def api_history():
    return jsonify(get_scan_history())


@app.route("/api/scan/<int:scan_id>")
@login_required
def api_scan_detail(scan_id):
    detail = get_scan_detail(scan_id)
    if detail is None:
        return jsonify({"error": "not found"}), 404
    return jsonify(detail)


@app.route("/api/scan", methods=["POST"])
@login_required
def api_run_scan():
    domain = request.json.get("domain", "").strip()
    max_probe = int(request.json.get("max_probe", 20))

    if not domain:
        return jsonify({"error": "domain is required"}), 400

    try:
        result = run_recon(domain, max_probe)
        scan_id = save_scan(result)
        return jsonify({"scan_id": scan_id, "result": result})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/scan/<int:scan_id>/pdf")
@login_required
def api_scan_pdf(scan_id):
    detail = get_scan_detail(scan_id)
    if detail is None:
        return jsonify({"error": "not found"}), 404

    pdf_path = os.path.join(REPORTS_DIR, f"scan_{scan_id}.pdf")
    if not os.path.exists(pdf_path):
        generate_pdf_report(detail, pdf_path, prepared_by="Attack Surface Mapper")

    return send_file(pdf_path, as_attachment=True,
                      download_name=f"attack_surface_{detail['target']}.pdf")


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5001, debug=False)
