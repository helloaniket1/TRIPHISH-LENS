from __future__ import annotations

import os
import re
from pathlib import Path

import joblib
import pytesseract
from flask import Flask, render_template, request, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager,
    UserMixin,
    login_user,
    logout_user,
    login_required,
    current_user,
)
from werkzeug.security import generate_password_hash, check_password_hash
from PIL import Image, UnidentifiedImageError

from utils.Features import analyze_url, extract_features
from utils.scoring import (
    apply_overrides,
    combine,
    make_reasons,
    risk_label,
    score_from_points,
)
from utils.text_rules import email_rules, extract_urls, sms_rules

BASE_DIR = Path(__file__).resolve().parent
MODELS_DIR = BASE_DIR / "models"

app = Flask(__name__)

app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("FLASK_SECRET_KEY environment variable is not set.")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + str(BASE_DIR / "triphish_lens.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to use the phishing scanners."


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)


class ScanHistory(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    scan_type = db.Column(db.String(20), nullable=False)
    input_text = db.Column(db.Text, nullable=False)
    risk_label = db.Column(db.String(30), nullable=False)
    risk_percentage = db.Column(db.Float, nullable=False)
    reasons = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime, nullable=False, default=db.func.now())


def save_scan(scan_type, input_text, label, percentage, reasons):
    record = ScanHistory(
        user_id=current_user.id,
        scan_type=scan_type,
        input_text=input_text[:5000],
        risk_label=label,
        risk_percentage=float(percentage),
        reasons="; ".join(
            reason["text"] for reason in reasons
        ),
    )

    db.session.add(record)
    db.session.commit()

    return record.id


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


def save_scan(scan_type, input_text, label, percentage, reasons):
    record = ScanHistory(
        user_id=current_user.id,
        scan_type=scan_type,
        input_text=input_text[:5000],
        risk_label=label,
        risk_percentage=float(percentage),
        reasons="; ".join(reason["text"] for reason in reasons),
    )

    db.session.add(record)
    db.session.commit()

    return record.id

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}


def _load_model(filename: str):
    path = MODELS_DIR / filename

    if not path.exists():
        return None

    try:
        return joblib.load(path)
    except Exception:
        return None


url_model = _load_model("url_model.pkl")
email_model = _load_model("email_model.pkl")
sms_model = _load_model("sms_model.pkl")


def _model_error(model_name: str) -> str:
    return (
        f"{model_name} model is missing or could not be loaded. "
        f"Run the corresponding training script in ml_models/ first."
    )


def _image_text(upload) -> str:
    if not upload or not upload.filename:
        return ""

    suffix = Path(upload.filename).suffix.lower()

    if suffix not in ALLOWED_IMAGE_EXTENSIONS:
        raise ValueError(
            "Only PNG, JPG, JPEG and WEBP screenshots are allowed."
        )

    try:
        image = Image.open(upload.stream)
        image.verify()

        upload.stream.seek(0)
        image = Image.open(upload.stream)

        return pytesseract.image_to_string(image)

    except (UnidentifiedImageError, OSError) as exc:
        raise ValueError(
            "The uploaded screenshot is not a valid image."
        ) from exc


def _class_probability(model, text_or_features, class_value) -> float:
    if model is None or not hasattr(model, "predict_proba"):
        return 0.0

    probs = model.predict_proba(text_or_features)[0]
    classes = list(getattr(model, "classes_", []))

    if class_value not in classes:
        return 0.0

    index = classes.index(class_value)
    return float(probs[index] * 100.0)


def _url_rule_score(info: dict) -> tuple[float, list[tuple[str, float]]]:
    signals = info["signals"]
    points = 0.0
    reasons = []

    checks = [
        ("@" in info["normalized"], 18, "@ symbol detected"),
        (signals["ip_host"], 35, "IP-address host detected"),
        (signals["punycode"], 30, "Punycode hostname detected"),
        (signals["non_ascii"], 25, "Non-ASCII hostname characters detected"),
        (signals["brand_wrong_place"], 30, "Brand name appears outside its legitimate domain"),
        (signals["typosquat"], 28, "Possible typosquatting detected"),
        (signals["suspicious_tld"], 15, f"Suspicious TLD detected: .{info['tld']}"),
        (signals["shortener"], 12, "URL shortener detected"),
        (
            bool(signals["credential_hits"]),
            min(15, len(signals["credential_hits"]) * 5),
            "Credential/security keyword in host or path",
        ),
        (len(info["normalized"]) > 75, 8, "Unusually long URL"),
        (len(info["host"].split(".")[:-2]), 8, "Deep subdomain structure"),
        (signals["nonstandard_port"], 10, "Non-standard port detected"),
        ("//" in info["path"], 8, "Double slash in URL path"),
        (info["normalized"].count("%") >= 3, 6, "Encoded characters detected"),
        (
            (
                len(
                    [
                        value
                        for value in info["normalized"].split("?")[-1].split("&")
                        if value
                    ]
                ) >= 5
                if "?" in info["normalized"]
                else False
            ),
            6,
            "Many query parameters",
        ),
        (signals["dangerous_extension"], 20, "Potentially dangerous file extension"),
    ]

    for condition, weight, reason in checks:
        if condition:
            points += weight
            reasons.append((reason, float(weight)))

    return min(points, 100.0), reasons


def _analyze_url_for_route(raw_url: str):
    info = analyze_url(raw_url)

    rule_pct, reasons = _url_rule_score(info)

    if url_model is None:
        raise RuntimeError(_model_error("URL"))

    ml_pct = _class_probability(
        url_model,
        info["features"].reshape(1, -1),
        1,
    )

    final = combine(rule_pct, ml_pct)
    final = apply_overrides(
        final,
        info["hard_flags"],
        info["trusted"],
    )

    if info["trusted"] and not info["hard_flags"]:
        reasons.append(
            (
                f"Trusted registered domain: {info['registered_domain']}",
                0,
            )
        )

    reasons = make_reasons(reasons)

    return (
        final,
        ml_pct,
        rule_pct,
        risk_label(final),
        reasons,
    )

# REGISTER---------------------

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not username or not email or not password or not confirm_password:
            flash("Please fill in all fields.", "error")

        elif len(username) > 80 or len(email) > 120:
            flash("Username or email is too long.", "error")

        elif password != confirm_password:
            flash("Passwords do not match.", "error")

        elif len(password) < 8:
            flash("Password must be at least 8 characters.", "error")

        elif User.query.filter(
            (User.username == username) | (User.email == email)
        ).first():
            flash("Username or email already exists.", "error")

        else:
            user = User(
                username=username,
                email=email,
                password_hash=generate_password_hash(password),
            )

            db.session.add(user)
            db.session.commit()

            flash("Account created successfully. Please login.", "success")
            return redirect(url_for("login"))

    return render_template("register.html")


# LOGIN--------------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        identity = request.form.get("identity", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter(
            (User.username == identity) | (User.email == identity.lower())
        ).first()

        if user and check_password_hash(user.password_hash, password):
            login_user(user)

            flash("Logged in successfully.", "success")

            return redirect(url_for("dashboard"))

        flash("Invalid username/email or password.", "error")

    return render_template("login.html")


# LOGOUT--------------------

@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "success")
    response = redirect(url_for("home"))
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Vary"] = "Cookie"
    response.headers["Expires"] = "0"
    return response


@app.after_request
def prevent_cache(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Vary"] = "Cookie"
    response.headers["Expires"] = "0"
    return response

# DASHBOARD--------------------
@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html")

# SCAN HISTORY--------------------

@app.route("/history")
@login_required
def history():
    scans = (
        ScanHistory.query.filter_by(user_id=current_user.id)
        .order_by(ScanHistory.created_at.desc())
        .limit(100)
        .all()
    )

    return render_template("history.html", scans=scans)


# HOME--------------------


@app.route("/")
@login_required
def home():
    return render_template("home.html")


# URL PHISHING CHECK--------------------


@app.route("/url", methods=["GET", "POST"])
@login_required
def form():

    if request.method == "GET":
        return render_template("url.html")

    raw_url = request.form.get("url", "").strip()

    if not raw_url:
        return render_template(
            "url.html",
            error="Please enter a URL."
        )

    try:
        final, ml_pct, rule_pct, label, reasons = _analyze_url_for_route(raw_url)

        scan_id = save_scan(
            "URL",
            raw_url,
            label,
            final,
            reasons
        )

        return redirect(
            url_for("scan_result", scan_id=scan_id)
        )

    except (ValueError, RuntimeError) as exc:
        return render_template(
            "url.html",
            error=str(exc),
            url=raw_url
        )

# EMAIL PHISHING CHECK--------------------


@app.route("/email", methods=["GET", "POST"])
@login_required
def email_check():

    if request.method == "GET":
        return render_template("email.html")

    email_text = request.form.get("email", "").strip()
    screenshot = request.files.get("screenshot")

    try:
        extracted = _image_text(screenshot)

        if extracted:
            email_text = f"{email_text}\n{extracted}".strip()

        if not email_text:
            return render_template(
                "email.html",
                error="Please enter email text or upload a screenshot.",
            )

        if email_model is None:
            raise RuntimeError(_model_error("Email"))

        rule_pct, reasons, hard_flags = email_rules(email_text)

        grammar_points = 0.0
        grammar_reason = None

        if os.getenv("GRAMMAR_ENABLED", "0") == "1":
            try:
                import language_tool_python

                tool = language_tool_python.LanguageTool("en-US")
                errors = len(tool.check(email_text))

                grammar_points = min(10.0, errors * 1.5)

                if grammar_points:
                    grammar_reason = (
                        f"Grammar/spelling anomalies detected ({errors})",
                        grammar_points,
                    )

                tool.close()

            except Exception:
                grammar_points = 0.0

        if grammar_reason:
            reasons.append(grammar_reason)
            rule_pct = min(100.0, rule_pct + grammar_points)

        if extracted:
            reasons.append(("Text read from screenshot (OCR)", 0))

        ml_pct = _class_probability(
            email_model,
            [email_text],
            1,
        )

        final = combine(rule_pct, ml_pct)
        final = apply_overrides(final, hard_flags, False)

        reasons = make_reasons(reasons)
        label = risk_label(final)

        scan_id = save_scan(
            "Email",
            email_text,
            label,
            final,
            reasons
        )

        return redirect(
            url_for("scan_result", scan_id=scan_id)
        )

    except (ValueError, RuntimeError) as exc:
        return render_template(
            "email.html",
            error=str(exc),
            email_text=email_text,
        )

# SMS PHISHING CHECK--------------------


@app.route("/sms", methods=["GET", "POST"])
@login_required
def sms_check():

    if request.method == "GET":
        return render_template("sms.html")

    sms = request.form.get("sms", "").strip()
    sender = request.form.get("sender", "").strip()
    screenshot = request.files.get("screenshot")

    try:
        extracted = _image_text(screenshot)

        if extracted:
            sms = f"{sms}\n{extracted}".strip()

        if not sms:
            return render_template(
                "sms.html",
                error="Please enter SMS text or upload a screenshot.",
            )

        if sms_model is None:
            raise RuntimeError(_model_error("SMS"))

        rule_pct, reasons, hard_flags = sms_rules(sms, sender)

        urls = extract_urls(sms)
        max_url_risk = 0.0

        for url in urls:
            try:
                url_final, _, _, _, _ = _analyze_url_for_route(url)
                max_url_risk = max(max_url_risk, url_final)
            except (ValueError, RuntimeError):
                continue

        if max_url_risk:
            points = min(25.0, max_url_risk * 0.25)
            rule_pct = min(100.0, rule_pct + points)

            reasons.append(
                (
                    f"Highest linked URL risk: {max_url_risk:.0f}%",
                    points,
                )
            )

        if extracted:
            reasons.append(("Text read from screenshot (OCR)", 0))

        probs = sms_model.predict_proba([sms])[0]
        classes = list(getattr(sms_model, "classes_", []))

        smishing_prob = (
            probs[classes.index(2)] * 100
            if 2 in classes
            else 0.0
        )

        spam_prob = (
            probs[classes.index(1)] * 100
            if 1 in classes
            else 0.0
        )

        ml_pct = min(100.0, smishing_prob + 0.5 * spam_prob)

        final = combine(rule_pct, ml_pct)
        final = apply_overrides(final, hard_flags, False)

        reasons = make_reasons(reasons)
        label = risk_label(final)

        scan_id = save_scan(
            "SMS",
            sms,
            label,
            final,
            reasons
        )

        return redirect(
            url_for("scan_result", scan_id=scan_id)
        )

    except (ValueError, RuntimeError) as exc:
        return render_template(
            "sms.html",
            error=str(exc),
            sms=sms,
        )

#history--------------------------

@app.route("/result/<int:scan_id>")
@login_required
def scan_result(scan_id):
    scan = ScanHistory.query.filter_by(
        id=scan_id,
        user_id=current_user.id
    ).first_or_404()

    reasons = [
        reason.strip()
        for reason in scan.reasons.split(";")
        if reason.strip()
    ]

    return render_template(
        "result.html",
        scan=scan,
        reasons=reasons
    )

# HELP PAGE--------------------

@app.route("/help", methods=["GET", "POST"])
@login_required
def help():
    recovery_type = (
        request.form.get("type")
        if request.method == "POST"
        else None
    )

    steps = {
        "password": [
            "Immediately change your password on the real website.",
            "Enable two-factor authentication.",
            "Log out from all devices.",
            "Check login activity and remove unknown sessions.",
        ],
        "bank": [
            "Call your bank using the official number immediately.",
            "Block your debit/credit card if required.",
            "Freeze online banking temporarily if advised by your bank.",
            "Call Cyber Crime Helpline 1930 in India.",
        ],
        "otp": [
            "Immediately contact the relevant bank/service.",
            "Ask them to secure or block the affected account.",
            "Monitor transactions and login activity carefully.",
        ],
        "device": [
            "Disconnect the affected device from the internet if compromise is suspected.",
            "Run a full antivirus/security scan.",
            "Uninstall unknown applications.",
            "Change passwords from another trusted device.",
        ],
    }.get(recovery_type, [])

    return render_template(
        "help.html",
        steps=steps,
        recovery_type=recovery_type,
    )

# UPLOAD SIZE ERROR--------------------

@app.errorhandler(413)
def too_large(_error):
    return (
        render_template(
            "home.html",
            error="Uploaded file is too large. Maximum size is 5 MB.",
        ),
        413,
    )


if __name__ == "__main__":
    debug = os.getenv("FLASK_DEBUG", "0").lower() in {
        "1",
        "true",
        "yes",
    }

    with app.app_context():
        db.create_all()

    app.run(debug=debug)