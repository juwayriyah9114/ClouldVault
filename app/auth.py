import re
import secrets
import smtplib
import string
from email.message import EmailMessage

from flask import Blueprint, current_app, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_user, logout_user
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from app.audit import record_audit
from app.models import User, db

auth_bp = Blueprint("auth", __name__)
SIGNUP_TOKEN_SALT = "cloudvault-signup-confirmation"
SIGNUP_TOKEN_MAX_AGE = 24 * 60 * 60
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
USERNAME_ALPHABET = string.ascii_lowercase + string.digits


def _signup_serializer():
    return URLSafeTimedSerializer(
        current_app.config["SECRET_KEY"], salt=SIGNUP_TOKEN_SALT
    )


def _generate_unique_username(max_attempts=20):
    for _ in range(max_attempts):
        candidate = "vault_" + "".join(
            secrets.choice(USERNAME_ALPHABET) for _ in range(6)
        )
        if not User.query.filter_by(username=candidate).first():
            return candidate
    raise RuntimeError("Could not generate a unique random User ID.")


def _valid_pin(pin):
    return isinstance(pin, str) and pin.isascii() and pin.isdigit() and 4 <= len(pin) <= 6


def _send_signup_confirmation(email, token):
    mail_server = (current_app.config.get("MAIL_SERVER") or "").strip()
    mail_port_value = str(current_app.config.get("MAIL_PORT") or "").strip()
    mail_username = (current_app.config.get("MAIL_USERNAME") or "").strip()
    configured_password = current_app.config.get("MAIL_PASSWORD") or ""
    mail_password = str(configured_password).strip()
    if not all((mail_server, mail_port_value, mail_username, mail_password)):
        raise RuntimeError(
            "MAIL_SERVER, MAIL_PORT, MAIL_USERNAME, and MAIL_PASSWORD must be configured."
        )
    try:
        mail_port = int(mail_port_value)
    except ValueError as exc:
        raise ValueError("MAIL_PORT must be an integer.") from exc

    confirmation_url = url_for(
        "auth.confirm_signup", token=token, _external=True
    )
    message = EmailMessage()
    message["Subject"] = "Confirm your CloudVault account"
    message["From"] = mail_username
    message["To"] = email
    message.set_content(
        "Do you want to create a CloudVault account? Is it actually you?\n\n"
        "Confirm your account here:\n"
        f"{confirmation_url}\n\n"
        "Your random User ID will be generated automatically after you set your credentials."
    )

    with smtplib.SMTP(mail_server, mail_port, timeout=10) as server:
        server.starttls()
        server.login(mail_username, mail_password)
        server.send_message(message)


def _invalid_signup(message, status=400):
    flash(message, "error")
    return render_template("register.html"), status


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("files.dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        if len(email) > 254 or not EMAIL_PATTERN.fullmatch(email):
            return _invalid_signup("Enter a valid email address.")
        existing_user = User.query.filter_by(email=email).first()
        if existing_user:
            return _invalid_signup(
                "That email is already registered. Please sign in instead.",
                409,
            )
        db.session.rollback()

        token = _signup_serializer().dumps({"email": email})
        try:
            _send_signup_confirmation(email, token)
        except (OSError, smtplib.SMTPException, RuntimeError, ValueError) as exc:
            error_message = str(exc)
            for setting in ("MAIL_USERNAME", "MAIL_PASSWORD"):
                value = current_app.config.get(setting)
                if value:
                    for secret in {str(value), str(value).strip()}:
                        if secret.strip():
                            error_message = error_message.replace(secret, "[redacted]")
            current_app.logger.error(
                "SMTP confirmation email failed: %s", error_message
            )
            flash(
                "Confirmation email could not be sent. Please check the mail settings and try again.",
                "error",
            )
            return render_template("register.html"), 503
        flash(
            "Confirmation email sent! Check your inbox (and Spam folder) and click the link to continue.",
            "success",
        )
        return redirect(url_for("auth.register"))
    return render_template("register.html")


@auth_bp.route("/confirm-signup/<token>", methods=["GET", "POST"])
def confirm_signup(token):
    if current_user.is_authenticated:
        return redirect(url_for("files.dashboard"))
    try:
        signup_data = _signup_serializer().loads(
            token, max_age=SIGNUP_TOKEN_MAX_AGE
        )
    except BadSignature:
        flash("This confirmation link is invalid or has expired. Please sign up again.", "error")
        return redirect(url_for("auth.register"))

    if not isinstance(signup_data, dict):
        flash("This confirmation link is invalid. Please sign up again.", "error")
        return redirect(url_for("auth.register"))
    email = signup_data.get("email")
    if not isinstance(email, str) or not EMAIL_PATTERN.fullmatch(email):
        flash("This confirmation link is invalid. Please sign up again.", "error")
        return redirect(url_for("auth.register"))
    email = email.strip().lower()

    existing_user = User.query.filter_by(email=email).first()
    if existing_user:
        flash(
            f"That email is already registered (User ID: {existing_user.username}). Please sign in instead.",
            "info",
        )
        return redirect(url_for("auth.login"))

    if request.method == "POST":
        password = request.form.get("password", "")
        crypto_pin = request.form.get("crypto_pin", "")
        delete_pin = request.form.get("delete_pin", "")

        if len(password) < 12:
            flash("Use a Login Password of at least 12 characters.", "error")
            return render_template("setup_password.html", email=email), 400
        if not _valid_pin(crypto_pin):
            flash("The Encryption/Decryption PIN must contain 4 to 6 digits.", "error")
            return render_template("setup_password.html", email=email), 400
        if not _valid_pin(delete_pin):
            flash("The Delete PIN must contain 4 to 6 digits.", "error")
            return render_template("setup_password.html", email=email), 400
        if crypto_pin == password:
            flash("The Encryption/Decryption PIN must be different from the Login Password.", "error")
            return render_template("setup_password.html", email=email), 400
        if delete_pin == password:
            flash("The Delete PIN must be different from the Login Password.", "error")
            return render_template("setup_password.html", email=email), 400
        if delete_pin == crypto_pin:
            flash("The Delete PIN must be different from the Encryption/Decryption PIN.", "error")
            return render_template("setup_password.html", email=email), 400

        user = None
        for _ in range(10):
            generated_username = _generate_unique_username()
            candidate_user = User(
                username=generated_username,
                email=email,
                password_hash=generate_password_hash(password),
                crypto_pin_hash=generate_password_hash(crypto_pin),
                delete_pin_hash=generate_password_hash(delete_pin),
            )
            db.session.add(candidate_user)
            try:
                db.session.flush()
                user = candidate_user
                break
            except IntegrityError:
                db.session.rollback()
                existing_user = User.query.filter_by(email=email).first()
                if existing_user:
                    flash(
                        f"That email is already registered (User ID: {existing_user.username}). Please sign in instead.",
                        "error",
                    )
                    return redirect(url_for("auth.login"))

        if user is None:
            flash("Could not create account due to a temporary ID conflict. Please try again.", "error")
            return render_template("setup_password.html", email=email), 503

        record_audit("REGISTER", "SUCCESS", user_id=user.id, details=f"username={user.username}")
        db.session.commit()
        flash(
            f"Account ready! Your permanent system-generated User ID is {user.username}. Please sign in.",
            "success",
        )
        return redirect(url_for("auth.login"))

    return render_template("setup_password.html", email=email)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("files.dashboard"))
    if request.method == "POST":
        identifier = (
            request.form.get("identifier") or request.form.get("username", "")
        ).strip()
        password = request.form.get("password", "")
        user = User.query.filter(
            (User.username == identifier) | (User.email == identifier.lower())
        ).first()
        if user and check_password_hash(user.password_hash, password):
            record_audit("LOGIN", "SUCCESS", user_id=user.id)
            db.session.commit()
            login_user(user)
            return redirect(url_for("files.dashboard"))
        message = (
            "Wrong username or password."
            if user
            else "Account not found. Please create an account first."
        )
        record_audit(
            "LOGIN",
            "FAILURE",
            user_id=user.id if user else None,
            details="Invalid password" if user else "Account not found",
        )
        db.session.commit()
        flash(message, "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@auth_bp.route("/logout", methods=["POST"])
def logout():
    if current_user.is_authenticated:
        logout_user()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))