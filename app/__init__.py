import os
from pathlib import Path

import boto3
from dotenv import load_dotenv
from flask import Flask
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import inspect, text

from app.crypto_utils import load_master_key
from app.models import User, db
from app.storage_utils import ensure_bucket

login_manager = LoginManager()
csrf = CSRFProtect()


def _upgrade_user_schema():
    columns = {column["name"] for column in inspect(db.engine).get_columns("user")}
    with db.engine.begin() as connection:
        if "email" not in columns:
            connection.execute(text('ALTER TABLE "user" ADD COLUMN email VARCHAR(254)'))
        if "delete_pin_hash" not in columns:
            connection.execute(
                text('ALTER TABLE "user" ADD COLUMN delete_pin_hash VARCHAR(255)')
            )
    for index in User.__table__.indexes:
        if index.unique and set(index.columns.keys()) == {"email"}:
            index.create(bind=db.engine, checkfirst=True)


def create_app(test_config=None):
    load_dotenv()
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY"),
        SQLALCHEMY_DATABASE_URI=os.getenv(
            "DATABASE_URL",
            f"sqlite:///{(Path(app.instance_path) / 'cloudvault.db').as_posix()}",
        ),
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        MAX_CONTENT_LENGTH=16 * 1024 * 1024,
        MASTER_KEY_B64=os.getenv("MASTER_KEY_B64"),
        MAIL_SERVER=os.getenv("MAIL_SERVER", "smtp.gmail.com").strip(),
        MAIL_PORT=os.getenv("MAIL_PORT", "587").strip(),
        MAIL_USERNAME=(os.getenv("MAIL_USERNAME") or "").strip(),
        MAIL_PASSWORD=(os.getenv("MAIL_PASSWORD") or "").strip(),
        S3_BUCKET=os.getenv("S3_BUCKET") or os.getenv(
            "S3_BUCKET_NAME", "cloudvault-encrypted"
        ),
        AWS_ACCESS_KEY_ID=os.getenv("AWS_ACCESS_KEY_ID"),
        AWS_SECRET_ACCESS_KEY=os.getenv("AWS_SECRET_ACCESS_KEY"),
        AWS_REGION=os.getenv("AWS_REGION", "us-east-1"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        REMEMBER_COOKIE_HTTPONLY=True,
        REMEMBER_COOKIE_SAMESITE="Lax",
    )
    if test_config:
        app.config.update(test_config)
    if not app.config["SECRET_KEY"]:
        raise RuntimeError("SECRET_KEY must be configured.")

    app.config["MASTER_KEY"] = load_master_key(app.config["MASTER_KEY_B64"])
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message_category = "info"
    csrf.init_app(app)

    s3_client_options = {"region_name": app.config["AWS_REGION"]}
    if app.config["AWS_ACCESS_KEY_ID"]:
        s3_client_options["aws_access_key_id"] = app.config["AWS_ACCESS_KEY_ID"]
    if app.config["AWS_SECRET_ACCESS_KEY"]:
        s3_client_options["aws_secret_access_key"] = app.config[
            "AWS_SECRET_ACCESS_KEY"
        ]
    app.extensions["s3_client"] = boto3.client("s3", **s3_client_options)

    from app.auth import auth_bp
    from app.routes import files_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(files_bp)

    @login_manager.user_loader
    def load_user(user_id):
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    with app.app_context():
        db.create_all()
        _upgrade_user_schema()
        ensure_bucket()

    return app
