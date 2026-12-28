import base64
import hashlib
import io
import logging
import sqlite3
import smtplib
from unittest.mock import patch
from urllib.parse import urlsplit

import pytest
from botocore.exceptions import ClientError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from moto import mock_aws
from sqlalchemy import inspect
from werkzeug.security import check_password_hash, generate_password_hash

from app import create_app
from app.models import AuditLog, EncryptedFile, User, db

MASTER_KEY = bytes(range(32))
MASTER_KEY_B64 = base64.b64encode(MASTER_KEY).decode("ascii")
CRYPTO_PIN = "5678"


@pytest.fixture
def app(tmp_path):
    with mock_aws():
        application = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "SECRET_KEY": "test-secret-key",
                "MASTER_KEY_B64": MASTER_KEY_B64,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.db'}",
                "S3_BUCKET": "cloudvault-test",
                "AWS_ACCESS_KEY_ID": "testing",
                "AWS_SECRET_ACCESS_KEY": "testing",
                "AWS_REGION": "us-east-1",
                "MAIL_SERVER": " smtp.gmail.com ",
                "MAIL_PORT": " 587 ",
                "MAIL_USERNAME": " cloudvault@example.test ",
                "MAIL_PASSWORD": " test-mail-password \n",
            }
        )
        yield application
        with application.app_context():
            db.session.remove()
            db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def request_signup(client, username="alice", email=None):
    email = email or f"{username}@example.test"
    with patch("app.auth.smtplib.SMTP") as smtp_factory:
        response = client.post(
            "/register",
            data={"username": username, "email": email},
            follow_redirects=True,
        )
        smtp = smtp_factory.return_value.__enter__.return_value
        message = (
            smtp.send_message.call_args.args[0]
            if smtp.send_message.call_args
            else None
        )
    return response, message


def confirmation_path(message):
    confirmation_url = next(
        line
        for line in message.get_content().splitlines()
        if line.startswith("http")
    )
    return urlsplit(confirmation_url).path


def register(
    client,
    username="alice",
    email=None,
    password="a-very-long-test-password",
    crypto_pin=CRYPTO_PIN,
    delete_pin="1234",
):
    email = email or f"{username}@example.test"
    response, message = request_signup(client, username, email)
    if response.status_code != 200:
        return response
    path = confirmation_path(message)
    response = client.post(
        path,
        data={
            "password": password,
            "crypto_pin": crypto_pin,
            "delete_pin": delete_pin,
        },
        follow_redirects=True,
    )
    with client.application.app_context():
        user = User.query.filter_by(email=email).one()
        user_ids = getattr(client, "_cloudvault_user_ids", {})
        user_ids[username] = user.username
        client._cloudvault_user_ids = user_ids
    return response


def login(client, username="alice"):
    identifier = getattr(client, "_cloudvault_user_ids", {}).get(username, username)
    return client.post(
        "/login",
        data={"identifier": identifier, "password": "a-very-long-test-password"},
        follow_redirects=True,
    )


def upload_file(client, payload=b"private plaintext", filename="notes.txt"):
    return client.post(
        "/upload",
        data={
            "file": (io.BytesIO(payload), filename, "text/plain"),
            "crypto_pin": CRYPTO_PIN,
        },
        content_type="multipart/form-data",
        follow_redirects=True,
    )


def test_registration_login_upload_download_round_trip(client):
    assert register(client).status_code == 200
    assert login(client).status_code == 200
    payload = b"exact bytes\x00\xff that must round trip"
    assert upload_file(client, payload).status_code == 200

    with client.application.app_context():
        file_record = EncryptedFile.query.one()
        file_id = file_record.id
        assert file_record.sha256_hex == hashlib.sha256(payload).hexdigest()

    assert client.get(f"/download/{file_id}").status_code == 302
    response = client.post(
        f"/download/{file_id}", data={"crypto_pin": CRYPTO_PIN}
    )
    assert response.status_code == 200
    assert response.data == payload
    assert response.headers["X-CloudVault-Integrity"] == "VERIFIED"
    assert response.headers["Content-Disposition"].endswith('filename=notes.txt')
    alias_response = client.post(
        f"/files/{file_id}/download", data={"crypto_pin": CRYPTO_PIN}
    )
    assert alias_response.data == payload
    assert alias_response.headers["X-CloudVault-Integrity"] == "VERIFIED"

    with client.application.app_context():
        actions = {entry.action for entry in AuditLog.query.all()}
        assert {"REGISTER", "LOGIN", "UPLOAD", "DOWNLOAD"} <= actions
        assert AuditLog.query.filter_by(
            action="DOWNLOAD", status="SUCCESS"
        ).count() == 2


def test_object_storage_contains_ciphertext_only(client, app):
    register(client)
    login(client)
    plaintext = b"distinctive secret text for ciphertext verification"
    upload_file(client, plaintext, "secret.txt")

    with app.app_context():
        file_record = EncryptedFile.query.one()
        stored = app.extensions["s3_client"].get_object(
            Bucket=app.config["S3_BUCKET"], Key=file_record.object_key
        )["Body"].read()
        assert plaintext not in stored
        with pytest.raises(InvalidTag):
            AESGCM(bytes([255]) * 32).decrypt(
                file_record.data_nonce, stored, file_record.original_filename.encode()
            )
        with pytest.raises(InvalidTag):
            AESGCM(MASTER_KEY).decrypt(
                file_record.wrapping_nonce, file_record.wrapped_dek, b"wrong object"
            )


def test_dashboard_inspects_live_bucket_objects(client, app):
    register(client)
    login(client)
    plaintext = b"dashboard must show ciphertext only"
    upload_file(client, plaintext, "inspected.txt")

    with app.app_context():
        file_record = EncryptedFile.query.one()
        ciphertext = app.extensions["s3_client"].get_object(
            Bucket=app.config["S3_BUCKET"], Key=file_record.object_key
        )["Body"].read()
        assert len(ciphertext) == len(plaintext) + 16

    response = client.get("/dashboard")
    assert response.status_code == 200
    page = response.get_data(as_text=True)
    assert "Cloud Bucket Inspector" in page
    assert file_record.object_key in page
    assert str(len(ciphertext)) in page
    assert plaintext.decode() not in page
    assert ciphertext[:64].hex(" ") in page
    assert f'data-delete-url="/delete/{file_record.id}"' in page
    assert "Enter your separate Delete PIN" in page
    assert file_record.sha256_hex in page
    assert f'data-copy-text="{file_record.sha256_hex}"' in page
    assert "Copy Hash" in page
    assert "Intact / Verified" in page


def test_owner_can_delete_file_and_logs_delete_event(client, app):
    register(client)
    login(client)
    upload_file(client, b"file to delete", "delete-me.txt")

    with app.app_context():
        file_record = EncryptedFile.query.one()
        file_id = file_record.id
        object_key = file_record.object_key
        bucket = app.config["S3_BUCKET"]

    response = client.post(
        f"/delete/{file_id}", data={"delete_pin": "1234"}, follow_redirects=True
    )

    assert response.status_code == 200
    assert b"File deleted." in response.data
    with app.app_context():
        assert db.session.get(EncryptedFile, file_id) is None
        assert AuditLog.query.filter_by(
            action="DELETE", filename="delete-me.txt", status="SUCCESS"
        ).count() == 1
        objects = app.extensions["s3_client"].list_objects_v2(Bucket=bucket)
        assert object_key not in [item["Key"] for item in objects.get("Contents", [])]


def test_delete_continues_when_s3_reports_missing_object(client, app, monkeypatch):
    register(client)
    login(client)
    upload_file(client, b"already missing from S3", "missing-object.txt")

    with app.app_context():
        file_record = EncryptedFile.query.one()
        file_id = file_record.id
        s3_client = app.extensions["s3_client"]

    def raise_missing_object(**kwargs):
        raise ClientError(
            {
                "Error": {"Code": "NoSuchKey", "Message": "The object does not exist"},
                "ResponseMetadata": {"HTTPStatusCode": 404},
            },
            "DeleteObject",
        )

    monkeypatch.setattr(s3_client, "delete_object", raise_missing_object)
    response = client.post(
        f"/delete/{file_id}", data={"delete_pin": "1234"}, follow_redirects=True
    )

    assert response.status_code == 200
    assert b"File deleted." in response.data
    with app.app_context():
        assert db.session.get(EncryptedFile, file_id) is None
        assert AuditLog.query.filter_by(
            action="DELETE", filename="missing-object.txt", status="SUCCESS"
        ).count() == 1


def test_wrong_delete_pin_keeps_file_and_logs_failure(client, app):
    register(client)
    login(client)
    upload_file(client, b"protected by pin", "pin-protected.txt")

    with app.app_context():
        file_record = EncryptedFile.query.one()
        file_id = file_record.id
        object_key = file_record.object_key

    response = client.post(
        f"/delete/{file_id}",
        data={"delete_pin": "9999"},
        follow_redirects=True,
    )

    assert response.status_code == 200
    assert b"Invalid Delete PIN. File was not deleted." in response.data
    with app.app_context():
        assert db.session.get(EncryptedFile, file_id) is not None
        assert AuditLog.query.filter_by(
            action="DELETE_FAILED", filename="pin-protected.txt", status="FAILURE"
        ).count() == 1
        assert app.extensions["s3_client"].get_object(
            Bucket=app.config["S3_BUCKET"], Key=object_key
        )["Body"].read()


def test_user_cannot_delete_another_users_file(client, app):
    register(client, "alice")
    login(client, "alice")
    upload_file(client, b"alice file", "alice.txt")
    with app.app_context():
        file_record = EncryptedFile.query.one()
        file_id = file_record.id
        object_key = file_record.object_key

    client.post("/logout", follow_redirects=True)
    register(client, "bob")
    login(client, "bob")
    assert client.post(
        f"/delete/{file_id}", data={"delete_pin": "1234"}
    ).status_code == 404

    with app.app_context():
        assert db.session.get(EncryptedFile, file_id) is not None
        s3_response = app.extensions["s3_client"].get_object(
            Bucket=app.config["S3_BUCKET"], Key=object_key
        )
        assert s3_response["Body"].read()


def test_tampered_ciphertext_fails_authentication_and_is_audited(client, app):
    register(client)
    login(client)
    upload_file(client, b"tamper-sensitive payload", "tamper.txt")

    with app.app_context():
        file_record = EncryptedFile.query.one()
        file_id = file_record.id
        client_s3 = app.extensions["s3_client"]
        response = client_s3.get_object(
            Bucket=app.config["S3_BUCKET"], Key=file_record.object_key
        )
        tampered = bytearray(response["Body"].read())
        tampered[0] ^= 1
        client_s3.put_object(
            Bucket=app.config["S3_BUCKET"],
            Key=file_record.object_key,
            Body=bytes(tampered),
        )

    assert client.post(
        f"/files/{file_id}/download", data={"crypto_pin": CRYPTO_PIN}
    ).status_code == 422
    with app.app_context():
        failed = AuditLog.query.filter_by(action="DECRYPT_FAILED").one()
        assert failed.status == "FAILURE"
        assert failed.filename == "tamper.txt"
        assert "integrity" in failed.details.lower()

    assert b"Tampered / Mismatch" in client.get("/dashboard").data


def test_mismatched_plaintext_hash_blocks_download_and_is_audited(client, app):
    register(client)
    login(client)
    payload = b"expected original plaintext"
    upload_file(client, payload, "hash-mismatch.txt")

    with app.app_context():
        file_record = EncryptedFile.query.one()
        file_id = file_record.id
        file_record.sha256_hex = "0" * 64
        db.session.commit()

    response = client.post(
        f"/download/{file_id}", data={"crypto_pin": CRYPTO_PIN}
    )
    assert response.status_code == 422
    assert payload not in response.data

    with app.app_context():
        failure = AuditLog.query.filter_by(
            action="DECRYPT_FAILED", filename="hash-mismatch.txt"
        ).one()
        assert failure.status == "FAILURE"
        assert "SHA-256 hash mismatch" in failure.details
        assert AuditLog.query.filter_by(
            action="DOWNLOAD", filename="hash-mismatch.txt"
        ).count() == 0

    dashboard = client.get("/dashboard")
    assert b"Tampered / Mismatch" in dashboard.data
    assert b"File integrity verification failed" in dashboard.data


def test_user_cannot_download_another_users_file_and_failure_is_audited(client, app):
    register(client, "alice")
    login(client, "alice")
    upload_file(client, b"alice file", "alice.txt")
    with app.app_context():
        file_id = EncryptedFile.query.one().id

    client.post("/logout", follow_redirects=True)
    register(client, "bob")
    login(client, "bob")
    assert client.get(f"/files/{file_id}/download").status_code == 404

    with app.app_context():
        failure = AuditLog.query.filter_by(
            user_id=2, action="DECRYPT_FAILED"
        ).one()
        assert failure.status == "FAILURE"
        assert failure.filename == "alice.txt"


def test_rejects_short_password_and_invalid_master_key(tmp_path):
    with mock_aws():
        application = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "SECRET_KEY": "test-secret-key",
                "MASTER_KEY_B64": MASTER_KEY_B64,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'short-password.db'}",
                "S3_BUCKET": "cloudvault-short-password",
                "MAIL_SERVER": "smtp.gmail.com",
                "MAIL_PORT": 587,
                "MAIL_USERNAME": "cloudvault@example.test",
                "MAIL_PASSWORD": "test-mail-password",
            }
        )
        test_client = application.test_client()
        response, message = request_signup(test_client, "short")
        response = test_client.post(
            confirmation_path(message),
            data={"password": "tiny", "delete_pin": "1234"},
        )
        assert response.status_code == 400

    with pytest.raises(RuntimeError, match="exactly 32 bytes"):
        create_app(
            {
                "SECRET_KEY": "test-secret-key",
                "MASTER_KEY_B64": base64.b64encode(b"short").decode("ascii"),
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'invalid.db'}",
            }
        )


def test_login_distinguishes_missing_account_from_wrong_password(client):
    missing_response = client.post(
        "/login",
        data={"username": "missing", "password": "a-very-long-test-password"},
    )
    assert missing_response.status_code == 401
    assert b"Account not found. Please create an account first." in missing_response.data

    register(client, "alice")
    wrong_password_response = client.post(
        "/login",
        data={"username": "alice", "password": "another-long-test-password"},
    )
    assert wrong_password_response.status_code == 401
    assert b"Wrong username or password." in wrong_password_response.data


def test_signup_requires_email_confirmation_and_hashes_separate_credentials(client, app):
    response, message = request_signup(
        client, username="vault-user", email="vault-user@example.test"
    )
    assert response.status_code == 200
    assert b"Confirmation email sent! Check your inbox (and Spam folder) and click the link to continue." in response.data
    assert "Do you want to create a CloudVault account? Is it actually you?" in message.get_content()
    assert message["To"] == "vault-user@example.test"

    with app.app_context():
        assert User.query.filter_by(username="vault-user").first() is None

    setup_path = confirmation_path(message)
    setup_response = client.get(setup_path)
    assert setup_response.status_code == 200
    assert b"Login Password" in setup_response.data
    assert b"Delete PIN" in setup_response.data

    password = "a-very-long-test-password"
    delete_pin = "482631"
    response = client.post(
        setup_path,
        data={
            "password": password,
            "crypto_pin": CRYPTO_PIN,
            "delete_pin": delete_pin,
        },
        follow_redirects=True,
    )
    assert response.status_code == 200

    with app.app_context():
        user = User.query.filter_by(username="vault-user").one()
        assert user.email == "vault-user@example.test"
        assert user.username != user.email
        assert check_password_hash(user.password_hash, password)
        assert check_password_hash(user.delete_pin_hash, delete_pin)
        assert user.password_hash != user.delete_pin_hash

    login_response = client.post(
        "/login",
        data={"identifier": "VAULT-USER@example.test", "password": password},
        follow_redirects=True,
    )
    assert login_response.status_code == 200
    assert b"Good to see you, vault-user." in login_response.data


def test_signup_rejects_duplicate_username_and_email(client):
    register(client, "alice", "alice@example.test")

    for username, email in (
        ("alice", "different@example.test"),
        ("different", "alice@example.test"),
    ):
        response, message = request_signup(client, username, email)
        assert response.status_code == 409
        assert b"already registered. Please sign in instead." in response.data
        assert message is None

    with client.application.app_context():
        assert User.query.count() == 1


def test_signup_rejects_delete_pin_matching_login_password(client):
    response, message = request_signup(client)
    setup_path = confirmation_path(message)
    same_credential = "123456789012"

    setup_response = client.post(
        setup_path,
        data={
            "password": same_credential,
            "crypto_pin": CRYPTO_PIN,
            "delete_pin": same_credential,
        },
    )

    assert setup_response.status_code == 400
    assert b"Delete PIN must be different from the Login Password." in setup_response.data


def test_signup_uses_trimmed_smtp_settings_and_shows_success_flash(client):
    with patch("app.auth.smtplib.SMTP") as smtp_factory:
        response = client.post(
            "/register",
            data={"username": "mail-user", "email": "mail-user@example.test"},
        )

    assert response.status_code == 302
    smtp_factory.assert_called_once_with("smtp.gmail.com", 587, timeout=10)
    smtp = smtp_factory.return_value.__enter__.return_value
    smtp.starttls.assert_called_once_with()
    smtp.login.assert_called_once_with(
        "cloudvault@example.test", "test-mail-password"
    )
    smtp.send_message.assert_called_once()

    page = client.get("/register")
    assert b"Confirmation email sent! Check your inbox (and Spam folder) and click the link to continue." in page.data


def test_signup_mail_failure_is_logged_and_flashes_error(client, caplog):
    with patch("app.auth.smtplib.SMTP") as smtp_factory:
        smtp = smtp_factory.return_value.__enter__.return_value
        smtp.login.side_effect = smtplib.SMTPAuthenticationError(
            535, b"authentication failed"
        )
        with caplog.at_level(logging.ERROR):
            response = client.post(
                "/register",
                data={"username": "mail-user", "email": "mail-user@example.test"},
            )

    assert response.status_code == 503
    assert b"Confirmation email could not be sent." in response.data
    assert "SMTP confirmation email failed:" in caplog.text
    assert "authentication failed" in caplog.text
    assert "test-mail-password" not in caplog.text


def test_signup_missing_mail_configuration_is_logged_and_flashes_error(client, caplog):
    client.application.config["MAIL_PASSWORD"] = " "
    with caplog.at_level(logging.ERROR):
        response = client.post(
            "/register",
            data={"username": "mail-user", "email": "mail-user@example.test"},
        )

    assert response.status_code == 503
    assert b"Confirmation email could not be sent." in response.data
    assert "MAIL_SERVER, MAIL_PORT, MAIL_USERNAME, and MAIL_PASSWORD" in caplog.text


def test_signup_smtp_timeout_is_logged_and_flashes_error(client, caplog):
    with patch(
        "app.auth.smtplib.SMTP", side_effect=TimeoutError("SMTP connection timed out")
    ):
        with caplog.at_level(logging.ERROR):
            response = client.post(
                "/register",
                data={"username": "mail-user", "email": "mail-user@example.test"},
            )

    assert response.status_code == 503
    assert b"Confirmation email could not be sent." in response.data
    assert "SMTP connection timed out" in caplog.text


def test_auth_forms_include_password_visibility_controls(client):
    response, message = request_signup(client)
    for path in ("/login", confirmation_path(message)):
        response = client.get(path)
        assert response.status_code == 200
        assert b'data-password-toggle="password"' in response.data
        assert b"password-toggle" in response.data


def test_bucket_name_uses_legacy_environment_fallback(tmp_path, monkeypatch):
    monkeypatch.setenv("S3_BUCKET", "")
    monkeypatch.setenv("S3_BUCKET_NAME", "cloudvault-fallback-test")
    with mock_aws():
        application = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "SECRET_KEY": "test-secret-key",
                "MASTER_KEY_B64": MASTER_KEY_B64,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'fallback.db'}",
                "AWS_ACCESS_KEY_ID": "testing",
                "AWS_SECRET_ACCESS_KEY": "testing",
                "AWS_REGION": "us-east-1",
            }
        )
        assert application.config["S3_BUCKET"] == "cloudvault-fallback-test"
        with application.app_context():
            db.session.remove()
            db.drop_all()


def test_existing_database_user_table_is_upgraded(tmp_path):
    database_path = tmp_path / "legacy.db"
    connection = sqlite3.connect(database_path)
    connection.execute(
        "CREATE TABLE user (id INTEGER PRIMARY KEY, username VARCHAR(80) NOT NULL, "
        "password_hash VARCHAR(255) NOT NULL, created_at DATETIME NOT NULL)"
    )
    connection.execute(
        "CREATE UNIQUE INDEX ix_user_username ON user (username)"
    )
    connection.execute(
        "INSERT INTO user (id, username, password_hash, created_at) "
        "VALUES (?, ?, ?, ?)",
        (1, "legacy-user", generate_password_hash("legacy-login-password"), "2026-01-01"),
    )
    connection.commit()
    connection.close()

    with mock_aws():
        application = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "SECRET_KEY": "test-secret-key",
                "MASTER_KEY_B64": MASTER_KEY_B64,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path}",
                "S3_BUCKET": "cloudvault-legacy-schema",
                "AWS_ACCESS_KEY_ID": "testing",
                "AWS_SECRET_ACCESS_KEY": "testing",
                "AWS_REGION": "us-east-1",
            }
        )
        with application.app_context():
            user = User.query.filter_by(username="legacy-user").one()
            assert user.email is None
            assert user.delete_pin_hash is None
            indexes = {
                index["name"]: index
                for index in inspect(db.engine).get_indexes("user")
            }
            assert indexes["ix_user_email"]["unique"]

        response = application.test_client().post(
            "/login",
            data={
                "identifier": "legacy-user",
                "password": "legacy-login-password",
            },
            follow_redirects=True,
        )
        assert response.status_code == 200
        assert b"Good to see you, legacy-user." in response.data
        with application.app_context():
            db.session.remove()
            db.drop_all()
