from io import BytesIO
import hashlib
import hmac
import mimetypes
import uuid

from cryptography.exceptions import InvalidTag
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import SQLAlchemyError
from werkzeug.security import check_password_hash

from app.audit import record_audit
from app.crypto_utils import decrypt_file, encrypt_file
from app.models import AuditLog, EncryptedFile, db
from app.storage_utils import (
    delete_object,
    download_ciphertext,
    inspect_bucket_objects,
    upload_ciphertext,
)

files_bp = Blueprint("files", __name__)


def _verify_crypto_pin(pin):
    return bool(
        pin
        and current_user.crypto_pin_hash
        and check_password_hash(current_user.crypto_pin_hash, pin)
    )


@files_bp.get("/")
def home():
    if current_user.is_authenticated:
        return redirect(url_for("files.dashboard"))
    return render_template("home.html")


@files_bp.get("/dashboard")
@login_required
def dashboard():
    files = EncryptedFile.query.filter_by(owner_id=current_user.id).order_by(
        EncryptedFile.created_at.desc()
    ).all()
    integrity_failures = AuditLog.query.with_entities(AuditLog.details).filter_by(
        user_id=current_user.id, action="DECRYPT_FAILED", status="FAILURE"
    ).filter(AuditLog.details.like("Integrity mismatch (file_id=%")).all()
    mismatched_file_ids = set()
    for (details,) in integrity_failures:
        file_id = details.partition("file_id=")[2].partition(")")[0]
        if file_id.isdecimal():
            mismatched_file_ids.add(int(file_id))

    history = AuditLog.query.filter_by(user_id=current_user.id).order_by(
        AuditLog.timestamp.desc()
    ).limit(100).all()
    bucket_objects = inspect_bucket_objects()
    return render_template(
        "dashboard.html",
        files=files,
        mismatched_file_ids=mismatched_file_ids,
        history=history,
        bucket_objects=bucket_objects,
    )


@files_bp.post("/upload")
@login_required
def upload():
    crypto_pin = request.form.get("crypto_pin", "")
    uploaded = request.files.get("file")
    filename_hint = (
        uploaded.filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
        if uploaded and uploaded.filename
        else None
    )

    if not _verify_crypto_pin(crypto_pin):
        record_audit(
            "ENCRYPT_FAILED",
            "FAILURE",
            filename=filename_hint,
            details="Invalid Encryption/Decryption PIN",
        )
        db.session.commit()
        flash("Invalid Encryption/Decryption PIN. File was not encrypted.", "error")
        return redirect(url_for("files.dashboard"))

    if not uploaded or not uploaded.filename:
        flash("Choose a file to encrypt and upload.", "error")
        return redirect(url_for("files.dashboard"))
    filename = uploaded.filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
    if (
        not filename
        or len(filename) > 255
        or any(ord(character) < 32 or ord(character) == 127 for character in filename)
    ):
        flash("The filename is not valid.", "error")
        return redirect(url_for("files.dashboard"))

    plaintext = uploaded.read()
    plaintext_sha256 = hashlib.sha256(plaintext).hexdigest()
    object_key = uuid.uuid4().hex
    ciphertext, data_nonce, wrapped_dek, wrapping_nonce = encrypt_file(
        plaintext, filename, current_app.config["MASTER_KEY"], object_key
    )
    content_type = uploaded.mimetype or mimetypes.guess_type(filename)[0]
    content_type = content_type or "application/octet-stream"
    try:
        upload_ciphertext(object_key, ciphertext)
        file_record = EncryptedFile(
            owner_id=current_user.id,
            object_key=object_key,
            original_filename=filename,
            mimetype=content_type,
            data_nonce=data_nonce,
            wrapped_dek=wrapped_dek,
            wrapping_nonce=wrapping_nonce,
            sha256_hex=plaintext_sha256,
        )
        db.session.add(file_record)
        record_audit("UPLOAD", "SUCCESS", filename=filename)
        db.session.commit()
    except SQLAlchemyError:
        db.session.rollback()
        delete_object(object_key)
        raise
    flash(f"{filename} was encrypted and stored securely.", "success")
    return redirect(url_for("files.dashboard"))


@files_bp.route("/download/<int:file_id>", methods=["GET", "POST"])
@files_bp.route("/files/<int:file_id>/download", methods=["GET", "POST"])
@login_required
def download(file_id):
    file_record = EncryptedFile.query.filter_by(
        id=file_id, owner_id=current_user.id
    ).first()
    if file_record is None:
        requested_file = db.session.get(EncryptedFile, file_id)
        record_audit(
            "DECRYPT_FAILED",
            "FAILURE",
            filename=requested_file.original_filename if requested_file else None,
            details="File unavailable to requesting user",
        )
        db.session.commit()
        abort(404)

    if request.method == "GET":
        flash(
            "Enter your Crypto PIN using the decrypt button to download this file.",
            "info",
        )
        return redirect(url_for("files.dashboard"))

    crypto_pin = request.form.get("crypto_pin", "")
    if not _verify_crypto_pin(crypto_pin):
        record_audit(
            "DECRYPT_FAILED",
            "FAILURE",
            filename=file_record.original_filename,
            details="Invalid Encryption/Decryption PIN",
        )
        db.session.commit()
        flash("Invalid Encryption/Decryption PIN. File was not decrypted.", "error")
        return redirect(url_for("files.dashboard"))

    try:
        ciphertext = download_ciphertext(file_record.object_key)
        plaintext = decrypt_file(
            ciphertext,
            file_record.original_filename,
            current_app.config["MASTER_KEY"],
            file_record.object_key,
            file_record.data_nonce,
            file_record.wrapped_dek,
            file_record.wrapping_nonce,
        )
    except InvalidTag:
        record_audit(
            "DECRYPT_FAILED",
            "FAILURE",
            filename=file_record.original_filename,
            details=(
                f"Integrity mismatch (file_id={file_record.id}): "
                "AES-256-GCM authentication failed"
            ),
        )
        db.session.commit()
        flash(
            "File integrity verification failed. The file may be corrupted; no file was downloaded.",
            "error",
        )
        abort(422)

    actual_sha256 = hashlib.sha256(plaintext).hexdigest()
    expected_sha256 = file_record.sha256_hex
    if expected_sha256 is None:
        failure_details = (
            f"Integrity verification unavailable (file_id={file_record.id}): "
            "SHA-256 digest unavailable"
        )
    elif (
        len(expected_sha256) != 64
        or any(character not in "0123456789abcdef" for character in expected_sha256)
        or not hmac.compare_digest(actual_sha256, expected_sha256)
    ):
        failure_details = (
            f"Integrity mismatch (file_id={file_record.id}): SHA-256 hash mismatch"
        )
    else:
        failure_details = None

    if failure_details is not None:
        record_audit(
            "DECRYPT_FAILED",
            "FAILURE",
            filename=file_record.original_filename,
            details=failure_details,
        )
        db.session.commit()
        flash(
            "File integrity verification failed. The file may be corrupted; no file was downloaded.",
            "error",
        )
        abort(422)

    record_audit("DOWNLOAD", "SUCCESS", filename=file_record.original_filename)
    db.session.commit()
    response = send_file(
        BytesIO(plaintext),
        mimetype=file_record.mimetype,
        as_attachment=True,
        download_name=file_record.original_filename,
    )
    response.headers["X-CloudVault-Integrity"] = "VERIFIED"
    response.headers["Cache-Control"] = "no-store"
    return response


@files_bp.post("/files/<int:file_id>/delete", endpoint="delete_file_legacy")
@files_bp.post("/delete/<int:file_id>")
@login_required
def delete_file(file_id):
    file_record = EncryptedFile.query.filter_by(
        id=file_id, owner_id=current_user.id
    ).first()
    if file_record is None:
        abort(404)

    filename = file_record.original_filename
    delete_pin = request.form.get("delete_pin", "")
    if not current_user.delete_pin_hash or not check_password_hash(
        current_user.delete_pin_hash, delete_pin
    ):
        record_audit(
            "DELETE_FAILED",
            "FAILURE",
            filename=filename,
            details="Invalid Delete PIN",
        )
        db.session.commit()
        flash("Invalid Delete PIN. File was not deleted.", "error")
        return redirect(url_for("files.dashboard"))

    delete_object(file_record.object_key)
    db.session.delete(file_record)
    record_audit("DELETE", "SUCCESS", filename=filename)
    db.session.commit()
    flash("File deleted.", "success")
    return redirect(url_for("files.dashboard"))