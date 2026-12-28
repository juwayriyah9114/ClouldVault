from datetime import datetime, timezone

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(254), unique=True, nullable=True, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    crypto_pin_hash = db.Column(db.String(255), nullable=True)
    delete_pin_hash = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    files = db.relationship("EncryptedFile", back_populates="owner", cascade="all, delete-orphan")


class EncryptedFile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    object_key = db.Column(db.String(36), unique=True, nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    mimetype = db.Column(db.String(255), nullable=False)
    data_nonce = db.Column(db.LargeBinary(12), nullable=False)
    wrapped_dek = db.Column(db.LargeBinary, nullable=False)
    wrapping_nonce = db.Column(db.LargeBinary(12), nullable=False)
    # Legacy SQLite databases need a fresh DB or this migration:
    # ALTER TABLE encrypted_file ADD COLUMN sha256_hex VARCHAR(64);
    sha256_hex = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    owner = db.relationship("User", back_populates="files")


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True, index=True)
    action = db.Column(db.String(32), nullable=False, index=True)
    timestamp = db.Column(db.DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)
    filename = db.Column(db.String(255), nullable=True)
    status = db.Column(db.String(16), nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    details = db.Column(db.String(255), nullable=True)
    user = db.relationship("User")