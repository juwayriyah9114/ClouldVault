from flask import request
from flask_login import current_user

from app.models import AuditLog, db


def record_audit(action, status, filename=None, user_id=None, details=None):
    if user_id is None and current_user.is_authenticated:
        user_id = current_user.id
    db.session.add(
        AuditLog(
            user_id=user_id,
            action=action,
            filename=filename,
            status=status,
            ip_address=request.remote_addr,
            details=details,
        )
    )
