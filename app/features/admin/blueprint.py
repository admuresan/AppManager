"""
Admin blueprint and route registration.

IMPORTANT: Read `instructions/architecture` before making changes.
"""

from flask import Blueprint, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge

from app.utils.admin_access import admin_request_allowed, is_public_admin_path
from app.utils.content import t

bp = Blueprint("admin", __name__, url_prefix="/blackgrid/admin")


@bp.before_request
def restrict_admin_to_lan():
    """Allow admin pages and APIs only from the home network or the server itself."""
    if is_public_admin_path(request.path):
        return None
    if admin_request_allowed():
        return None
    if request.path.startswith("/blackgrid/admin/api/") or request.accept_mimetypes.best_match(["application/json", "text/html"]) == "application/json":
        return jsonify({"success": False, "error": t("admin_denied.api_error")}), 403
    return render_template("admin/denied.html"), 403


@bp.errorhandler(RequestEntityTooLarge)
def handle_file_too_large(_e):
    """Handle 413 Request Entity Too Large errors."""
    return (
        jsonify(
            {
                "error": (
                    "File too large. Maximum file size is 20MB. "
                    "If you're using nginx, ensure client_max_body_size is set to at least 20m "
                    "in your nginx configuration."
                )
            }
        ),
        413,
    )


# Import route modules for side-effects (decorators attach to bp).
# Terminal routes (terminal_autocomplete, terminal_execute) are disabled - server terminal is off.
from .routes import (  # noqa: E402,F401
    apps_api,
    auth,
    config_api,
    logs,
    pages,
    resources_api,
    traffic_api,
    uploads,
)

