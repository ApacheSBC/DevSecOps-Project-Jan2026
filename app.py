"""Loopback-only portfolio reference API; synthetic, read-only data."""
import os
from functools import wraps

from flask import Flask, jsonify, request
from werkzeug.security import check_password_hash

USERS = {1: {"id": 1, "name": "Demo Analyst"}, 2: {"id": 2, "name": "Demo Engineer"}}


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DEBUG=False,
        MAX_CONTENT_LENGTH=4096,
        ADMIN_HASH=os.environ.get("LAB_ADMIN_HASH", ""),
        READER_HASH=os.environ.get("LAB_READER_HASH", ""),
    )
    if config:
        app.config.update(config)

    def authorized(admin_only=False):
        def decorate(view):
            @wraps(view)
            def wrapped(*args, **kwargs):
                auth = request.authorization
                if not auth or auth.type != "basic" or not auth.password:
                    return jsonify(error="authentication required"), 401
                hashes = {"admin": app.config["ADMIN_HASH"], "reader": app.config["READER_HASH"]}
                stored = hashes.get(auth.username, "")
                if not stored or not check_password_hash(stored, auth.password):
                    app.logger.info("lab authentication denied")
                    return jsonify(error="authentication required"), 401
                if admin_only and auth.username != "admin":
                    app.logger.info("lab authorization denied")
                    return jsonify(error="forbidden"), 403
                app.logger.info("lab authenticated access")
                return view(*args, **kwargs)
            return wrapped
        return decorate

    @app.after_request
    def headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/")
    def index():
        return jsonify(service="January DevSecOps reference", mode="synthetic read-only")

    @app.get("/greet")
    def greet():
        name = request.args.get("name", "")
        if not name or len(name) > 80:
            return jsonify(error="name must contain 1 to 80 characters"), 400
        return jsonify(message=f"Hello, {name}!")

    @app.get("/get_user/<int:user_id>")
    @authorized(admin_only=True)
    def get_user(user_id):
        user = USERS.get(user_id)
        if user is None:
            return jsonify(error="not found"), 404
        return jsonify(user)

    @app.get("/admin")
    @authorized(admin_only=True)
    def admin():
        return jsonify(mode="read-only", users=len(USERS))

    @app.post("/parse")
    @authorized()
    def parse():
        if not request.is_json:
            return jsonify(error="JSON required"), 415
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) != {"name"}:
            return jsonify(error="expected one name field"), 400
        name = data["name"]
        if not isinstance(name, str) or not name or len(name) > 80:
            return jsonify(error="invalid name"), 400
        return jsonify(name=name)

    return app


app = create_app()
