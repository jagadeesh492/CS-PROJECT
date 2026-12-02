"""Application factory for the Secure Login System with MFA.

Run:   python app.py            (development server)
   or: flask --app app run
CLI:   flask --app app init-db
       flask --app app create-admin
"""
import os
import secrets

import click
from flask import Flask, render_template, session
from flask_wtf.csrf import CSRFError
from werkzeug.middleware.proxy_fix import ProxyFix

from config import config_by_name
from extensions import csrf, db, limiter, login_manager
from security.utils import apply_security_headers, validate_password_strength


def create_app(config_name=None, overrides=None):
    config_name = config_name or os.environ.get("APP_ENV", "development")
    if config_name not in config_by_name:
        raise RuntimeError(f"Unknown APP_ENV '{config_name}'. Use development or production.")

    app = Flask(__name__)
    app.config.from_object(config_by_name[config_name]())
    if overrides:
        app.config.update(overrides)

    if app.config["TRUSTED_PROXY_COUNT"] > 0:
        n = app.config["TRUSTED_PROXY_COUNT"]
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n, x_host=n)

    db.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Sign in to open that page."
    login_manager.login_message_category = "info"
    login_manager.session_protection = "strong"

    from database.models import User

    @login_manager.user_loader
    def load_user(user_id):
        user = db.session.get(User, int(user_id))
        if user is None or not user.is_enabled:
            return None
        # The session must carry the user's current nonce: logout, password change
        # and admin actions rotate it, which instantly invalidates older cookies.
        if not secrets.compare_digest(str(session.get("nonce", "")), user.session_nonce):
            return None
        return user

    from routes import register_blueprints
    register_blueprints(app)
    app.after_request(apply_security_headers)
    _register_error_handlers(app)
    _register_filters(app)
    _register_cli(app)

    with app.app_context():
        db.create_all()
    return app


def _register_error_handlers(app):
    def page(code, title, message):
        return render_template("errors/error.html", code=code, title=title, message=message), code

    @app.errorhandler(400)
    def bad_request(_):
        return page(400, "Request not accepted", "The request could not be processed.")

    @app.errorhandler(CSRFError)
    def csrf_error(_):
        return page(400, "Form expired", "Your form session expired or was invalid. Go back, reload the page and try again.")

    @app.errorhandler(403)
    def forbidden(_):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(_):
        return render_template("errors/404.html"), 404

    @app.errorhandler(429)
    def too_many(_):
        return page(429, "Too many attempts", "You have made too many requests. Wait a minute and try again.")

    @app.errorhandler(500)
    def server_error(_):
        db.session.rollback()
        return page(500, "Something went wrong", "An unexpected error occurred. It has been logged.")


def _register_filters(app):
    @app.template_filter("dt")
    def format_datetime(value, fmt="%d %b %Y, %H:%M UTC"):
        return value.strftime(fmt) if value else "Never"

    @app.template_filter("browser")
    def short_browser(user_agent):
        ua = user_agent or ""
        if "Edg/" in ua:
            name = "Edge"
        elif "OPR/" in ua or "Opera" in ua:
            name = "Opera"
        elif "Firefox/" in ua:
            name = "Firefox"
        elif "Chrome/" in ua:
            name = "Chrome"
        elif "Safari/" in ua:
            name = "Safari"
        else:
            name = "Unknown browser"
        for marker, system in (("Windows", "Windows"), ("Android", "Android"), ("iPhone", "iOS"),
                               ("iPad", "iOS"), ("Mac OS X", "macOS"), ("Linux", "Linux")):
            if marker in ua:
                return f"{name} on {system}"
        return name


def _register_cli(app):
    from database.models import User

    @app.cli.command("init-db")
    def init_db():
        """Create all database tables (safe to run more than once)."""
        db.create_all()
        click.echo("Database tables are ready.")

    @app.cli.command("create-admin")
    @click.option("--full-name", prompt="Full name")
    @click.option("--username", prompt=True)
    @click.option("--email", prompt=True)
    @click.password_option()
    def create_admin(full_name, username, email, password):
        """Create an administrator. The password is typed at the prompt, never stored in code."""
        username, email = username.strip().lower(), email.strip().lower()
        problems = validate_password_strength(password, username, email)
        if problems:
            raise click.ClickException("Weak password: " + " ".join(problems))
        if User.query.filter((User.username == username) | (User.email == email)).first():
            raise click.ClickException("A user with that username or email already exists.")
        admin = User(full_name=full_name.strip(), username=username, email=email, is_admin=True)
        admin.set_password(password)
        db.session.add(admin)
        db.session.commit()
        click.echo(f"Administrator '{username}' created. Sign in, then enable MFA in Security settings.")


if __name__ == "__main__":
    flask_app = create_app()
    flask_app.run(host="127.0.0.1", port=5000, debug=flask_app.config["DEBUG"])
