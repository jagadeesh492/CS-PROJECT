"""Flask-WTF forms: CSRF protection plus server-side validation."""
from flask_login import current_user
from flask_wtf import FlaskForm
from sqlalchemy import func
from wtforms import PasswordField, StringField
from wtforms.validators import DataRequired, Email, EqualTo, Length, Regexp, ValidationError

from database.models import User
from security.utils import validate_password_strength


def _strip(value):
    return value.strip() if isinstance(value, str) else value


def _digits_only(value):
    return value.replace(" ", "").replace("-", "") if isinstance(value, str) else value


class RegisterForm(FlaskForm):
    full_name = StringField("Full name", filters=[_strip],
                            validators=[DataRequired(), Length(2, 100)])
    email = StringField("Email address", filters=[_strip],
                        validators=[DataRequired(), Email(), Length(max=254)])
    username = StringField("Username", filters=[_strip], validators=[
        DataRequired(), Length(3, 30),
        Regexp(r"^[A-Za-z0-9_.-]+$", message="Use letters, numbers, dots, dashes and underscores only."),
    ])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])
    confirm_password = PasswordField("Confirm password", validators=[
        DataRequired(), EqualTo("password", message="Passwords do not match.")])

    def validate_full_name(self, field):
        name = field.data or ""
        if not name or not name[0].isalpha() or not all(c.isalpha() or c in " .'-" for c in name):
            raise ValidationError("Use letters, spaces, dots, apostrophes and dashes only.")

    def validate_username(self, field):
        taken = User.query.filter(func.lower(User.username) == field.data.lower()).first()
        if taken:
            raise ValidationError("That username is already taken.")

    def validate_email(self, field):
        taken = User.query.filter(func.lower(User.email) == field.data.lower()).first()
        if taken:
            raise ValidationError("An account with that email already exists.")

    def validate_password(self, field):
        problems = validate_password_strength(field.data or "", self.username.data, self.email.data)
        if problems:
            raise ValidationError(" ".join(problems))


class LoginForm(FlaskForm):
    identifier = StringField("Username or email", filters=[_strip],
                             validators=[DataRequired(), Length(max=254)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])


class OTPForm(FlaskForm):
    code = StringField("6-digit code", filters=[_digits_only], validators=[
        DataRequired(message="Enter the 6-digit code."),
        Regexp(r"^\d{6}$", message="The code is exactly 6 digits."),
    ])


class RecoveryCodeForm(FlaskForm):
    recovery_code = StringField("Recovery code", filters=[_strip],
                                validators=[DataRequired(), Length(max=32)])


class PasswordConfirmForm(FlaskForm):
    password = PasswordField("Current password", validators=[DataRequired(), Length(max=128)])


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Current password", validators=[DataRequired(), Length(max=128)])
    new_password = PasswordField("New password", validators=[DataRequired(), Length(max=128)])
    confirm_password = PasswordField("Confirm new password", validators=[
        DataRequired(), EqualTo("new_password", message="Passwords do not match.")])

    def validate_new_password(self, field):
        if field.data == self.current_password.data:
            raise ValidationError("Choose a password you have not used just now.")
        problems = validate_password_strength(field.data or "", current_user.username,
                                              current_user.email)
        if problems:
            raise ValidationError(" ".join(problems))
