"""Create a .env file with freshly generated secrets (never overwrites an existing one)."""
import secrets
import sys
from pathlib import Path

from cryptography.fernet import Fernet

root = Path(__file__).resolve().parent
env_path = root / ".env"
example = (root / ".env.example").read_text(encoding="utf-8")

if env_path.exists():
    print(".env already exists - not overwriting it. Delete it first if you really want new keys.")
    print("(New keys would make existing MFA secrets unreadable.)")
    sys.exit(1)

content = example.replace("SECRET_KEY=\n", f"SECRET_KEY={secrets.token_hex(32)}\n", 1)
content = content.replace("MFA_ENCRYPTION_KEY=\n", f"MFA_ENCRYPTION_KEY={Fernet.generate_key().decode()}\n", 1)
env_path.write_text(content, encoding="utf-8")
print(f"Created {env_path}. Keep this file private and back it up: losing MFA_ENCRYPTION_KEY locks users out of MFA.")
