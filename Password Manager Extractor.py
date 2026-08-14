import base64
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

file_path = "/storage/emulated/0/Download/.passwords.vault"


def derive_key(master_password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600000
    )

    return base64.urlsafe_b64encode(
        kdf.derive(master_password.encode("utf-8"))
    )


if not os.path.exists(file_path):
    print("Vault not found.")
    raise SystemExit

with open(file_path, "rb") as file:
    data = file.read()

try:
    salt, encrypted = data.split(b"\n", 1)
except ValueError:
    print("Invalid vault.")
    raise SystemExit

master = input("Master password: ")

try:
    key = derive_key(master, salt)
    fernet = Fernet(key)
    decrypted = fernet.decrypt(encrypted).decode("utf-8")
except InvalidToken:
    print("Wrong master password.")
    raise SystemExit

entries = []

for block in decrypted.split("-" * 40):
    lines = block.strip().splitlines()

    if len(lines) >= 3:
        platform = lines[0].removeprefix("Platform: ")
        username = lines[1].removeprefix("Username: ")
        password = lines[2].removeprefix("Password: ")

        entries.append((platform, username, password))

print("Vault unlocked.")
print('Type "esc" at any prompt to exit.')
print("------------------")

while True:
    platform = input("\nPlatform: ")

    if platform.lower() == "esc":
        break

    username = input("Username: ")

    if username.lower() == "esc":
        break

    found = False

    for saved_platform, saved_username, password in entries:
        if (
            saved_platform == platform
            and saved_username == username
        ):
            print("\nSaved password:", password)
            found = True
            break

    if not found:
        print("\nNo matching password found.")

print("\nExited.")