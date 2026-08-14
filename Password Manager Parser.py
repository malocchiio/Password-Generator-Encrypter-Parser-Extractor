import secrets
import base64
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

source = r"""abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&()*+,-./:;<=>?@[]^_{}~"'`\|"""
source_letter_only = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

file_path = "/storage/emulated/0/Download/.passwords.vault"

print("Password Generator")
print('Type "esc" at any prompt to exit.')
print("------------------")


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


def create_vault():
    print("\nNo vault found.")
    print("Create a master password.")

    while True:
        master = input("Master password: ")

        if master.lower() == "esc":
            return None

        confirm = input("Confirm master password: ")

        if confirm.lower() == "esc":
            return None

        if not master:
            print("Master password cannot be empty.")
            continue

        if master != confirm:
            print("Passwords don't match.")
            continue

        salt = secrets.token_bytes(16)
        key = derive_key(master, salt)
        fernet = Fernet(key)

        encrypted = fernet.encrypt(b"")

        with open(file_path, "wb") as file:
            file.write(salt + b"\n" + encrypted)

        print("Encrypted vault created.")
        return fernet


def unlock_vault():
    if not os.path.exists(file_path):
        return create_vault()

    try:
        with open(file_path, "rb") as file:
            data = file.read()

        salt, encrypted = data.split(b"\n", 1)

        master = input("Master password: ")

        if master.lower() == "esc":
            return None

        key = derive_key(master, salt)
        fernet = Fernet(key)

        fernet.decrypt(encrypted)

        print("Vault unlocked.")
        return fernet

    except (InvalidToken, ValueError):
        print("Wrong master password or corrupted vault.")
        return None


def save_entry(fernet, platform, username, password):
    with open(file_path, "rb") as file:
        data = file.read()

    salt, encrypted = data.split(b"\n", 1)

    plaintext = fernet.decrypt(encrypted).decode("utf-8")

    entry = (
        f"Platform: {platform}\n"
        f"Username: {username}\n"
        f"Password: {password}\n"
        + "-" * 40
        + "\n"
    )

    plaintext += entry

    new_encrypted = fernet.encrypt(
        plaintext.encode("utf-8")
    )

    with open(file_path, "wb") as file:
        file.write(salt + b"\n" + new_encrypted)


fernet = unlock_vault()

if fernet is None:
    print("\nExited.")
    raise SystemExit


while True:
    platform = input("\nPlatform: ")

    if platform.lower() == "esc":
        break

    username = input("Username: ")

    if username.lower() == "esc":
        break

    length = secrets.randbelow(11) + 25

    first_letter = secrets.choice(source_letter_only)

    password = first_letter + "".join(
        secrets.choice(source)
        for _ in range(length)
    )

    print("\nGenerated password:", password)

    save_entry(
        fernet,
        platform,
        username,
        password
    )

    print("Saved to encrypted vault.")


print("\nExited.")