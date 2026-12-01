
import base64
import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timezone

import requests
from flask import Flask, jsonify, request
from flask_cors import CORS
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)

CORS(
    app,
    resources={r"/*": {"origins": "*"}},
    methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
    supports_credentials=False
)

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")
GITHUB_REPO = os.environ.get("GITHUB_REPO")
GITHUB_FILE = os.environ.get("GITHUB_FILE", "accounts.json")
SECRET_KEY ="uairbhnvjkeqbgiuq4h3478467832464hiwrgaubhvnK"
SESSION_MAX_AGE = 60 * 60 * 12

API_URL = (
    f"https://api.github.com/repos/{GITHUB_REPO}/contents/{GITHUB_FILE}"
    if GITHUB_REPO else None
)

GITHUB_HEADERS = {
    "Authorization": f"Bearer {GITHUB_TOKEN or ''}",
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}


class StorageError(Exception):
    pass


def current_timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def require_configuration():
    missing = []
    if not GITHUB_TOKEN:
        missing.append("GITHUB_TOKEN")
    if not GITHUB_REPO:
        missing.append("GITHUB_REPO")
    if not SECRET_KEY:
        missing.append("SECRET_KEY")
    if missing:
        raise StorageError(
            "Missing Vercel environment variable(s): " + ", ".join(missing)
        )


def create_user_object(password, bio="No bio set yet."):
    return {
        "password_hash": generate_password_hash(password),
        "bio": bio,
        "notes": [],
        "inbox": [],
        "created_at": current_timestamp(),
        "last_login": None,
    }


def password_matches(stored_hash, password):
    """Check modern Werkzeug hashes and migrate legacy SHA-256 hashes."""
    if not isinstance(stored_hash, str):
        return False, False

    if stored_hash.startswith(("scrypt:", "pbkdf2:")):
        try:
            return check_password_hash(stored_hash, password), False
        except (ValueError, TypeError):
            return False, False

    legacy_hash = hashlib.sha256(password.encode("utf-8")).hexdigest()
    if hmac.compare_digest(stored_hash, legacy_hash):
        return True, True

    return False, False


def github_get_file():
    require_configuration()

    response = requests.get(API_URL, headers=GITHUB_HEADERS, timeout=15)

    if response.status_code == 404:
        return {}, None

    if not response.ok:
        raise StorageError(
            f"GitHub could not read {GITHUB_FILE} "
            f"(HTTP {response.status_code}): {response.text[:300]}"
        )

    result = response.json()

    if result.get("type") != "file" or "content" not in result:
        raise StorageError("GitHub returned an unexpected file response.")

    raw_content = base64.b64decode(result["content"]).decode("utf-8")

    try:
        users = json.loads(raw_content or "{}")
    except json.JSONDecodeError as exc:
        raise StorageError(
            f"{GITHUB_FILE} contains invalid JSON: {exc}"
        ) from exc

    if not isinstance(users, dict):
        raise StorageError(f"{GITHUB_FILE} must contain a JSON object.")

    return users, result.get("sha")


def save_users(users):
    require_configuration()

    response = requests.get(API_URL, headers=GITHUB_HEADERS, timeout=15)

    if response.status_code == 404:
        sha = None
    elif response.ok:
        sha = response.json().get("sha")
    else:
        raise StorageError(
            f"GitHub could not check the file version "
            f"(HTTP {response.status_code}): {response.text[:300]}"
        )

    encoded = base64.b64encode(
        json.dumps(users, indent=2, ensure_ascii=False).encode("utf-8")
    ).decode("ascii")

    payload = {
        "message": "Update accounts.json",
        "content": encoded,
    }

    if sha:
        payload["sha"] = sha

    response = requests.put(
        API_URL,
        headers=GITHUB_HEADERS,
        json=payload,
        timeout=20,
    )

    if response.status_code not in (200, 201):
        raise StorageError(
            f"GitHub could not save {GITHUB_FILE} "
            f"(HTTP {response.status_code}): {response.text[:300]}"
        )


def load_users():
    users, sha = github_get_file()

    # Create starter accounts only when passwords are configured.
    if not users:
        noah_password = os.environ.get("INITIAL_NOAH_PASSWORD")
        cameron_password = os.environ.get("INITIAL_CAMERON_PASSWORD")

        if noah_password or cameron_password:
            if not noah_password or not cameron_password:
                raise StorageError(
                    "Set both INITIAL_NOAH_PASSWORD and "
                    "INITIAL_CAMERON_PASSWORD, or leave both unset."
                )

            users = {
                "noah": create_user_object(
                    noah_password, "Original admin account."
                ),
                "cameron": create_user_object(cameron_password),
            }

            save_users(users)

    changed = False

    for user_data in users.values():
        if not isinstance(user_data, dict):
            raise StorageError(
                "An account entry in accounts.json is not an object."
            )

        defaults = {
            "notes": [],
            "inbox": [],
            "bio": "No bio set yet.",
            "created_at": current_timestamp(),
            "last_login": None,
        }

        for field, default in defaults.items():
            if field not in user_data:
                user_data[field] = default
                changed = True

    if changed:
        save_users(users)

    return users


def encode_state(state):
    payload = {
        "issued": int(time.time()),
        "state": state,
    }

    raw = json.dumps(
        payload, separators=(",", ":")
    ).encode("utf-8")

    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    signature = hmac.new(
        SECRET_KEY.encode("utf-8"),
        encoded.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()

    return encoded + "." + signature


def decode_state(token):
    default = {
        "user": None,
        "step": "cmd",
        "temp": {},
    }

    if (
        not token
        or not isinstance(token, str)
        or "." not in token
        or not SECRET_KEY
    ):
        return default

    encoded, supplied_signature = token.rsplit(".", 1)

    expected_signature = hmac.new(
        SECRET_KEY.encode("utf-8"),
        encoded.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(
        supplied_signature, expected_signature
    ):
        return default

    try:
        padded = encoded + "=" * (-len(encoded) % 4)

        payload = json.loads(
            base64.urlsafe_b64decode(padded).decode("utf-8")
        )

        if int(time.time()) - int(payload["issued"]) > SESSION_MAX_AGE:
            return default

        state = payload["state"]

        if not isinstance(state, dict):
            return default

        valid_steps = {
            "cmd", "signin_user", "signin_pass",
            "signup_user", "signup_pass1", "signup_pass2",
            "changepass_old", "changepass_new1",
            "changepass_new2", "del_pass", "del_confirm",
            "setbio_text", "addnote_text",
            "sendmsg_to", "sendmsg_text",
        }

        if state.get("step") not in valid_steps:
            return default

        if not isinstance(state.get("temp", {}), dict):
            return default

        return {
            "user": state.get("user"),
            "step": state.get("step", "cmd"),
            "temp": state.get("temp", {}),
        }

    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return default


@app.get("/")
def health():
    return jsonify({
        "status": "ok",
        "service": "OathRune API",
    })


@app.post("/api/run")
def run():
    body = request.get_json(silent=True) or {}

    text = body.get("input", "")

    if not isinstance(text, str):
        return jsonify({"error": "Input must be text."}), 400

    text = text.strip()

    state = decode_state(body.get("session"))

    user = state.get("user")
    step = state.get("step", "cmd")
    temp = state.get("temp", {})

    try:
        users = load_users()

        if user is not None and user not in users:
            user = None
            step = "cmd"
            temp = {}

        def reply(message, next_step="cmd", prompt=None, hide=False):
            nonlocal user, temp

            if prompt is None:
                prompt = f"({user}) >>>" if user else ">>>"

            if next_step == "cmd":
                temp = {}

            next_state = {
                "user": user,
                "step": next_step,
                "temp": temp,
            }

            return jsonify({
                "reply": message,
                "prompt": prompt,
                "hide_input": hide,
                "session": encode_state(next_state),
            })

        # SIGN IN

        if step == "signin_user":
            if text not in users:
                return reply("Username not found.")

            temp["uname"] = text

            return reply(
                "", "signin_pass", "Password:", True
            )

        if step == "signin_pass":
            uname = temp.get("uname")

            if uname not in users:
                return reply("Sign-in expired. Please try again.")

            valid, needs_upgrade = password_matches(
                users[uname].get("password_hash"), text
            )

            if valid:
                user = uname

                if needs_upgrade:
                    users[user]["password_hash"] = (
                        generate_password_hash(text)
                    )

                users[user]["last_login"] = current_timestamp()

                save_users(users)

                unread = sum(
                    1 for message in users[user]["inbox"]
                    if not message.get("read", False)
                )

                message = f"Welcome, {user}!"

                if unread:
                    message += (
                        f'\nYou have {unread} unread message(s). '
                        'Type "inbox" to view.'
                    )

                return reply(message)

            return reply("Incorrect password.")

        # SIGN UP

        if step == "signup_user":
            if not text:
                return reply("Username cannot be empty.")

            if len(text) > 32 or not text.replace(
                "_", ""
            ).replace("-", "").isalnum():
                return reply(
                    "Use 1-32 letters, numbers, underscores "
                    "or hyphens for a username."
                )

            if text in users:
                return reply("That username is already taken.")

            temp["uname"] = text

            return reply(
                "", "signup_pass1", "Choose a password:", True
            )

        if step == "signup_pass1":
            if len(text) < 8:
                return reply(
                    "Password must be at least 8 characters long."
                )

            temp["pw1_hash"] = generate_password_hash(text)

            return reply(
                "", "signup_pass2", "Confirm password:", True
            )

        if step == "signup_pass2":
            if not check_password_hash(
                temp.get("pw1_hash", ""), text
            ):
                return reply(
                    "Passwords do not match. Account not created."
                )

            uname = temp.get("uname")

            if not uname or uname in users:
                return reply(
                    "That username is no longer available."
                )

            users[uname] = create_user_object(text)
            users[uname]["last_login"] = current_timestamp()

            save_users(users)

            user = uname

            return reply(
                f"Account created and saved! Signed in as {user}."
            )

        # CHANGE PASSWORD

        if step == "changepass_old":
            valid, _ = password_matches(
                users[user].get("password_hash"), text
            )

            if not valid:
                return reply("Incorrect current password.")

            return reply(
                "", "changepass_new1", "New password:", True
            )

        if step == "changepass_new1":
            if len(text) < 8:
                return reply(
                    "Password must be at least 8 characters long."
                )

            valid, _ = password_matches(
                users[user].get("password_hash"), text
            )

            if valid:
                return reply(
                    "New password must be different from "
                    "your current password."
                )

            temp["new_pw_hash"] = generate_password_hash(text)

            return reply(
                "", "changepass_new2",
                "Confirm new password:", True
            )

        if step == "changepass_new2":
            if not check_password_hash(
                temp.get("new_pw_hash", ""), text
            ):
                return reply(
                    "New passwords do not match. Password unchanged."
                )

            users[user]["password_hash"] = generate_password_hash(text)

            save_users(users)

            return reply("Password updated successfully!")

        # DELETE ACCOUNT

        if step == "del_pass":
            valid, _ = password_matches(
                users[user].get("password_hash"), text
            )

            if not valid:
                return reply(
                    "Incorrect password. Account deletion canceled."
                )

            return reply(
                "",
                "del_confirm",
                f'Type DELETE to permanently remove "{user}":',
                True,
            )

        if step == "del_confirm":
            if text != "DELETE":
                return reply("Account deletion canceled.")

            deleted_name = user

            del users[deleted_name]

            save_users(users)

            user = None

            return reply(
                f'Account "{deleted_name}" has been permanently deleted.'
            )

        # BIO AND NOTES

        if step == "setbio_text":
            users[user]["bio"] = text[:500]

            save_users(users)

            return reply("Bio updated!")

        if step == "addnote_text":
            if not text:
                return reply("Cannot save an empty note.")

            users[user]["notes"].append({
                "text": text[:2000],
                "created_at": current_timestamp(),
            })

            save_users(users)

            return reply("Note saved!")

        # MESSAGES

        if step == "sendmsg_to":
            if text not in users:
                return reply(
                    f'User "{text}" does not exist.'
                )

            if text == user:
                return reply(
                    "You cannot send a message to yourself."
                )

            temp["to"] = text

            return reply(
                "", "sendmsg_text", "Message:"
            )

        if step == "sendmsg_text":
            if not text:
                return reply("Cannot send an empty message.")

            recipient = temp.get("to")

            if recipient not in users:
                return reply(
                    "That recipient no longer exists."
                )

            users[recipient]["inbox"].append({
                "from": user,
                "text": text[:2000],
                "sent_at": current_timestamp(),
                "read": False,
            })

            save_users(users)

            return reply(
                f"Message sent to {recipient}!"
            )

        # SINGLE COMMANDS

        cmd = text.lower()

        if cmd == "help":
            commands = (
                "signin, signup, changepass, deleteaccount, "
                "profile, users, setbio, addnote, notes, "
                "sendmsg, inbox, signout, help"
            )

            return reply(
                f"Available commands: {commands}"
            )

        if cmd == "signin":
            if user:
                return reply(
                    f"You are already signed in as {user}. "
                    "Sign out first."
                )

            return reply(
                "", "signin_user", "Username:"
            )

        if cmd == "signup":
            if user:
                return reply(
                    "Please sign out before creating a new account."
                )

            return reply(
                "", "signup_user", "Choose a username:"
            )

        if cmd == "signout":
            if not user:
                return reply(
                    "Nobody is currently signed in."
                )

            old_user = user
            user = None

            return reply(
                f"Goodbye, {old_user}. You have been signed out."
            )

        if cmd in ("quit", "exit()", "shutdown"):
            user = None

            return reply(
                "Session terminated. Goodbye!"
            )

        protected_commands = {
            "changepass", "deleteaccount", "profile",
            "users", "setbio", "addnote", "notes",
            "sendmsg", "inbox",
        }

        if cmd in protected_commands and not user:
            return reply(
                "You must sign in first to use this command."
            )

        if cmd == "changepass":
            return reply(
                "", "changepass_old",
                "Current password:", True
            )

        if cmd == "deleteaccount":
            return reply(
                "", "del_pass",
                "Confirm password to delete account:", True
            )

        if cmd == "profile":
            account = users[user]

            unread = sum(
                1 for message in account["inbox"]
                if not message.get("read", False)
            )

            lines = [
                "--- User Profile ---",
                f"Username:   {user}",
                f"Bio:        {account['bio']}",
                f"Notes:      {len(account['notes'])} saved",
                f"Messages:   {len(account['inbox'])} total ({unread} unread)",
                f"Joined:     {account['created_at']}",
                f"Last Login: {account['last_login']}",
            ]

            return reply("\n".join(lines))

        if cmd == "users":
            lines = ["--- Registered Users ---"]

            for username, account in users.items():
                tag = " (you)" if username == user else ""

                lines.append(
                    f"- {username}{tag}: {account['bio']}"
                )

            return reply("\n".join(lines))

        if cmd == "setbio":
            return reply(
                "", "setbio_text", "Enter new bio:"
            )

        if cmd == "addnote":
            return reply(
                "", "addnote_text", "Write your note:"
            )

        if cmd == "notes":
            notes = users[user]["notes"]

            if not notes:
                return reply(
                    "You have no saved notes yet."
                )

            lines = ["--- Your Notes ---"]

            for index, note in enumerate(notes, start=1):
                lines.append(
                    f"{index}. [{note['created_at']}] {note['text']}"
                )

            return reply("\n".join(lines))

        if cmd == "sendmsg":
            return reply(
                "", "sendmsg_to",
                "Send to (username):"
            )

        if cmd == "inbox":
            inbox = users[user]["inbox"]

            if not inbox:
                return reply(
                    "Your inbox is empty."
                )

            lines = ["--- Your Inbox ---"]

            for index, message in enumerate(inbox, start=1):
                status = (
                    "NEW" if not message.get("read", False)
                    else "READ"
                )

                lines.append(
                    f"{index}. [{status}] From {message['from']} "
                    f"({message['sent_at']}): {message['text']}"
                )

                message["read"] = True

            save_users(users)

            return reply("\n".join(lines))

        return reply(
            'Unknown command. Type "help" for a list of commands.'
        )

    except (StorageError, requests.RequestException) as exc:
        app.logger.exception(
            "OathRune API storage/request failure"
        )

        return jsonify({
            "error": str(exc)
        }), 503

    except Exception:
        app.logger.exception(
            "Unexpected OathRune API error"
        )

        return jsonify({
            "error": "The server encountered an unexpected error."
        }), 500
