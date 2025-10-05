from flask import Flask, render_template, request, redirect, url_for, session, send_file, jsonify, flash, make_response
from flask_bcrypt import Bcrypt
import os
import json
from io import BytesIO
from datetime import datetime
from Crypto.Cipher import AES
import base64
import hashlib
from monitoring_utils import log_activity
import re

app = Flask(__name__)
app.secret_key = "sup3rs3cr3tk3y"
bcrypt = Bcrypt(app)

UPLOAD_FOLDER = 'uploads'
MAPPING_FOLDER = 'mappings'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(MAPPING_FOLDER, exist_ok=True)

USER_DATA_FILE = "backend/users.json"
os.makedirs("backend", exist_ok=True)

if not os.path.exists(USER_DATA_FILE):
    with open(USER_DATA_FILE, "w") as f:
        json.dump({}, f)

def load_users():
    with open(USER_DATA_FILE, "r") as f:
        return json.load(f)

def save_users(users):
    with open(USER_DATA_FILE, "w") as f:
        json.dump(users, f, indent=4)

@app.after_request
def add_no_cache(response):
    response.headers['Cache-Control'] = 'private, no-store, no-cache, must-revalidate, post-check=0, pre-check=0, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response

# ----------------- Authentication Routes -----------------

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip()
        mobile = request.form["mobile"].strip()
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        users = load_users()
        errors = {}

        if username in users:
            errors["username"] = "⚠ Username already exists!"
        if any(user["email"] == email for user in users.values()):
            errors["email"] = "⚠ Email already exists!"
        if not re.match(r"^[a-zA-Z0-9_]+$", username):
            errors["username"] = "⚠ Username must contain only letters, numbers, and underscores!"
        if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
            errors["email"] = "⚠ Invalid email address!"
        if not re.match(r"^\d{10}$", mobile):
            errors["mobile"] = "⚠ Mobile number must be 10 digits!"

        # Password validations
        if password != confirm_password:
            errors["password"] = "⚠ Passwords do not match!"
        elif len(password) < 8:
            errors["password"] = "⚠ Password must be at least 8 characters long!"
        elif not re.search(r"[A-Z]", password):
            errors["password"] = "⚠ Password must contain at least one uppercase letter!"
        elif not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
            errors["password"] = "⚠ Password must contain at least one special character!"
        elif not re.search(r"[0-9]", password):
            errors["password"] = "⚠ Password must contain at least one number!"

        if errors:
            return render_template("register.html", errors=errors, prev_data=request.form)

        hashed_pw = bcrypt.generate_password_hash(password).decode("utf-8")
        users[username] = {"email": email, "mobile": mobile, "password": hashed_pw}
        save_users(users)

        flash("✅ Registration successful! You can now login.", "success")
        return redirect(url_for("login"))

    return render_template("register.html", errors={}, prev_data={})

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        login_input = request.form["login_input"].strip()
        password = request.form["password"]
        users = load_users()

        user = None
        for stored_username, details in users.items():
            if stored_username == login_input or details["email"] == login_input or details["mobile"] == login_input:
                user = details
                username = stored_username
                break

        if user and bcrypt.check_password_hash(user["password"], password):
            session["user"] = username
            flash("✅ Login successful!", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("⚠ Invalid username, email, mobile, or password!", "danger")
    
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    flash("✅ You have been logged out.", "info")
    return redirect(url_for("login"))

# ----------------- VaultX4 Routes -----------------

def load_mapping(user):
    user_mapping_file = os.path.join(MAPPING_FOLDER, f"{user}.json")
    if not os.path.exists(user_mapping_file):
        with open(user_mapping_file, 'w') as f:
            json.dump({}, f)
    with open(user_mapping_file, 'r') as f:
        return json.load(f)

def save_mapping(user, mapping):
    user_mapping_file = os.path.join(MAPPING_FOLDER, f"{user}.json")
    with open(user_mapping_file, 'w') as f:
        json.dump(mapping, f, indent=4)

def derive_key(password):
    return hashlib.sha256(password.encode()).digest()

def encrypt_file(input_bytes, password):
    key = derive_key(password)
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(input_bytes)
    return cipher.nonce + tag + ciphertext

def decrypt_file(encrypted_bytes, password):
    key = derive_key(password)
    nonce = encrypted_bytes[:16]
    tag = encrypted_bytes[16:32]
    ciphertext = encrypted_bytes[32:]
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)

@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("dashboard.html", username=session["user"])

@app.route('/upload')
def upload_page():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template('upload.html')

@app.route('/download')
def download_page():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template('download.html')

@app.route('/upload', methods=['POST'])
def upload_file():
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    file = request.files['file']
    password = request.form['password']
    user = session["user"]

    if not file or not password:
        return "File or Password Missing", 400

    original_filename = file.filename
    file_content = file.read()
    encrypted_content = encrypt_file(file_content, password)

    encrypted_filename = f"{user}_{original_filename}.vaultx"
    file_path = os.path.join(UPLOAD_FOLDER, encrypted_filename)

    with open(file_path, 'wb') as f:
        f.write(encrypted_content)

    mapping = load_mapping(user)
    mapping[original_filename] = encrypted_filename
    save_mapping(user, mapping)

    log_activity("upload", original_filename, request.remote_addr)
    return jsonify({"status": "success", "filename": original_filename, "size": f"{len(file_content)/1024:.2f} KB"})

@app.route('/download-file', methods=['POST'])
def download_file():
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    filename = request.form['filename']
    password = request.form['password']
    user = session["user"]

    mapping = load_mapping(user)
    if filename not in mapping:
        return "File not found", 404

    encrypted_filename = mapping[filename]
    file_path = os.path.join(UPLOAD_FOLDER, encrypted_filename)

    if not os.path.exists(file_path):
        return "File not found", 404

    with open(file_path, 'rb') as f:
        encrypted_data = f.read()

    try:
        decrypted_data = decrypt_file(encrypted_data, password)
    except (ValueError, KeyError):
        return "Invalid Password or File Corrupt", 403

    log_activity("download", filename, request.remote_addr)

    return send_file(
        BytesIO(decrypted_data),
        as_attachment=True,
        download_name=filename,
        mimetype='application/octet-stream'
    )

@app.route('/get-uploaded-files')
def get_uploaded_files():
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    user = session["user"]
    mapping = load_mapping(user)

    files = list(mapping.keys())
    return jsonify(files)

if __name__ == "__main__":
    app.run(debug=True)
