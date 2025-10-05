from flask import Flask, render_template, request, redirect, url_for, session, send_file, jsonify
from flask_bcrypt import Bcrypt
import os
import json
from io import BytesIO
from datetime import datetime
from Crypto.Cipher import AES
import base64
import hashlib
from monitoring_utils import log_activity  

app = Flask(__name__)
app.secret_key = "sup3rs3cr3tk3y"
bcrypt = Bcrypt(app)

UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
MAPPING_FILE = 'mapping.json'

users = {}  # Temporary user storage

# ----------------- Authentication Routes -----------------

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if username in users and bcrypt.check_password_hash(users[username], password):
            session["user"] = username
            return redirect(url_for("dashboard"))
        else:
            return render_template("login.html", error="Invalid Username or Password")

    return render_template("login.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if username in users:
            return render_template("register.html", error="Username already exists")

        users[username] = bcrypt.generate_password_hash(password).decode("utf-8")
        return redirect(url_for("login"))

    return render_template("register.html")

@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("login"))

# ----------------- VaultX4 Routes -----------------

def load_mapping():
    if not os.path.exists(MAPPING_FILE):
        with open(MAPPING_FILE, 'w') as f:
            json.dump({}, f)
    with open(MAPPING_FILE, 'r') as f:
        return json.load(f)

def save_mapping(mapping):
    with open(MAPPING_FILE, 'w') as f:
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
    if "user" in session:
        return render_template("dashboard.html", username=session["user"])
    return redirect(url_for("login"))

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

    if not file or not password:
        return "File or Password Missing", 400

    original_filename = file.filename
    file_content = file.read()
    encrypted_content = encrypt_file(file_content, password)

    encrypted_filename = original_filename + '.vaultx'
    file_path = os.path.join(UPLOAD_FOLDER, encrypted_filename)

    with open(file_path, 'wb') as f:
        f.write(encrypted_content)

    mapping = load_mapping()
    mapping[original_filename] = encrypted_filename
    save_mapping(mapping)

    log_activity("upload", original_filename, request.remote_addr)
    return jsonify({"status": "success", "filename": original_filename, "size": f"{len(file_content)/1024:.2f} KB"})

@app.route('/download-file', methods=['POST'])
def download_file():
    if "user" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    filename = request.form['filename']
    password = request.form['password']

    mapping = load_mapping()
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

    files = []
    for filename in os.listdir('uploads'):
        if filename.endswith('.vaultx'):
            original_filename = filename.replace('.vaultx', '')
            files.append(original_filename)
    return jsonify(files)

if __name__ == "__main__":
    app.run(debug=True)
