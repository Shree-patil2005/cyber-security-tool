from flask import Flask, render_template, request, redirect, url_for
from phishing_detector import detect_phishing
from crypto_tool import generate_key, encrypt_text, decrypt_text
from stego_tool import encode_image, decode_image
from werkzeug.utils import secure_filename
import sqlite3
import os

app = Flask(__name__)


DB_NAME = "scan_history.db"
UPLOAD_FOLDER = "static/uploads"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER


def get_db():
    return sqlite3.connect(DB_NAME)

def init_db():
    con = get_db()
    cur = con.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            status TEXT,
            score INTEGER
        )
    """)
    con.commit()
    con.close()

init_db()



@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    url = request.form["url"]
    status, score, reasons, report = detect_phishing(url)

    con = get_db()
    cur = con.cursor()
    cur.execute(
        "INSERT INTO history (url, status, score) VALUES (?, ?, ?)",
        (url, status, score)
    )
    con.commit()
    con.close()

    return render_template(
        "result.html",
        url=url,
        result=status,
        score=score,
        reasons=reasons,
        report=report
    )


@app.route("/history")
def history():
    con = get_db()
    cur = con.cursor()
    cur.execute("SELECT * FROM history ORDER BY id DESC")
    data = cur.fetchall()
    con.close()
    return render_template("history.html", data=data)

@app.route("/delete/<int:id>")
def delete(id):
    con = get_db()
    cur = con.cursor()
    cur.execute("DELETE FROM history WHERE id=?", (id,))
    con.commit()
    con.close()
    return redirect("/history")


@app.route("/encrypt", methods=["GET", "POST"])
def encrypt():
    encrypted = None
    key = None

    if request.method == "POST":
        message = request.form["message"]
        key = generate_key()
        encrypted = encrypt_text(message, key)

    return render_template("encrypt.html", encrypted=encrypted, key=key)


@app.route("/decrypt", methods=["GET", "POST"])
def decrypt():
    decrypted = None
    error = None

    if request.method == "POST":
        cipher = request.form["cipher"]
        key = request.form["key"]
        decrypted = decrypt_text(cipher, key)

        if decrypted is None:
            error = "Invalid key or encrypted text"

    return render_template("decrypt.html", decrypted=decrypted, error=error)


@app.route("/stego-encode", methods=["GET", "POST"])
def stego_encode():
    output = None

    if request.method == "POST":
        image = request.files["image"]
        text = request.form["text"]

        filename = secure_filename(image.filename)
        input_path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        image.save(input_path)

        output = encode_image(input_path, text)

    return render_template("stego_encode.html", output=output)


@app.route("/stego-decode", methods=["GET", "POST"])
def stego_decode():
    message = None

    if request.method == "POST":
        image = request.files["image"]
        filename = secure_filename(image.filename)
        path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        image.save(path)

        message = decode_image(path)

    return render_template("stego_decode.html", message=message)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
