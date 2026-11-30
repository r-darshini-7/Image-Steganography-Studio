import io
import os
import random
import string
from flask import Flask, render_template, request, send_file, jsonify
from PIL import Image, UnidentifiedImageError
import stego_engine

app = Flask(__name__)

# Folder to temporarily hold lossless stego images for cross-device fetching
VAULT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stego_vault")
os.makedirs(VAULT_DIR, exist_ok=True)


def _generate_code(length=6) -> str:
    return "".join(random.choices(string.digits, k=length))


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/encode", methods=["POST"])
def encode():
    if "image" not in request.files:
        return jsonify({"error": "No cover image uploaded."}), 400

    image_file = request.files["image"]
    secret_message = request.form.get("message", "").strip()
    password = request.form.get("password", "").strip()

    if not image_file or image_file.filename == "":
        return jsonify({"error": "Please select a valid image file."}), 400
    if not secret_message:
        return jsonify({"error": "Secret message cannot be empty."}), 400

    try:
        image_bytes = image_file.read()
        if not image_bytes:
            return jsonify({"error": "The uploaded image is empty."}), 400

        try:
            cover_img = Image.open(io.BytesIO(image_bytes))
            cover_img.load()
        except UnidentifiedImageError:
            return jsonify({"error": "The selected file is not a valid PNG or JPG image."}), 400

        cover_img = cover_img.convert("RGB")
        encoded_img = stego_engine.encode_message(
            cover_img,
            secret_message,
            password=password if password else None,
        )

        # Save lossless PNG to server vault with a 6-digit code
        code = _generate_code()
        vault_path = os.path.join(VAULT_DIR, f"{code}.png")
        encoded_img.save(vault_path, format="PNG")

        download_bytes = io.BytesIO()
        encoded_img.save(download_bytes, format="PNG")
        download_bytes.seek(0)
        response = send_file(
            download_bytes,
            mimetype="image/png",
            as_attachment=True,
            download_name="OUTPUT.png",
        )
        response.headers["X-Transfer-Code"] = code
        response.headers["Cache-Control"] = "no-store"
        return response
    except Exception as e:
        return jsonify({"error": str(e)}), 400


@app.route("/image/<code>")
def get_vault_image(code):
    if not code.isdigit() or len(code) != 6:
        return jsonify({"error": "Invalid transfer code."}), 400

    vault_path = os.path.join(VAULT_DIR, f"{code}.png")
    if not os.path.exists(vault_path):
        return jsonify({"error": "Image not found for this code."}), 404

    as_download = request.args.get("download") == "1"
    return send_file(
        vault_path,
        mimetype="image/png",
        as_attachment=as_download,
        download_name=f"STEGO_{code}.png",
    )


@app.route("/decode", methods=["POST"])
def decode():
    password = request.form.get("password", "").strip()
    transfer_code = request.form.get("code", "").strip()

    try:
        # Option A: Load directly using 6-digit Transfer Code from the other device
        if transfer_code:
            if not transfer_code.isdigit() or len(transfer_code) != 6:
                return jsonify({"error": "Enter a valid 6-digit Transfer Code."}), 400
            vault_path = os.path.join(VAULT_DIR, f"{transfer_code}.png")
            if not os.path.exists(vault_path):
                return jsonify({"error": "No encrypted image found for this code."}), 404
            stego_img = Image.open(vault_path).convert("RGB")

        # Option B: Load from uploaded PNG file
        elif "image" in request.files and request.files["image"].filename != "":
            image_bytes = request.files["image"].read()
            if not image_bytes:
                return jsonify({"error": "The uploaded image is empty."}), 400
            stego_img = Image.open(io.BytesIO(image_bytes)).convert("RGB")

        else:
            return jsonify({"error": "Upload a PNG image OR enter a 6-digit Transfer Code."}), 400

        extracted_message = stego_engine.decode_message(
            stego_img,
            password=password if password else None,
        )
        return jsonify({"message": extracted_message})
    except Exception as e:
        return jsonify({"error": str(e)}), 400


if __name__ == "__main__":
    # Accessible from your device (127.0.0.1:5000) AND any other device on the network
    app.run(host="0.0.0.0", port=5000, debug=True)