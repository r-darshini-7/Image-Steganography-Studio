import os
import struct
import numpy as np
from PIL import Image
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC_PLAIN = b"STG0"
MAGIC_ENC = b"STG1"
PBKDF2_ITERATIONS = 100_000


def _derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit AES key
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def _build_payload(message: str, password: str | None = None) -> bytes:
    msg_bytes = message.encode("utf-8")

    if password:
        salt = os.urandom(16)
        nonce = os.urandom(12)
        key = _derive_key(password, salt)
        aesgcm = AESGCM(key)
        ciphertext = aesgcm.encrypt(nonce, msg_bytes, None)
        body = salt + nonce + ciphertext
        return MAGIC_ENC + struct.pack(">I", len(body)) + body
    else:
        return MAGIC_PLAIN + struct.pack(">I", len(msg_bytes)) + msg_bytes


def _parse_payload(raw_bytes: bytes, password: str | None = None) -> str:
    if len(raw_bytes) < 8:
        raise ValueError("Corrupted or invalid stego payload.")

    magic = raw_bytes[:4]
    payload_len = struct.unpack(">I", raw_bytes[4:8])[0]
    body = raw_bytes[8 : 8 + payload_len]

    if len(body) < payload_len:
        raise ValueError("Incomplete stego data extracted from image.")

    if magic == MAGIC_ENC:
        if not password:
            raise ValueError("This image is encrypted. Please enter the password.")
        if len(body) < 28:
            raise ValueError("Corrupted encrypted header.")

        salt = body[:16]
        nonce = body[16:28]
        ciphertext = body[28:]
        key = _derive_key(password, salt)
        aesgcm = AESGCM(key)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext, None)
            return plaintext.decode("utf-8")
        except Exception:
            raise ValueError("Decryption failed: wrong password or modified image pixels.")

    elif magic == MAGIC_PLAIN:
        return body.decode("utf-8")

    else:
        raise ValueError("No valid STG0/STG1 steganography header found in this image.")


def encode_message(cover_img: Image.Image, message: str, password: str | None = None) -> Image.Image:
    """Embeds a UTF-8 message (optionally AES-256-GCM encrypted) into RGB LSBs."""
    img = cover_img.convert("RGB")
    arr = np.array(img, dtype=np.uint8)
    flat = arr.flatten()

    payload = _build_payload(message, password)
    bits = np.unpackbits(np.frombuffer(payload, dtype=np.uint8))

    if len(bits) > len(flat):
        max_bytes = len(flat) // 8
        raise ValueError(
            f"Message too large for this image ({len(payload)} bytes needed, {max_bytes} bytes available)."
        )

    # Clear LSB and embed payload bits
    flat[: len(bits)] = (flat[: len(bits)] & 0xFE) | bits
    encoded_arr = flat.reshape(arr.shape)
    return Image.fromarray(encoded_arr, mode="RGB")


def decode_message(stego_img: Image.Image, password: str | None = None) -> str:
    """Extracts and decrypts the hidden message from RGB LSBs."""
    img = stego_img.convert("RGB")
    arr = np.array(img, dtype=np.uint8)
    flat = arr.flatten()

    # Read first 64 bits (8 bytes: 4-byte magic + 4-byte length)
    if len(flat) < 64:
        raise ValueError("Image is too small to contain hidden data.")

    header_bits = flat[:64] & 1
    header_bytes = np.packbits(header_bits).tobytes()
    magic = header_bytes[:4]

    if magic in (MAGIC_PLAIN, MAGIC_ENC):
        payload_len = struct.unpack(">I", header_bytes[4:8])[0]
        total_bytes = 8 + payload_len
        total_bits = total_bytes * 8

        if total_bits > len(flat):
            raise ValueError("Declared payload size exceeds image pixel capacity.")

        payload_bits = flat[:total_bits] & 1
        raw_bytes = np.packbits(payload_bits).tobytes()
        return _parse_payload(raw_bytes, password)

    # Fallback: legacy '#####' delimiter support
    all_bits = flat & 1
    all_bytes = np.packbits(all_bits).tobytes()
    marker = b"#####"
    idx = all_bytes.find(marker)
    if idx != -1:
        return all_bytes[:idx].decode("utf-8", errors="replace")

    raise ValueError("No hidden message found in this image.")