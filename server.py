import socket, json, struct, os, time, hashlib, warnings
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)

HOST, PORT = '127.0.0.1', 65432
AAD = b"LEGACY_BANK_TX"
LOG_FILE = "transactions.log"

def send_json(sock, data):
    raw = json.dumps(data).encode('utf-8')
    sock.sendall(struct.pack('!I', len(raw)) + raw)

def recv_json(sock):
    header = sock.recv(4)
    if not header:
        return None
    length = struct.unpack('!I', header)[0]
    buf = b""
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            return None
        buf += chunk
    return json.loads(buf.decode('utf-8'))

def log_transaction(tx_str, server_key):
    index = 1
    prev_hash = "0" * 64
    if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > 0:
        with open(LOG_FILE, "r") as f:
            last_entry = json.loads(f.readlines()[-1])
            index = last_entry["index"] + 1
            prev_hash = last_entry["hash"]

    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    raw_record = f"{index}|{timestamp}|{tx_str}|{prev_hash}"
    entry_hash = hashlib.sha256(raw_record.encode('utf-8')).hexdigest()

    entry_sig = server_key.sign(
        entry_hash.encode('utf-8'),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    ).hex()

    entry = {
        "index": index,
        "timestamp": timestamp,
        "transaction": tx_str,
        "prev_hash": prev_hash,
        "hash": entry_hash,
        "signature": entry_sig
    }
    with open(LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")

def perform_dhe_handshake(conn, server_key, server_cert_bytes, dh_params, is_rekey=False):
    dh_priv = dh_params.generate_private_key()
    dh_pub_bytes = dh_priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    dh_sig = server_key.sign(
        dh_pub_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )

    payload = {
        "type": "rekey_handshake" if is_rekey else "handshake",
        "dh_pub": dh_pub_bytes.hex(),
        "signature": dh_sig.hex()
    }
    if not is_rekey:
        payload["server_cert"] = server_cert_bytes.hex()

    send_json(conn, payload)

    client_hello = recv_json(conn)
    if not client_hello:
        return None, None

    client_dh_pub = serialization.load_pem_public_key(bytes.fromhex(client_hello["dh_pub"]))
    shared_secret = dh_priv.exchange(client_dh_pub)
    session_key = HKDF(hashes.SHA256(), 32, None, b"legacy-bank-session").derive(shared_secret)
    return AESGCM(session_key), session_key

def start_server():
    server_key = serialization.load_pem_private_key(open("server_key.pem", "rb").read(), None)
    server_cert_bytes = open("server_cert.pem", "rb").read()
    client_pub_key = serialization.load_pem_public_key(open("truststore_client_pub.pem", "rb").read())
    dh_params = serialization.load_pem_parameters(open("dh_params.pem", "rb").read())

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen(1)
        print(f"[*] Mainframe listening on {HOST}:{PORT}...")

        conn, addr = s.accept()
        with conn:
            print(f"[+] Connected by {addr}")

            aesgcm, session_key = perform_dhe_handshake(conn, server_key, server_cert_bytes, dh_params)
            key_version = 1
            print(f"[+] DHE Handshake complete. AES-256 Session Key #{key_version}: {session_key.hex()[:16]}...\n")

            while True:
                msg = recv_json(conn)
                if not msg:
                    print("[-] Client disconnected.")
                    break

                if msg.get("type") == "rekey":
                    print("[!] Mid-session key rotation requested. Running fresh DHE handshake...")
                    aesgcm, session_key = perform_dhe_handshake(conn, server_key, server_cert_bytes, dh_params, is_rekey=True)
                    if not aesgcm:
                        break
                    key_version += 1
                    print(f"[+] Key Rotated! New AES-256 Session Key #{key_version}: {session_key.hex()[:16]}...\n")
                    continue

                try:
                    nonce = bytes.fromhex(msg["nonce"])
                    ciphertext = bytes.fromhex(msg["ciphertext"])
                    decrypted = aesgcm.decrypt(nonce, ciphertext, AAD)
                    payload = json.loads(decrypted.decode('utf-8'))

                    tx_str = payload["transaction"]
                    tx_sig = bytes.fromhex(payload["signature"])

                    client_pub_key.verify(
                        tx_sig,
                        tx_str.encode('utf-8'),
                        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                        hashes.SHA256()
                    )
                    log_transaction(tx_str, server_key)
                    print(f"[+] [Key #{key_version}] Verified & Logged (Hash-Chained + Signed): {tx_str}")
                except Exception as e:
                    print(f"[!] REJECTED (Tampered or Invalid Signature): {e}")

if __name__ == '__main__':
    start_server()