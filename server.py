import socket, json, struct, warnings
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)

HOST, PORT = '127.0.0.1', 65432
AAD = b"LEGACY_BANK_TX"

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

def start_server():
    # Load Server PKI, Client Truststore, and DH Parameters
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

            # --- 1. SIGNED EPHEMERAL DH HANDSHAKE ---
            dh_priv = dh_params.generate_private_key()
            dh_pub_bytes = dh_priv.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

            dh_sig = server_key.sign(
                dh_pub_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
            send_json(conn, {
                "server_cert": server_cert_bytes.hex(),
                "dh_pub": dh_pub_bytes.hex(),
                "signature": dh_sig.hex()
            })

            client_hello = recv_json(conn)
            client_dh_pub = serialization.load_pem_public_key(bytes.fromhex(client_hello["dh_pub"]))
            shared_secret = dh_priv.exchange(client_dh_pub)
            session_key = HKDF(hashes.SHA256(), 32, None, b"legacy-bank-session").derive(shared_secret)
            aesgcm = AESGCM(session_key)
            print(f"[+] DHE Handshake complete. AES-256 Session Key: {session_key.hex()[:16]}...\n")

            # --- 2. RECEIVE & VERIFY TRANSACTIONS ---
            while True:
                msg = recv_json(conn)
                if not msg:
                    print("[-] Client disconnected.")
                    break

                try:
                    nonce = bytes.fromhex(msg["nonce"])
                    ciphertext = bytes.fromhex(msg["ciphertext"])
                    decrypted = aesgcm.decrypt(nonce, ciphertext, AAD)
                    payload = json.loads(decrypted.decode('utf-8'))

                    tx_str = payload["transaction"]
                    tx_sig = bytes.fromhex(payload["signature"])

                    # Verify Client Signatory Identity from Truststore
                    client_pub_key.verify(
                        tx_sig,
                        tx_str.encode('utf-8'),
                        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                        hashes.SHA256()
                    )
                    print(f"[+] AES-GCM Decrypted & Signatory Verified: {tx_str}")
                except Exception as e:
                    print(f"[!] REJECTED (Tampered or Invalid Signature): {e}")

if __name__ == '__main__':
    start_server()