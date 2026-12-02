import socket, json, struct, os, warnings
from cryptography import x509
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

def get_valid_account():
    while True:
        acc = input("Enter 8-digit Bank Account Number: ").strip()
        if acc.isdigit() and len(acc) == 8:
            return acc
        print("[!] Invalid Account Number: Must be exactly 8 numeric digits.\n")

def get_valid_amount():
    while True:
        amt_str = input("Enter Amount ($10 - $25,000): ").strip().replace(',', '').replace('$', '')
        try:
            amount = float(amt_str)
            if 10 <= amount <= 25000:
                return amount
            print("[!] Invalid Amount: Must be between $10 and $25,000.\n")
        except ValueError:
            print("[!] Invalid Input: Enter a valid number.\n")

def send_transaction():
    # Load Pre-trusted CA Cert, Client Signing Key, and DH Parameters
    ca_cert = x509.load_pem_x509_certificate(open("ca_cert.pem", "rb").read())
    client_key = serialization.load_pem_private_key(open("client_key.pem", "rb").read(), None)
    dh_params = serialization.load_pem_parameters(open("dh_params.pem", "rb").read())

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, PORT))
        print(f"[+] Connected to Mainframe at {HOST}:{PORT}")

        # --- 1. VERIFY SERVER & COMPLETE SIGNED DHE HANDSHAKE ---
        server_hello = recv_json(s)
        server_cert = x509.load_pem_x509_certificate(bytes.fromhex(server_hello["server_cert"]))
        server_dh_bytes = bytes.fromhex(server_hello["dh_pub"])
        server_dh_sig = bytes.fromhex(server_hello["signature"])

        # Step A: Verify Server Certificate using Pre-trusted CA Root Cert
        ca_cert.public_key().verify(
            server_cert.signature,
            server_cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            server_cert.signature_hash_algorithm
        )
        print("[+] Server Certificate verified by CA Root.")

        # Step B: Verify Server's RSA Signature on its Ephemeral DH Key
        server_cert.public_key().verify(
            server_dh_sig,
            server_dh_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        print("[+] Server DH Public Key signature verified (MITM prevented).")

        # Step C: Generate Ephemeral DH Key & Derive AES-256 Session Key
        dh_priv = dh_params.generate_private_key()
        dh_pub_bytes = dh_priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        send_json(s, {"dh_pub": dh_pub_bytes.hex()})

        server_dh_pub = serialization.load_pem_public_key(server_dh_bytes)
        shared_secret = dh_priv.exchange(server_dh_pub)
        session_key = HKDF(hashes.SHA256(), 32, None, b"legacy-bank-session").derive(shared_secret)
        aesgcm = AESGCM(session_key)
        print(f"[+] AES-256 Session Key derived: {session_key.hex()[:16]}...\n")

        # --- 2. SIGN & ENCRYPT TRANSACTIONS ---
        while True:
            account_num = get_valid_account()
            amount = get_valid_amount()
            tx_msg = f"ACC:{account_num}|AMT:${amount:.2f}"

            # Sign transaction payload with Client RSA Private Key
            tx_sig = client_key.sign(
                tx_msg.encode('utf-8'),
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
            payload = json.dumps({"transaction": tx_msg, "signature": tx_sig.hex()}).encode('utf-8')

            # Encrypt with AES-256-GCM (fresh 96-bit nonce per message)
            nonce = os.urandom(12)
            ciphertext = aesgcm.encrypt(nonce, payload, AAD)

            send_json(s, {"nonce": nonce.hex(), "ciphertext": ciphertext.hex()})
            print(f"[+] Signed & encrypted transaction sent (Nonce: {nonce.hex()}).\n")

            if input("Send another transaction? (y/n): ").strip().lower() != 'y':
                break

if __name__ == '__main__':
    send_transaction()