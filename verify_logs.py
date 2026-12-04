import json, hashlib
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

LOG_FILE = "transactions.log"

def verify_log():
    server_cert = x509.load_pem_x509_certificate(open("server_cert.pem", "rb").read())
    server_pub = server_cert.public_key()

    with open(LOG_FILE, "r") as f:
        lines = [line.strip() for line in f if line.strip()]

    expected_prev_hash = "0" * 64
    tampered_count = 0

    for line in lines:
        entry = json.loads(line)
        entry_failed = False

        # 1. Check Hash Chain Link
        if entry["prev_hash"] != expected_prev_hash:
            print(f"[!] Broken hash chain at Entry #{entry['index']}!")
            print(f"    Expected prev_hash: {expected_prev_hash[:24]}...")
            print(f"    Found prev_hash:    {entry['prev_hash'][:24]}...")
            entry_failed = True

        # 2. Recalculate SHA-256 Hash of Entry
        raw_record = f"{entry['index']}|{entry['timestamp']}|{entry['transaction']}|{entry['prev_hash']}"
        recomputed_hash = hashlib.sha256(raw_record.encode('utf-8')).hexdigest()
        if recomputed_hash != entry["hash"]:
            print(f"[!] Tampering detected at Entry #{entry['index']}!")
            print(f"    Modified data:   {entry['transaction']}")
            print(f"    Expected hash:   {entry['hash'][:24]}...")
            print(f"    Recomputed hash: {recomputed_hash[:24]}...")
            entry_failed = True

        # 3. Verify Server RSA-PSS Signature
        try:
            server_pub.verify(
                bytes.fromhex(entry["signature"]),
                entry["hash"].encode('utf-8'),
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
        except Exception:
            print(f"[!] Invalid server signature at Entry #{entry['index']}!")
            entry_failed = True

        if entry_failed:
            tampered_count += 1

        expected_prev_hash = entry["hash"]

    if tampered_count == 0:
        print(f"[+] LOG INTEGRITY VERIFIED: All {len(lines)} entries are intact and authentic.")
    else:
        print(f"\n[!] AUDIT FAILED: {tampered_count} tampered or invalid entr{'y' if tampered_count == 1 else 'ies'} detected out of {len(lines)}.")

if __name__ == "__main__":
    verify_log()