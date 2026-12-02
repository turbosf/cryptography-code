import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, dh

def save_pem(filename, data):
    with open(filename, "wb") as f:
        f.write(data)

now = datetime.datetime.now(datetime.timezone.utc)

# 1. Pre-trusted CA Root Key & Self-Signed Certificate
ca_key = rsa.generate_private_key(65537, 2048)
ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LegacyBank Root CA")])
ca_cert = (
    x509.CertificateBuilder()
    .subject_name(ca_name).issuer_name(ca_name)
    .public_key(ca_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + datetime.timedelta(days=365))
    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    .sign(ca_key, hashes.SHA256())
)
save_pem("ca_cert.pem", ca_cert.public_bytes(serialization.Encoding.PEM))

# 2. Server RSA Key & Certificate signed by CA
server_key = rsa.generate_private_key(65537, 2048)
server_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LegacyBank Mainframe")])
server_cert = (
    x509.CertificateBuilder()
    .subject_name(server_name).issuer_name(ca_name)
    .public_key(server_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + datetime.timedelta(days=365))
    .sign(ca_key, hashes.SHA256())
)
save_pem("server_key.pem", server_key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
save_pem("server_cert.pem", server_cert.public_bytes(serialization.Encoding.PEM))

# 3. Client Signatory RSA Key & Server Local Truststore
client_key = rsa.generate_private_key(65537, 2048)
save_pem("client_key.pem", client_key.private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
save_pem("truststore_client_pub.pem", client_key.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

# 4. Shared DH Parameters (2048-bit)
print("[*] Generating 2048-bit DH parameters (takes a few seconds)...")
dh_params = dh.generate_parameters(generator=2, key_size=2048)
save_pem("dh_params.pem", dh_params.parameter_bytes(
    serialization.Encoding.PEM, serialization.ParameterFormat.PKCS3))

print("[+] PKI and DH files created successfully.")