from Crypto.Cipher import DES

KEY = b'LegacyBk'
cipher = DES.new(KEY, DES.MODE_ECB)

# Exactly 16 bytes: Two identical 8-byte plaintext blocks
plaintext = b'TRANSFERTRANSFER'
block1 = plaintext[0:8]
block2 = plaintext[8:16]

print(f"Shared Key: {KEY.decode()} (Hex: {KEY.hex()})\n")

# Encrypt Block 1
ct_block1 = cipher.encrypt(block1)
print(f"Block 1 Plaintext : {block1} (Hex: {block1.hex()})")
print(f"Block 1 Ciphertext: {ct_block1.hex()}\n")

# Encrypt Block 2
ct_block2 = cipher.encrypt(block2)
print(f"Block 2 Plaintext : {block2} (Hex: {block2.hex()})")
print(f"Block 2 Ciphertext: {ct_block2.hex()}\n")

# Demonstrate the vulnerability
print("Final Encrypted Payload:")
print(f"{ct_block1.hex()} {ct_block2.hex()}")

if ct_block1 == ct_block2:
    print("\n[!] VULNERABILITY: Identical plaintext blocks identical ciphertext blocks.")