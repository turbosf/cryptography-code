import socket
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad

# Static hardcoded 64-bit (8-byte) key
KEY = b'LegacyBk'
HOST = '127.0.0.1'
PORT = 65432

def get_valid_account():
    while True:
        acc = input("Enter 8-digit Bank Account Number: ").strip()
        if acc.isdigit() and len(acc) == 8:
            return acc
        print("[!] Invalid Account Number: Must be exactly 8 numeric digits. Please try again.\n")

def get_valid_amount():
    while True:
        amt_str = input("Enter Amount ($10 - $25,000): ").strip().replace(',', '').replace('$', '')
        try:
            amount = float(amt_str)
            if 10 <= amount <= 25000:
                return amount
            print("[!] Invalid Amount: Must be between $10 and $25,000. Please try again.\n")
        except ValueError:
            print("[!] Invalid Input: Please enter a valid number. Please try again.\n")

def send_transaction():
    cipher = DES.new(KEY, DES.MODE_ECB)
    
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
        client_socket.connect((HOST, PORT))
        print(f"[+] Connected to Mainframe Server at {HOST}:{PORT}\n")
        
        while True:
            # 1. Validate inputs while keeping connection alive
            account_num = get_valid_account()
            amount = get_valid_amount()
            
            # 2. Construct transaction string
            transaction_msg = f"ACC:{account_num}|AMT:${amount:.2f}"
            raw_bytes = transaction_msg.encode('utf-8')
            
            # 3. Show Step-by-Step Encryption Process
            print("\n--- ENCRYPTION PROCESS (DES-ECB) ---")
            print(f"[1] 64-bit Key        : {KEY.decode()} (Hex: {KEY.hex()})")
            print(f"[2] Raw Plaintext     : '{transaction_msg}' ({len(raw_bytes)} bytes)")
            print(f"[3] Plaintext (Hex)   : {raw_bytes.hex()}")
            
            # Apply PKCS#7 Padding to reach a multiple of 8 bytes (64 bits)
            padded_data = pad(raw_bytes, DES.block_size)
            pad_bytes_added = len(padded_data) - len(raw_bytes)
            print(f"[4] PKCS#7 Padded     : {padded_data} ({len(padded_data)} bytes, added {pad_bytes_added} pad bytes of value 0x{pad_bytes_added:02x})")
            
            # Encrypt each 64-bit (8-byte) block independently in ECB mode
            print("[5] 64-Bit Block-by-Block ECB Encryption:")
            ciphertext = b""
            for i in range(0, len(padded_data), 8):
                pt_block = padded_data[i:i+8]
                ct_block = cipher.encrypt(pt_block)
                ciphertext += ct_block
                print(f"    Block {i//8 + 1}: {pt_block} (Hex: {pt_block.hex()}) -> DES Encrypt -> {ct_block.hex()}")
                
            print(f"[6] Final Ciphertext  : {ciphertext.hex()}")
            print("------------------------------------\n")
            
            # 4. Send encrypted transaction
            client_socket.sendall(ciphertext)
            print("[+] Encrypted transaction sent to Mainframe.\n")
            
            # Ask if user wants to send another transaction or exit
            cont = input("Send another transaction? (y/n): ").strip().lower()
            if cont != 'y':
                print("[*] Closing connection.")
                break

if __name__ == '__main__':
    send_transaction()