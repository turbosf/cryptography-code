import socket
from Crypto.Cipher import DES
from Crypto.Util.Padding import unpad

# Static hardcoded 64-bit (8-byte) key
KEY = b'LegacyBk'
HOST = '127.0.0.1'
PORT = 65432

def start_server():
    cipher = DES.new(KEY, DES.MODE_ECB)
    
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server_socket.bind((HOST, PORT))
        server_socket.listen(1)
        print(f"[*] Mainframe Server listening on {HOST}:{PORT}...")
        
        conn, addr = server_socket.accept()
        with conn:
            print(f"[+] Connected by {addr} (Waiting for valid transaction...)")
            
            while True:
                ciphertext = conn.recv(1024)
                if not ciphertext:
                    print("[-] Client disconnected.")
                    break
                
                print("\n--- DECRYPTION PROCESS ---")
                print(f"[1] Shared 64-bit Key   : {KEY.decode()} (Hex: {KEY.hex()})")
                print(f"[2] Received Ciphertext : {ciphertext.hex()} ({len(ciphertext)} bytes)")
                
                # Show block-by-block ECB decryption (8 bytes per block)
                print("[3] ECB Block-by-Block Decryption:")
                for i in range(0, len(ciphertext), 8):
                    ct_block = ciphertext[i:i+8]
                    pt_block = cipher.decrypt(ct_block)
                    print(f"    Block {i//8 + 1}: {ct_block.hex()} -> DES Decrypt -> {pt_block.hex()} ({pt_block})")
                
                # Full decrypt and unpad
                decrypted_padded = cipher.decrypt(ciphertext)
                pad_len = decrypted_padded[-1]
                print(f"[4] Padded Plaintext    : {decrypted_padded} (PKCS#7 Padding: {pad_len} bytes)")
                
                plaintext = unpad(decrypted_padded, DES.block_size).decode('utf-8')
                print(f"[5] Final Transaction   : {plaintext}")
                print("--------------------------\n")

if __name__ == '__main__':
    start_server()