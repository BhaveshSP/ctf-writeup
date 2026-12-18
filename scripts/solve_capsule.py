import hashlib
from datetime import datetime, timezone, timedelta
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

with open("capsule.bin", "rb") as f:
    blob = f.read()

iv, ct = blob[:16], blob[16:]

# 28 Nov 2026, 11:47 PM IST (UTC+5:30)
ist = timezone(timedelta(hours=5, minutes=30))
center_dt = datetime(2026, 11, 28, 23, 47, 0, tzinfo=ist)
center_ms = int(center_dt.timestamp() * 1000)

# Search +/- 5 minutes around 11:47 PM IST (600,000 ms total)
start_ms = center_ms - 5 * 60 * 1000
end_ms = center_ms + 6 * 60 * 1000

print(f"[*] Searching {end_ms - start_ms} millisecond timestamps...")

for moment in range(start_ms, end_ms):
    key = hashlib.sha256(str(moment).encode()).digest()[:16]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    pt = decryptor.update(ct) + decryptor.finalize()
    
    # Fast check for valid PKCS#7 padding and printable/flag content
    pad_len = pt[-1]
    if 1 <= pad_len <= 16 and pt.endswith(bytes([pad_len]) * pad_len):
        unpadded = pt[:-pad_len]
        if b"Shaastra{" in unpadded or all(32 <= b < 127 or b in (10, 13, 9) for b in unpadded):
            print(f"\n[+] FOUND! moment = {moment} ms")
            print(unpadded.decode(errors="replace"))
            break
else:
    print("[-] Not found in +/- 5 min window. Try widening the range or checking UTC.")

