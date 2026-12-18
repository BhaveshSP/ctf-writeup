import csv
from quorum import gmul, ginv, unseal

# Load shares for Meera (x=2) and Kabir (x=5)
meera = []
with open("shares_meera.csv") as f:
    for row in csv.DictReader(f):
        meera.append(bytes.fromhex(row["share"]))

kabir = []
with open("shares_kabir.csv") as f:
    for row in csv.DictReader(f):
        kabir.append(bytes.fromhex(row["share"]))

assert len(meera) == len(kabir)
print(f"[+] Loaded {len(meera)} hourly share pairs.")

# Precompute inverse determinants for solving:
# y2 ^ k = 2*c1 ^ 4*c2
# y5 ^ k = 5*c1 ^ (5^2)*c2
x1, x2 = 2, 5
x1_sq = gmul(x1, x1)
x2_sq = gmul(x2, x2)
det = gmul(x1, x2_sq) ^ gmul(x2, x1_sq)
inv_det = ginv(det)

recovered_key = bytearray(32)

for byte_idx in range(32):
    valid_candidates = []
    for k in range(256):
        possible = True
        for h in range(len(meera)):
            rhs1 = meera[h][byte_idx] ^ k
            rhs2 = kabir[h][byte_idx] ^ k
            
            # Cramer's rule over GF(2^8)
            c1 = gmul(gmul(rhs1, x2_sq) ^ gmul(rhs2, x1_sq), inv_det)
            c2 = gmul(gmul(x1, rhs2) ^ gmul(x2, rhs1), inv_det)
            
            # Neither coefficient can ever be 0!
            if c1 == 0 or c2 == 0:
                possible = False
                break
        if possible:
            valid_candidates.append(k)
    
    print(f"Byte {byte_idx:02d}: candidates = {valid_candidates}")
    assert len(valid_candidates) == 1, f"Ambiguous byte {byte_idx}: {valid_candidates}"
    recovered_key[byte_idx] = valid_candidates[0]

print(f"\n[+] Recovered 32-byte key: {recovered_key.hex()}")

with open("vault.enc", "rb") as f:
    plaintext = unseal(f.read(), bytes(recovered_key))

print("\n[+] Vault contents:\n")
print(plaintext.decode())

