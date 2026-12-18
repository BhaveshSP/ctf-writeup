from ctaes import encrypt_block, decrypt_block, expand_key

def bytes_to_bits(b):
    return [(b[i // 8] >> (i % 8)) & 1 for i in range(128)]

def bits_to_bytes(bits):
    out = bytearray(16)
    for i in range(128):
        if bits[i]:
            out[i // 8] |= (1 << (i % 8))
    return bytes(out)

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

# 1. Read known plaintext and ciphertext
with open("memo.txt", "rb") as f:
    memo_pt = f.read()
with open("memo.txt.enc", "rb") as f:
    memo_ct = f.read()
with open("vault.txt.enc", "rb") as f:
    vault_ct = f.read()

# 2. Compute the key-dependent constant offset C_K = E_K(0)
# Since E_K(P) ^ E_0(P) = E_K(0) ^ E_0(0), we have:
# E_K(0) = E_K(P0) ^ E_0(P0) ^ E_0(0)
rk_zero = expand_key(b"\x00" * 16)
zero_block = b"\x00" * 16
e0_zero = encrypt_block(zero_block, rk_zero)

p0 = memo_pt[:16]
c0 = memo_ct[:16]
c_k = xor_bytes(xor_bytes(c0, encrypt_block(p0, rk_zero)), e0_zero)

# 3. Build the 128x128 linear matrix M over GF(2): M * e_i = E_0(e_i) ^ E_0(0)
M = [[0] * 128 for _ in range(128)]
for col in range(128):
    unit = [0] * 128
    unit[col] = 1
    out_bits = bytes_to_bits(xor_bytes(encrypt_block(bits_to_bytes(unit), rk_zero), e0_zero))
    for row in range(128):
        M[row][col] = out_bits[row]

# 4. Solve M * P = (C ^ C_K) over GF(2) using Gaussian elimination
def solve_linear_system(M, target_bytes):
    y = bytes_to_bits(target_bytes)
    aug = [row[:] + [y[i]] for i, row in enumerate(M)]
    
    # Forward elimination
    for col in range(128):
        pivot = next(r for r in range(col, 128) if aug[r][col] == 1)
        aug[col], aug[pivot] = aug[pivot], aug[col]
        for r in range(128):
            if r != col and aug[r][col] == 1:
                for c in range(col, 129):
                    aug[r][c] ^= aug[col][c]
                    
    sol_bits = [aug[i][128] for i in range(128)]
    return bits_to_bytes(sol_bits)

# 5. Verify on memo.txt and decrypt vault.txt.enc
decrypted_memo = b"".join(
    solve_linear_system(M, xor_bytes(memo_ct[i:i+16], c_k))
    for i in range(0, len(memo_ct), 16)
)
decrypted_memo = decrypted_memo[:-decrypted_memo[-1]]
assert decrypted_memo == memo_pt, "Verification failed!"
print("[+] Verified decryption on memo.txt!")

decrypted_vault = b"".join(
    solve_linear_system(M, xor_bytes(vault_ct[i:i+16], c_k))
    for i in range(0, len(vault_ct), 16)
)
decrypted_vault = decrypted_vault[:-decrypted_vault[-1]]
print("\n[+] Decrypted vault.txt:\n")
print(decrypted_vault.decode(errors="replace"))
