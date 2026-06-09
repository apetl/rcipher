# rcipher - Completion Plan

## Issues Found

### 1. Dependency Version Mismatch (Compilation Failure)
- `rand = "0.9.0"` uses `rand_core 0.9`, but `chacha20poly1305 0.10.1` / `aead 0.5.2` / `argon2 0.5.3` depend on `rand_core 0.6`
- This causes trait mismatch: `OsRng` from rand 0.9 doesn't implement `rand_core_0_6::CryptoRng + RngCore`
- In rand 0.9, `OsRng::fill_bytes` also changed (now uses `TryRngCore` trait)
- **Fix**: Downgrade to `rand = "0.8"` which uses `rand_core 0.6` (compatible with the crypto ecosystem)

### 2. Metadata Reed-Solomon Encoding Bug
- Current code uses `RS(8, 8)` with 1-byte shards = 16 total bytes
- 8 data shards can only hold 8 bytes, but metadata is 11 bytes
- Bytes 8-10 get overwritten by parity shards during encoding → data loss
- **Fix**: Change to `RS(11, 5)` — 11 data + 5 parity = 16 total shards of 1 byte each, preserving all 11 metadata bytes with 5 parity bytes for protection

### 3. Decrypt Function is a Stub
- `decrypt()` at line 282 just prints "Decryption implementation would go here..."
- Need full implementation mirroring the encrypt flow in reverse

### 4. Error Correction Strategy
- `reed-solomon-erasure` provides erasure coding (known missing shards), not automatic error correction
- To detect corrupted shards without per-shard checksums, use brute-force reconstruction:
  - Try `verify()` first — if passes, data is intact
  - If verification fails, systematically try reconstructing with 1, 2, ... up to `parity_shards` missing shards
  - For each reconstruction attempt, reassemble ciphertext and check BLAKE2b auth tag
  - Once auth tag matches, decrypt with XChaCha20Poly1305

## File Format (fixed)

| Offset | Size | Field |
|--------|------|-------|
| 0 | 5 | File signature (`RCPV3`) |
| 5 | 16 | RS-encoded metadata (RS(11,5), 1-byte shards) |
| 21 | 16 | Salt |
| 37 | 24 | Nonce |
| 61 | 64 | BLAKE2b-512 auth tag |
| 125 | 4 | Shard size (u32 LE) |
| 129 | N | Shards: (data_shards + parity_shards) * shard_size |

### Metadata layout (11 bytes, before RS encoding)
| Bytes | Field |
|-------|-------|
| 0-3 | Original file length (u32 LE) |
| 4 | Flags (bit 1: strong RS, bit 2: keyfile used) |
| 5 | RS data shards count |
| 6 | RS parity shards count |
| 7-10 | Key verification (first 4 bytes of encryption_key) |

## Implementation Steps

1. Change `Cargo.toml`: `rand = "0.8.5"`
2. Fix imports in `main.rs` for rand 0.8 API
3. Fix metadata RS: `ReedSolomon::new(11, 5)` with `chunks_exact_mut(1)`
4. Implement `decrypt()`:
   - Read and parse header
   - RS-decode metadata
   - Derive key from password+salt via Argon2id + optional keyfile
   - HKDF-expand to get encryption_key and auth_key
   - Verify key (check first 4 bytes of encryption_key)
   - Read all shards
   - Try RS recovery if corrupted
   - Reassemble ciphertext from data shards
   - Verify BLAKE2b auth tag
   - Decrypt with XChaCha20Poly1305
   - Trim to original length
   - Write output
5. Build and test end-to-end
