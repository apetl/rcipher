use argon2::{self, Argon2, Params};
use blake2::{Blake2b512, Digest};
use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use reed_solomon_erasure::{galois_8, ReedSolomon};
use sha2::Sha256;
use std::env;
use std::fs;
use std::io::{Read, Write};

const FILE_SIGNATURE: &[u8] = b"RCPV3";
const MIN_FILE_SIZE: usize = 1024;
const SALT_SIZE: usize = 16;
const NONCE_SIZE: usize = 24;
const KEY_SIZE: usize = 32;
const TAG_SIZE: usize = 64;
const METADATA_RS_DATA: usize = 11;
const METADATA_RS_PARITY: usize = 5;
const METADATA_ENCODED_SIZE: usize = METADATA_RS_DATA + METADATA_RS_PARITY;

const RS_LIGHT: (usize, usize) = (10, 2);
const RS_STANDARD: (usize, usize) = (10, 5);
const RS_STRONG: (usize, usize) = (10, 10);

const FLAG_STRONG_RS: u8 = 0x02;
const FLAG_KEYFILE: u8 = 0x04;

struct EncryptionOptions {
    rs_level: (usize, usize),
    keyfile: Option<String>,
}

impl Default for EncryptionOptions {
    fn default() -> Self {
        Self {
            rs_level: RS_STANDARD,
            keyfile: None,
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!(
            "Usage: {} <E(encrypt)|D(decrypt)> <file> <password> [output_file] [options]",
            args[0]
        );
        eprintln!("Options:");
        eprintln!("  --rs=light|standard|strong  Set Reed-Solomon error correction level");
        eprintln!("  --keyfile=<path>            Use a keyfile in addition to password");
        std::process::exit(1);
    }

    let mode = &args[1];
    let file = &args[2];
    let passwd = &args[3];
    let output = if args.len() > 4 && !args[4].starts_with("--") {
        Some(&args[4])
    } else {
        None
    };

    let mut options = EncryptionOptions::default();
    for arg in args.iter().skip(if output.is_some() { 5 } else { 4 }) {
        if arg.starts_with("--rs=") {
            let level = &arg[5..];
            options.rs_level = match level {
                "light" => RS_LIGHT,
                "strong" => RS_STRONG,
                _ => RS_STANDARD,
            };
        } else if arg.starts_with("--keyfile=") {
            options.keyfile = Some(arg[10..].to_string());
        }
    }

    match mode.as_str() {
        "E" => encrypt(file, passwd, output.map(|x| x.as_str()), &options),
        "D" => decrypt(file, passwd, output.map(|x| x.as_str()), &options),
        _ => {
            eprintln!("Invalid mode. Use 'E(encrypt)' or 'D(decrypt)'.");
            std::process::exit(1);
        }
    }
}

fn derive_keys(
    passwd: &str,
    salt: &[u8; SALT_SIZE],
    keyfile: Option<&str>,
    flags: u8,
) -> ([u8; KEY_SIZE], [u8; KEY_SIZE]) {
    let mut key = [0u8; KEY_SIZE];
    let params = Params::new(65536, 3, 1, Some(KEY_SIZE)).expect("Failed to create Argon2 params");
    Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passwd.as_bytes(), salt, &mut key)
        .expect("Failed to derive key from password");

    if flags & FLAG_KEYFILE != 0 {
        if let Some(kf) = keyfile {
            let keyfile_data = match fs::read(kf) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("Error: failed to read keyfile '{}': {}", kf, e);
                    std::process::exit(1);
                }
            };
            let mut keyfile_hash = [0u8; KEY_SIZE];
            let mut hasher = Blake2b512::new();
            hasher.update(&keyfile_data);
            keyfile_hash.copy_from_slice(&hasher.finalize()[..KEY_SIZE]);
            for i in 0..KEY_SIZE {
                key[i] ^= keyfile_hash[i];
            }
        } else {
            eprintln!("Error: this file was encrypted with a keyfile, but --keyfile was not provided");
            eprintln!("Add --keyfile=<path> to the decrypt command");
            std::process::exit(1);
        }
    }

    let hkdf = Hkdf::<Sha256>::new(None, &key);
    let mut encryption_key = [0u8; KEY_SIZE];
    let mut auth_key = [0u8; KEY_SIZE];
    hkdf.expand(b"encryption", &mut encryption_key)
        .expect("HKDF encryption key expansion failed");
    hkdf.expand(b"authentication", &mut auth_key)
        .expect("HKDF auth key expansion failed");

    (encryption_key, auth_key)
}

fn compute_auth_tag(auth_key: &[u8; KEY_SIZE], ciphertext: &[u8]) -> [u8; TAG_SIZE] {
    let mut auth_tag = [0u8; TAG_SIZE];
    let mut hasher = Blake2b512::new();
    hasher.update(auth_key);
    hasher.update(ciphertext);
    auth_tag.copy_from_slice(&hasher.finalize());
    auth_tag
}

fn try_rs_repair(
    rs: &ReedSolomon<galois_8::Field>,
    shards: &mut Vec<Vec<u8>>,
    auth_key: &[u8; KEY_SIZE],
    expected_auth_tag: &[u8; TAG_SIZE],
    data_shards: usize,
    parity_shards: usize,
    ciphertext_len: usize,
) -> bool {
    let total_shards = data_shards + parity_shards;
    let shard_size = shards[0].len();

    // Quick check: if verify passes, data is intact
    let shard_ptrs: Vec<_> = shards.iter().map(|s| s.as_slice()).collect();
    if rs.verify(&shard_ptrs).unwrap_or(false) {
        return true;
    }

    let max_missing = parity_shards.min(5);
    for num_missing in 1..=max_missing {
        let mut indices: Vec<usize> = (0..num_missing).collect();
        loop {
            let mut present = vec![true; total_shards];
            for &i in &indices {
                present[i] = false;
            }

            let mut test_shards: Vec<Option<Vec<u8>>> = shards
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    if present[i] {
                        Some(s.clone())
                    } else {
                        None
                    }
                })
                .collect();

            if rs.reconstruct(&mut test_shards).is_ok() {
                let mut ciphertext = Vec::with_capacity(data_shards * shard_size);
                for i in 0..data_shards {
                    if let Some(ref shard) = test_shards[i] {
                        ciphertext.extend_from_slice(shard);
                    }
                }
                ciphertext.truncate(ciphertext_len);

                if compute_auth_tag(auth_key, &ciphertext) == *expected_auth_tag {
                    // Update original shards with reconstructed data
                    for (i, s) in test_shards.iter().enumerate() {
                        if let Some(ref shard) = s {
                            shards[i] = shard.clone();
                        }
                    }
                    return true;
                }
            }

            let mut i = num_missing;
            while i > 0 {
                i -= 1;
                if indices[i] < total_shards - num_missing + i {
                    indices[i] += 1;
                    for j in i + 1..num_missing {
                        indices[j] = indices[j - 1] + 1;
                    }
                    break;
                }
            }
            if i == 0 && indices[0] >= total_shards - num_missing {
                break;
            }
        }
    }

    false
}

fn is_valid_metadata(meta: &[u8], file_size: usize) -> bool {
    let original_len = u32::from_le_bytes([meta[0], meta[1], meta[2], meta[3]]) as usize;
    let data_shards = meta[5] as usize;
    let parity_shards = meta[6] as usize;
    if original_len == 0
        || original_len > 1_073_741_824
        || data_shards == 0
        || data_shards > 255
        || parity_shards == 0
        || parity_shards > 255
        || data_shards + parity_shards > 64
    {
        return false;
    }
    let padded_len = if original_len < MIN_FILE_SIZE {
        MIN_FILE_SIZE
    } else {
        original_len
    };
    let ciphertext_len = padded_len + 16;
    let shard_size = (ciphertext_len + data_shards - 1) / data_shards;
    let total_shards = data_shards + parity_shards;
    let header = 5 + METADATA_ENCODED_SIZE + SALT_SIZE + NONCE_SIZE + TAG_SIZE + 4;
    let expected_file_size = header + total_shards * shard_size;
    // Allow a small tolerance for edge cases, but be strict about sanity
    if expected_file_size > file_size + 1024 {
        return false;
    }
    true
}

fn repair_metadata(
    encoded: &mut Vec<u8>,
    encryption_keys: &[[u8; KEY_SIZE]],
    file_size: usize,
) -> Option<Vec<u8>> {
    let rs_meta =
        ReedSolomon::<galois_8::Field>::new(METADATA_RS_DATA, METADATA_RS_PARITY)
            .unwrap();

    let ptrs: Vec<&[u8]> = encoded.chunks_exact(1).collect();
    let verify_ok = rs_meta.verify(&ptrs).unwrap_or(false);

    // Try the raw metadata first if verify passes
    if verify_ok {
        let check = [encoded[7], encoded[8], encoded[9], encoded[10]];
        for ek in encryption_keys {
            if ek[0..4] == check && is_valid_metadata(encoded, file_size) {
                return Some(encoded.clone());
            }
        }
    }

    // Brute-force: try marking positions as missing and reconstruct
    for num_missing in 1..=METADATA_RS_PARITY {
        let mut indices: Vec<usize> = (0..num_missing).collect();
        loop {
            let mut present = vec![true; METADATA_ENCODED_SIZE];
            for &i in &indices {
                present[i] = false;
            }

            let mut items: Vec<([u8; 1], bool)> = encoded
                .iter()
                .enumerate()
                .map(|(i, &b)| ([b], present[i]))
                .collect();

            if rs_meta.reconstruct(&mut items).is_ok() {
                let recovered: Vec<u8> = items.iter().map(|(a, _)| a[0]).collect();
                let check = [recovered[7], recovered[8], recovered[9], recovered[10]];
                if is_valid_metadata(&recovered, file_size) {
                    for ek in encryption_keys {
                        if ek[0..4] == check {
                            encoded.copy_from_slice(&recovered);
                            return Some(recovered);
                        }
                    }
                }
            }

            let mut i = num_missing;
            while i > 0 {
                i -= 1;
                if indices[i] < METADATA_ENCODED_SIZE - num_missing + i {
                    indices[i] += 1;
                    for j in i + 1..num_missing {
                        indices[j] = indices[j - 1] + 1;
                    }
                    break;
                }
            }
            if i == 0 && indices[0] >= METADATA_ENCODED_SIZE - num_missing {
                break;
            }
        }
    }
    None
}

fn encrypt(file: &str, passwd: &str, output: Option<&str>, options: &EncryptionOptions) {
    let mut content = fs::read(file).expect("Failed to read file");
    let original_len = content.len();

    if original_len < MIN_FILE_SIZE {
        let padding_len = MIN_FILE_SIZE - original_len;
        let mut padding = vec![0u8; padding_len];
        OsRng.fill_bytes(&mut padding);
        content.extend(padding);
    }

    let mut salt = [0u8; SALT_SIZE];
    OsRng.fill_bytes(&mut salt);

    let flags = {
        let mut f = 0u8;
        if options.rs_level == RS_STRONG {
            f |= FLAG_STRONG_RS;
        }
        if options.keyfile.is_some() {
            f |= FLAG_KEYFILE;
        }
        f
    };

    let (encryption_key, auth_key) =
        derive_keys(passwd, &salt, options.keyfile.as_deref(), flags);

    let cipher =
        XChaCha20Poly1305::new_from_slice(&encryption_key).expect("Failed to create cipher");
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);

    let cipher_text = cipher
        .encrypt(&nonce, content.as_ref())
        .expect("Encryption failed");

    let auth_tag = compute_auth_tag(&auth_key, &cipher_text);

    let (data_shards, parity_shards) = options.rs_level;
    let rs = ReedSolomon::<galois_8::Field>::new(data_shards, parity_shards)
        .expect("Failed to create Reed-Solomon encoder");

    let shard_size = (cipher_text.len() + data_shards - 1) / data_shards;
    let padded_size = shard_size * data_shards;

    let mut padded_data = cipher_text.clone();
    padded_data.resize(padded_size, 0);

    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(data_shards + parity_shards);
    for i in 0..data_shards {
        let start = i * shard_size;
        let end = start + shard_size;
        shards.push(padded_data[start..end].to_vec());
    }
    for _ in 0..parity_shards {
        shards.push(vec![0; shard_size]);
    }

    let mut shard_ptrs: Vec<_> = shards.iter_mut().map(|s| s.as_mut_slice()).collect();
    rs.encode(&mut shard_ptrs)
        .expect("Failed to encode with Reed-Solomon");

    let metadata = [
        (original_len as u32).to_le_bytes()[0],
        (original_len as u32).to_le_bytes()[1],
        (original_len as u32).to_le_bytes()[2],
        (original_len as u32).to_le_bytes()[3],
        flags,
        data_shards as u8,
        parity_shards as u8,
        encryption_key[0],
        encryption_key[1],
        encryption_key[2],
        encryption_key[3],
    ];

    let rs_meta =
        ReedSolomon::<galois_8::Field>::new(METADATA_RS_DATA, METADATA_RS_PARITY)
            .expect("Failed to create RS encoder for metadata");
    let mut encoded_metadata = vec![0u8; METADATA_ENCODED_SIZE];
    encoded_metadata[..METADATA_RS_DATA].copy_from_slice(&metadata);
    let mut meta_ptrs: Vec<_> = encoded_metadata.chunks_exact_mut(1).collect();
    rs_meta
        .encode(&mut meta_ptrs)
        .expect("Failed to encode metadata");

    let default = format!("{}.rcp", file);
    let output_path = output.unwrap_or(&default);
    let output_path = if output_path.ends_with(".rcp") {
        output_path.to_string()
    } else {
        format!("{}.rcp", output_path)
    };

    let mut out_file = fs::File::create(&output_path).expect("Failed to create output file");

    out_file
        .write_all(FILE_SIGNATURE)
        .expect("Failed to write signature");
    out_file
        .write_all(&encoded_metadata)
        .expect("Failed to write metadata");
    out_file.write_all(&salt).expect("Failed to write salt");
    out_file
        .write_all(nonce.as_slice())
        .expect("Failed to write nonce");
    out_file
        .write_all(&auth_tag)
        .expect("Failed to write auth tag");

    let shard_size_bytes = (shard_size as u32).to_le_bytes();
    out_file
        .write_all(&shard_size_bytes)
        .expect("Failed to write shard size");

    for shard in &shards {
        out_file.write_all(shard).expect("Failed to write shard");
    }

    println!("File encrypted successfully: {}", output_path);
    println!(
        "Protection level: {}",
        match options.rs_level {
            RS_LIGHT => "Light",
            RS_STRONG => "Strong",
            _ => "Standard",
        }
    );
}

fn decrypt(file: &str, passwd: &str, output: Option<&str>, options: &EncryptionOptions) {
    let mut f = fs::File::open(file).expect("Failed to open file");
    let mut data = Vec::new();
    f.read_to_end(&mut data).expect("Failed to read file");

    let header_min = 5 + METADATA_ENCODED_SIZE + SALT_SIZE + NONCE_SIZE + TAG_SIZE + 4;
    if data.len() < header_min {
        eprintln!("Error: file is too small to be a valid rcipher file");
        std::process::exit(1);
    }

    if &data[..5] != FILE_SIGNATURE {
        eprintln!("Error: invalid file signature (expected RCPV3)");
        std::process::exit(1);
    }

    // Read raw metadata and salt (adjacent in the header)
    let raw_meta = &data[5..5 + METADATA_ENCODED_SIZE];
    let mut salt = [0u8; SALT_SIZE];
    salt.copy_from_slice(&data[5 + METADATA_ENCODED_SIZE..5 + METADATA_ENCODED_SIZE + SALT_SIZE]);

    // Derive possible encryption keys for metadata verification
    let mut ek_candidates: Vec<[u8; KEY_SIZE]> = Vec::new();

    // Key without keyfile
    let (ek_no_kf, _) = derive_keys(passwd, &salt, None, 0);
    ek_candidates.push(ek_no_kf);

    // Key with keyfile (if provided)
    if let Some(ref kf) = options.keyfile {
        let (ek_with_kf, _) = derive_keys(passwd, &salt, Some(kf), FLAG_KEYFILE);
        ek_candidates.push(ek_with_kf);
    }

    // Try to repair metadata
    let mut meta_copy = raw_meta.to_vec();
    let repaired_meta = repair_metadata(&mut meta_copy, &ek_candidates, data.len());

    let meta = match repaired_meta {
        Some(m) => m,
        None => {
            eprintln!("Error: metadata is corrupted beyond repair or wrong password");
            std::process::exit(1);
        }
    };

    let original_len = u32::from_le_bytes([meta[0], meta[1], meta[2], meta[3]]) as usize;
    let flags = meta[4];
    let data_shards = meta[5] as usize;
    let parity_shards = meta[6] as usize;

    // Determine keyfile usage from metadata flags
    let keyfile_for_decrypt = if flags & FLAG_KEYFILE != 0 {
        options.keyfile.as_deref()
    } else {
        None
    };

    let (encryption_key, auth_key) = derive_keys(passwd, &salt, keyfile_for_decrypt, flags);

    // Read nonce, auth tag, shard size from their fixed positions
    let nonce_offset = 5 + METADATA_ENCODED_SIZE + SALT_SIZE;
    let nonce = XNonce::from_slice(&data[nonce_offset..nonce_offset + NONCE_SIZE]);

    let auth_tag_offset = nonce_offset + NONCE_SIZE;
    let mut stored_auth_tag = [0u8; TAG_SIZE];
    stored_auth_tag.copy_from_slice(&data[auth_tag_offset..auth_tag_offset + TAG_SIZE]);

    let shard_size_offset = auth_tag_offset + TAG_SIZE;
    let shard_size = u32::from_le_bytes([
        data[shard_size_offset],
        data[shard_size_offset + 1],
        data[shard_size_offset + 2],
        data[shard_size_offset + 3],
    ]) as usize;

    let data_offset = shard_size_offset + 4;

    // Determine RS config
    let rs_level = if flags & FLAG_STRONG_RS != 0 {
        RS_STRONG
    } else {
        match (data_shards, parity_shards) {
            (10, 2) => RS_LIGHT,
            (10, 5) => RS_STANDARD,
            (10, 10) => RS_STRONG,
            _ => (data_shards, parity_shards),
        }
    };
    let (ds, ps) = rs_level;
    let total_shards = ds + ps;

    let expected_shard_data = total_shards * shard_size;
    if data_offset + expected_shard_data > data.len() {
        eprintln!(
            "Error: file truncated — expected {} more bytes but only {} remain",
            expected_shard_data,
            data.len() - data_offset
        );
        std::process::exit(1);
    }

    // Read shards
    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(total_shards);
    for i in 0..total_shards {
        let start = data_offset + i * shard_size;
        shards.push(data[start..start + shard_size].to_vec());
    }

    let rs =
        ReedSolomon::<galois_8::Field>::new(ds, ps).expect("Failed to create Reed-Solomon decoder");

    let padded_content_len = if original_len < MIN_FILE_SIZE {
        MIN_FILE_SIZE
    } else {
        original_len
    };
    let ciphertext_len = padded_content_len + 16; // +16 for Poly1305 tag

    let repaired = try_rs_repair(
        &rs,
        &mut shards,
        &auth_key,
        &stored_auth_tag,
        ds,
        ps,
        ciphertext_len,
    );

    if !repaired {
        eprintln!("Error: file is corrupted beyond Reed-Solomon repair capability");
        eprintln!("Try a higher protection level (--rs=strong) or verify the file integrity");
        std::process::exit(1);
    }

    // Reassemble ciphertext
    let mut ciphertext = Vec::with_capacity(ds * shard_size);
    for i in 0..ds {
        ciphertext.extend_from_slice(&shards[i]);
    }
    ciphertext.truncate(ciphertext_len);

    // Verify auth tag
    if compute_auth_tag(&auth_key, &ciphertext) != stored_auth_tag {
        eprintln!("Error: authentication tag mismatch — file may be tampered beyond repair");
        std::process::exit(1);
    }

    // Decrypt
    let cipher =
        XChaCha20Poly1305::new_from_slice(&encryption_key).expect("Failed to create cipher");

    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .expect("Decryption failed — ciphertext may be corrupted");

    // Trim to original length
    let final_data = &plaintext[..original_len];

    // Write output
    let default_out = format!("{}.out", file.trim_end_matches(".rcp"));
    let output_path = output.unwrap_or(&default_out);

    fs::write(output_path, final_data).expect("Failed to write output file");

    println!("File decrypted successfully: {}", output_path);
}
