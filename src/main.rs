use argon2::{self, Argon2, Params};
use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    XChaCha20Poly1305, XNonce,
};
use rand::RngCore;
use reed_solomon_erasure::{galois_8, ReedSolomon};
use std::env;
use std::fs;
use std::io::{Read, Write};

const RS_DATA_SHARDS: usize = 10; // Number of data shards
const RS_PARITY_SHARDS: usize = 2; // Number of parity shards for error correction
const SALT: &[u8] = b"rcipher-salt-thing";
const FILE_SIGNATURE: &[u8] = b"RCPV2"; // File signature to identify our format
const MIN_FILE_SIZE: usize = 1024; // Minimum file size (10KB)

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!(
            "Usage: {} <E(encrypt)|D(decrypt)> <file> <password> [output_file]",
            args[0]
        );
        std::process::exit(1);
    }

    let mode = &args[1];
    let file = &args[2];
    let passwd = &args[3];
    let output = if args.len() > 4 { Some(&args[4]) } else { None };

    match mode.as_str() {
        "E" => encrypt(file, passwd, output.map(|x| x.as_str())),
        "D" => decrypt(file, passwd, output.map(|x| x.as_str())),
        _ => {
            eprintln!("Invalid mode. Use 'E(encrypt)' or 'D(decrypt)'.");
            std::process::exit(1);
        }
    }
}

fn encrypt(file: &str, passwd: &str, output: Option<&str>) {
    // Read the input file
    let mut content = fs::read(file).expect("Failed to read file");
    let original_len = content.len();

    // Pad data if necessary
    if original_len < MIN_FILE_SIZE {
        let padding_len = MIN_FILE_SIZE - original_len;
        let mut padding = vec![0u8; padding_len];
        rand::thread_rng().fill_bytes(&mut padding);
        content.extend(padding);
    }

    // Derive encryption key from password
    let mut key = [0u8; 32];
    let params = Params::new(
        65536,    // Memory cost (64 MB)
        3,        // Time cost (iterations)
        1,        // Parallelism
        Some(32), // Output length
    )
    .expect("Failed to create Argon2 parameters");

    Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passwd.as_bytes(), SALT, &mut key)
        .expect("Failed to derive key");

    // Create cipher and nonce
    let cipher = XChaCha20Poly1305::new_from_slice(&key).expect("Failed to create cipher");
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);

    // Encrypt the content
    let cipher_text = cipher
        .encrypt(&nonce, content.as_ref())
        .expect("Encryption failed");

    // Apply Reed-Solomon encoding for error correction
    let rs = ReedSolomon::<galois_8::Field>::new(RS_DATA_SHARDS, RS_PARITY_SHARDS)
        .expect("Failed to create Reed-Solomon encoder");

    // Prepare data for Reed-Solomon encoding
    let shard_size = (cipher_text.len() + RS_DATA_SHARDS - 1) / RS_DATA_SHARDS;
    let padded_size = shard_size * RS_DATA_SHARDS;

    // Create padded data
    let mut padded_data = cipher_text.clone();
    padded_data.resize(padded_size, 0);

    // Split into shards
    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(RS_DATA_SHARDS + RS_PARITY_SHARDS);
    for i in 0..RS_DATA_SHARDS {
        let start = i * shard_size;
        let end = start + shard_size;
        shards.push(padded_data[start..end].to_vec());
    }

    // Add parity shards
    for _ in 0..RS_PARITY_SHARDS {
        shards.push(vec![0; shard_size]);
    }

    // Convert to slice of slices for the encoder
    let mut shard_ptrs: Vec<_> = shards
        .iter_mut()
        .map(|shard| shard.as_mut_slice())
        .collect();

    // Encode to add parity data
    rs.encode(&mut shard_ptrs)
        .expect("Failed to encode with Reed-Solomon");

    // Prepare the output file
    let default = format!("{}.rcp", file);
    let output_path = output.unwrap_or(&default);
    let output_path = if output_path.ends_with(".rcp") {
        output_path.to_string()
    } else {
        format!("{}.rcp", output_path)
    };

    // Write to binary file
    let mut file = fs::File::create(output_path).expect("Failed to create output file");

    // Write file signature
    file.write_all(FILE_SIGNATURE)
        .expect("Failed to write file signature");

    // Write metadata
    let original_size = (original_len as u32).to_le_bytes();
    file.write_all(&original_size)
        .expect("Failed to write original size");

    // Write key verification hash
    let key_hash = key[0..8].to_vec(); // Use first 8 bytes as verification
    file.write_all(&key_hash)
        .expect("Failed to write key verification");

    // Write nonce
    file.write_all(nonce.as_slice())
        .expect("Failed to write nonce");

    // Write Reed-Solomon parameters
    file.write_all(&[RS_DATA_SHARDS as u8, RS_PARITY_SHARDS as u8])
        .expect("Failed to write RS parameters");

    // Write shard size
    let shard_size_bytes = (shard_size as u32).to_le_bytes();
    file.write_all(&shard_size_bytes)
        .expect("Failed to write shard size");

    // Write all shards (data + parity)
    for shard in &shards {
        file.write_all(shard).expect("Failed to write shard");
    }

    println!("File encrypted successfully with Reed-Solomon error correction.");
}

fn decrypt(file: &str, passwd: &str, output: Option<&str>) {
    // Open the binary file
    let mut file_handle = fs::File::open(file).expect("Failed to open file");

    // Read and verify file signature
    let mut signature = [0u8; 5];
    file_handle
        .read_exact(&mut signature)
        .expect("Failed to read file signature");
    if signature != FILE_SIGNATURE {
        eprintln!("Invalid file format.");
        std::process::exit(1);
    }

    // Read metadata
    let mut original_size_bytes = [0u8; 4];
    file_handle
        .read_exact(&mut original_size_bytes)
        .expect("Failed to read original size");
    let original_size = u32::from_le_bytes(original_size_bytes) as usize;

    let mut key_hash = [0u8; 8];
    file_handle
        .read_exact(&mut key_hash)
        .expect("Failed to read key verification");

    let mut nonce_bytes = [0u8; 24];
    file_handle
        .read_exact(&mut nonce_bytes)
        .expect("Failed to read nonce");
    let nonce = XNonce::from_slice(&nonce_bytes);

    let mut rs_params = [0u8; 2];
    file_handle
        .read_exact(&mut rs_params)
        .expect("Failed to read RS parameters");
    let data_shards = rs_params[0] as usize;
    let parity_shards = rs_params[1] as usize;

    let mut shard_size_bytes = [0u8; 4];
    file_handle
        .read_exact(&mut shard_size_bytes)
        .expect("Failed to read shard size");
    let shard_size = u32::from_le_bytes(shard_size_bytes) as usize;

    // Read all shards
    let total_shards = data_shards + parity_shards;
    let mut shards: Vec<Option<Vec<u8>>> = Vec::with_capacity(total_shards);

    for _ in 0..total_shards {
        let mut shard = vec![0u8; shard_size];
        match file_handle.read_exact(&mut shard) {
            Ok(_) => shards.push(Some(shard)),
            Err(_) => shards.push(None), // Mark as missing shard
        }
    }

    // Derive encryption key from password
    let mut key = [0u8; 32];
    let params = Params::new(
        65536,    // Memory cost (64 MB)
        3,        // Time cost (iterations)
        1,        // Parallelism
        Some(32), // Output length
    )
    .expect("Failed to create Argon2 parameters");

    Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passwd.as_bytes(), SALT, &mut key)
        .expect("Failed to derive key");

    // Verify key hash
    if key[0..8] != key_hash {
        eprintln!("Incorrect password");
        std::process::exit(1);
    }

    // Decode with Reed-Solomon
    let rs = ReedSolomon::<galois_8::Field>::new(data_shards, parity_shards)
        .expect("Failed to create Reed-Solomon decoder");

    // Prepare shard references for Reed-Solomon
    let mut shard_present = vec![false; total_shards];
    let mut shard_data: Vec<Vec<u8>> = Vec::with_capacity(total_shards);

    for (i, shard) in shards.iter().enumerate() {
        match shard {
            Some(data) => {
                shard_present[i] = true;
                shard_data.push(data.clone());
            }
            None => {
                shard_data.push(vec![0; shard_size]);
            }
        }
    }

    // Create a vector of mutable slices for Reed-Solomon
    let mut shard_ptrs: Vec<(&mut [u8], bool)> = shard_data
        .iter_mut()
        .zip(shard_present.iter())
        .map(|(data, &present)| (data.as_mut_slice(), present))
        .collect();

    // Reconstruct data using Reed-Solomon
    let rs_success = match rs.reconstruct(&mut shard_ptrs) {
        Ok(_) => {
            println!("Reed-Solomon reconstruction successful");
            true
        }
        Err(e) => {
            eprintln!("Warning: Reed-Solomon reconstruction failed: {}", e);
            // Continue anyway, we might still be able to decrypt
            false
        }
    };

    // Concatenate data shards
    let mut cipher_text = Vec::with_capacity(data_shards * shard_size);
    for i in 0..data_shards {
        cipher_text.extend_from_slice(&shard_data[i]);
    }

    // Create cipher for decryption
    let cipher = XChaCha20Poly1305::new_from_slice(&key).expect("Failed to create cipher");

    // Try to decrypt the entire cipher_text
    let decrypted_data = match cipher.decrypt(nonce, cipher_text.as_ref()) {
        Ok(data) => {
            println!("Standard decryption successful");
            data
        }
        Err(e) => {
            eprintln!("Standard decryption failed: {}", e);

            if !rs_success {
                // If Reed-Solomon failed and standard decryption failed, try to recover individual shards
                println!("Attempting alternative recovery method...");

                // Try to decrypt each shard individually with modified nonces
                let mut recovered_data = Vec::new();
                let mut recovery_success = false;

                for (i, shard) in shard_data.iter().take(data_shards).enumerate() {
                    // Create a unique nonce for each shard by XORing the original nonce with the shard index
                    let mut modified_nonce = nonce.to_owned();
                    modified_nonce[0] ^= i as u8;

                    match cipher.decrypt(&modified_nonce, shard.as_ref()) {
                        Ok(shard_data) => {
                            recovered_data.extend_from_slice(&shard_data);
                            recovery_success = true;
                        }
                        Err(_) => {
                            // If we can't decrypt this shard, add zeros as placeholder
                            recovered_data.extend(vec![0u8; shard.len() - 28]); // Subtract tag size
                            eprintln!("Warning: Could not recover shard {}", i);
                        }
                    }
                }

                if recovery_success {
                    println!("Partial recovery successful");
                    recovered_data
                } else {
                    eprintln!("All recovery methods failed");
                    std::process::exit(1);
                }
            } else {
                eprintln!("All decryption methods failed");
                std::process::exit(1);
            }
        }
    };

    // Check if we have enough data
    if decrypted_data.len() < original_size {
        eprintln!(
            "Warning: Recovered data size ({}) is smaller than original size ({})",
            decrypted_data.len(),
            original_size
        );
        println!("File may be partially corrupted");
    }

    // Truncate the decrypted data to the original size or the available size, whichever is smaller
    let final_size = std::cmp::min(decrypted_data.len(), original_size);
    let original_data = &decrypted_data[..final_size];

    // Determine output path
    let default = if file.ends_with(".rcp") {
        file.replace(".rcp", ".recovered")
    } else {
        format!("{}.recovered", file)
    };

    let output_path = output.unwrap_or(&default);
    fs::write(output_path, original_data).expect("Failed to write decrypted file");
    println!("File decrypted successfully to: {}", output_path);

    if final_size < original_size {
        println!(
            "Note: Only {}/{} bytes were recovered",
            final_size, original_size
        );
    }
}
