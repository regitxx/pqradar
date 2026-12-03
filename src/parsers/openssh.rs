use base64::Engine;
use base64::engine::general_purpose::STANDARD;

#[derive(Debug, Clone)]
pub struct ParsedSshKey {
    pub algorithm: String,
    pub key_type_wire: String,
    pub key_bits: Option<u32>,
    pub line: usize,
    pub is_private: bool,
    pub comment: Option<String>,
}

/// Parse OpenSSH public key files (`id_*.pub`, `authorized_keys`, `known_hosts`-like entries)
/// AND `-----BEGIN OPENSSH PRIVATE KEY-----` binary `openssh-key-v1\0` blobs!
pub fn parse_openssh_keys(text: &str) -> Vec<ParsedSshKey> {
    let mut out = Vec::new();

    // 1. Check for OPENSSH PRIVATE KEY PEM blocks
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].trim() == "-----BEGIN OPENSSH PRIVATE KEY-----" {
            let start_line = i + 1;
            let mut b64 = String::new();
            i += 1;
            while i < lines.len() && lines[i].trim() != "-----END OPENSSH PRIVATE KEY-----" {
                b64.push_str(lines[i].trim());
                i += 1;
            }
            if let Ok(blob) = STANDARD.decode(&b64) {
                if let Some(parsed) = parse_openssh_private_blob(&blob, start_line) {
                    out.push(parsed);
                }
            }
        }
        i += 1;
    }

    // 2. Check for OpenSSH public key lines
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        // Find a recognized SSH key type token (handles authorized_keys options prefix too)
        for pos in 0..tokens.len().saturating_sub(1) {
            let kt = tokens[pos];
            if is_ssh_key_type(kt) {
                if let Ok(blob) = STANDARD.decode(tokens[pos + 1]) {
                    let (algo, bits) = decode_ssh_pubkey_blob(&blob, kt);
                    let comment = if pos + 2 < tokens.len() {
                        Some(tokens[pos + 2..].join(" "))
                    } else {
                        None
                    };
                    out.push(ParsedSshKey {
                        algorithm: algo,
                        key_type_wire: kt.to_string(),
                        key_bits: bits,
                        line: idx + 1,
                        is_private: false,
                        comment,
                    });
                }
                break;
            }
        }
    }

    out
}

fn is_ssh_key_type(s: &str) -> bool {
    matches!(
        s,
        "ssh-rsa"
            | "ssh-dss"
            | "ssh-ed25519"
            | "sk-ssh-ed25519@openssh.com"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
    )
}

fn read_ssh_string<'a>(buf: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    if *cursor + 4 > buf.len() {
        return None;
    }
    let len = u32::from_be_bytes([
        buf[*cursor],
        buf[*cursor + 1],
        buf[*cursor + 2],
        buf[*cursor + 3],
    ]) as usize;
    *cursor += 4;
    if *cursor + len > buf.len() {
        return None;
    }
    let slice = &buf[*cursor..*cursor + len];
    *cursor += len;
    Some(slice)
}

fn decode_ssh_pubkey_blob(blob: &[u8], fallback_type: &str) -> (String, Option<u32>) {
    let mut cur = 0usize;
    let wire_type = read_ssh_string(blob, &mut cur)
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or(fallback_type);

    match wire_type {
        "ssh-rsa" => {
            // Skip exponent e, read modulus n
            let _e = read_ssh_string(blob, &mut cur);
            let bits = read_ssh_string(blob, &mut cur).map(|n| {
                let mut s = n;
                while s.len() > 1 && s[0] == 0 {
                    s = &s[1..];
                }
                let raw = ((s.len() - 1) as u32) * 8 + (8 - s[0].leading_zeros());
                for std_bits in [1024, 2048, 3072, 4096] {
                    if raw.abs_diff(std_bits) <= 8 {
                        return std_bits;
                    }
                }
                raw
            });
            let algo = if bits.map(|b| b <= 1024).unwrap_or(false) {
                "RSA-1024"
            } else {
                "RSA"
            };
            (algo.to_string(), bits)
        }
        "ssh-dss" => ("DSA".to_string(), Some(1024)),
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => ("Ed25519".to_string(), Some(256)),
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => {
            ("ECDSA-P256".to_string(), Some(256))
        }
        "ecdsa-sha2-nistp384" => ("ECDSA-P384".to_string(), Some(384)),
        "ecdsa-sha2-nistp521" => ("ECDSA-P521".to_string(), Some(521)),
        _ => ("Unknown-SSH-Key".to_string(), None),
    }
}

/// Decode `openssh-key-v1\0` header to extract the embedded public key blob & exact algorithm/bit-size.
fn parse_openssh_private_blob(blob: &[u8], line: usize) -> Option<ParsedSshKey> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    if !blob.starts_with(MAGIC) {
        return None;
    }
    let mut cur = MAGIC.len();
    let _cipher = read_ssh_string(blob, &mut cur)?;
    let _kdf = read_ssh_string(blob, &mut cur)?;
    let _kdf_opts = read_ssh_string(blob, &mut cur)?;
    if cur + 4 > blob.len() {
        return None;
    }
    let num_keys = u32::from_be_bytes([blob[cur], blob[cur + 1], blob[cur + 2], blob[cur + 3]]);
    cur += 4;
    if num_keys == 0 {
        return None;
    }
    let pub_blob = read_ssh_string(blob, &mut cur)?;
    let mut pub_cur = 0usize;
    let wire_type = read_ssh_string(pub_blob, &mut pub_cur)
        .and_then(|b| std::str::from_utf8(b).ok())?
        .to_string();
    let (algo, bits) = decode_ssh_pubkey_blob(pub_blob, &wire_type);
    Some(ParsedSshKey {
        algorithm: algo,
        key_type_wire: wire_type,
        key_bits: bits,
        line,
        is_private: true,
        comment: None,
    })
}
