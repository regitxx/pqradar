/// Pure-Rust ASN.1 DER TLV parser for X.509 certificates, PKCS#8, PKCS#1, and SEC1 keys.
#[derive(Debug, Clone)]
pub struct DerNode<'a> {
    pub tag: u8,
    pub value: &'a [u8],
}

impl<'a> DerNode<'a> {
    pub fn is_sequence(&self) -> bool {
        self.tag == 0x30
    }

    pub fn is_set(&self) -> bool {
        self.tag == 0x31
    }

    pub fn is_integer(&self) -> bool {
        self.tag == 0x02
    }

    pub fn is_bit_string(&self) -> bool {
        self.tag == 0x03
    }

    pub fn is_octet_string(&self) -> bool {
        self.tag == 0x04
    }

    pub fn is_oid(&self) -> bool {
        self.tag == 0x06
    }

    pub fn is_context_constructed(&self, num: u8) -> bool {
        self.tag == (0xA0 | num)
    }

    /// Parse all child TLV nodes inside a constructed DER node.
    pub fn children(&self) -> Result<Vec<DerNode<'a>>, &'static str> {
        let mut out = Vec::new();
        let mut rest = self.value;
        while !rest.is_empty() {
            let (node, next) = parse_tlv(rest)?;
            out.push(node);
            rest = next;
        }
        Ok(out)
    }

    /// Decode an ASN.1 OBJECT IDENTIFIER (tag 0x06) to dotted string form, e.g. `"1.2.840.113549.1.1.1"`.
    pub fn as_oid(&self) -> Result<String, &'static str> {
        if !self.is_oid() || self.value.is_empty() {
            return Err("not a valid OID");
        }
        let first = self.value[0];
        let (a, b) = if first < 40 {
            (0u32, first as u32)
        } else if first < 80 {
            (1u32, (first - 40) as u32)
        } else {
            (2u32, (first - 80) as u32)
        };
        let mut parts = vec![a.to_string(), b.to_string()];
        let mut acc: u64 = 0;
        let mut in_arc = false;
        for &byte in &self.value[1..] {
            acc = (acc << 7) | ((byte & 0x7f) as u64);
            in_arc = true;
            if byte & 0x80 == 0 {
                parts.push(acc.to_string());
                acc = 0;
                in_arc = false;
            }
        }
        if in_arc {
            return Err("truncated OID arc");
        }
        Ok(parts.join("."))
    }

    /// Decode a DER INTEGER's significant bit length (useful for RSA modulus bit size).
    pub fn integer_bit_len(&self) -> Result<u32, &'static str> {
        if !self.is_integer() || self.value.is_empty() {
            return Err("not an integer");
        }
        let mut slice = self.value;
        while slice.len() > 1 && slice[0] == 0x00 {
            slice = &slice[1..];
        }
        let leading_bits = 8 - slice[0].leading_zeros();
        Ok(((slice.len() - 1) as u32) * 8 + leading_bits)
    }

    /// Decode BIT STRING payload (skipping the unused-bits prefix byte).
    pub fn bit_string_bytes(&self) -> Result<&'a [u8], &'static str> {
        if !self.is_bit_string() || self.value.is_empty() {
            return Err("not a bit string");
        }
        Ok(&self.value[1..])
    }

    /// Decode ASN.1 string (UTF8String 0x0C, PrintableString 0x13, IA5String 0x16, Teletex 0x14).
    pub fn as_str_lossy(&self) -> Option<String> {
        match self.tag {
            0x0C | 0x13 | 0x14 | 0x16 | 0x17 | 0x18 => {
                Some(String::from_utf8_lossy(self.value).to_string())
            }
            _ => None,
        }
    }

    /// Decode UTCTime (0x17) or GeneralizedTime (0x18) into `(ISO-8601 string, year)`.
    pub fn as_asn1_time(&self) -> Option<(String, u32)> {
        let s = std::str::from_utf8(self.value).ok()?;
        if self.tag == 0x17 && s.len() >= 12 {
            // YYMMDDHHMMSSZ
            let yy: u32 = s[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let iso = format!(
                "{year:04}-{}-{}T{}:{}:{}Z",
                &s[2..4],
                &s[4..6],
                &s[6..8],
                &s[8..10],
                &s[10..12]
            );
            Some((iso, year))
        } else if self.tag == 0x18 && s.len() >= 14 {
            // YYYYMMDDHHMMSSZ
            let year: u32 = s[0..4].parse().ok()?;
            let iso = format!(
                "{year:04}-{}-{}T{}:{}:{}Z",
                &s[4..6],
                &s[6..8],
                &s[8..10],
                &s[10..12],
                &s[12..14]
            );
            Some((iso, year))
        } else {
            None
        }
    }
}

/// Parse one DER TLV element and return `(node, remaining_bytes)`.
pub fn parse_tlv(input: &[u8]) -> Result<(DerNode<'_>, &[u8]), &'static str> {
    if input.len() < 2 {
        return Err("truncated DER input");
    }
    let tag = input[0];
    let len_byte = input[1];
    let (length, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err("invalid DER length encoding");
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | (input[2 + i] as usize);
        }
        (len, 2 + count)
    };
    let end = header_len
        .checked_add(length)
        .ok_or("DER length overflow")?;
    if end > input.len() {
        return Err("DER value exceeds buffer");
    }
    Ok((
        DerNode {
            tag,
            value: &input[header_len..end],
        },
        &input[end..],
    ))
}

/// Format raw bytes as lowercase colon-separated hex (used for certificate serial numbers).
pub fn to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}
