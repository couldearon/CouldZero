/// Extracts the Server Name Indication (SNI) hostname from a TLS ClientHello packet.
pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    // TLS record header: ContentType (1) = 0x16 (Handshake), Version (2), Length (2)
    if data.len() < 5 || data[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let end = (5 + record_len).min(data.len());
    let mut pos = 5;

    // Handshake header: HandshakeType (1) = 0x01 (ClientHello), Length (3)
    if pos + 4 > end || data[pos] != 0x01 {
        return None;
    }
    pos += 4;

    // ClientVersion (2) + Random (32)
    if pos + 34 > end {
        return None;
    }
    pos += 34;

    // SessionID
    if pos + 1 > end {
        return None;
    }
    let session_id_len = data[pos] as usize;
    pos += 1 + session_id_len;

    // CipherSuites
    if pos + 2 > end {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;

    // CompressionMethods
    if pos + 1 > end {
        return None;
    }
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;

    // Extensions length
    if pos + 2 > end {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        // SNI extension = 0x0000
        if ext_type == 0x0000 && ext_len >= 5 {
            let mut sni_pos = pos + 2; // skip server_name_list_length
            while sni_pos + 3 <= pos + ext_len {
                let name_type = data[sni_pos];
                let name_len = u16::from_be_bytes([data[sni_pos + 1], data[sni_pos + 2]]) as usize;
                sni_pos += 3;
                if sni_pos + name_len > pos + ext_len {
                    break;
                }
                if name_type == 0x00 {
                    if let Ok(host) = std::str::from_utf8(&data[sni_pos..sni_pos + name_len]) {
                        return Some(host.to_ascii_lowercase());
                    }
                }
                sni_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

/// Extracts the `Host:` header from a plaintext HTTP/1.x request.
pub fn extract_http_host(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    let first_line = text.lines().next()?;
    let is_http = first_line.starts_with("GET ")
        || first_line.starts_with("POST ")
        || first_line.starts_with("HEAD ")
        || first_line.starts_with("PUT ")
        || first_line.starts_with("DELETE ")
        || first_line.starts_with("OPTIONS ")
        || first_line.starts_with("PATCH ")
        || first_line.starts_with("CONNECT ");
    if !is_http {
        return None;
    }
    for line in text.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((key, val)) = line.split_once(':') {
            if key.eq_ignore_ascii_case("host") {
                let host = val.trim();
                let host = host.split(':').next().unwrap_or(host);
                if !host.is_empty() {
                    return Some(host.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

pub fn sniff_hostname(data: &[u8]) -> Option<String> {
    extract_tls_sni(data).or_else(|| extract_http_host(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let host_bytes = sni.as_bytes();
        let name_entry_len = 1 + 2 + host_bytes.len();
        let sni_ext_data_len = 2 + name_entry_len;
        let exts_total_len = 4 + sni_ext_data_len;

        // Body after Handshake header:
        // ClientVersion (2) + Random (32) + SessionIdLen (1) + CipherSuitesLen (2) + 2 bytes + CompLen (1) + 1 byte + ExtsLen (2) + exts
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // Random
        body.push(0x00); // SessionID len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // CipherSuites
        body.extend_from_slice(&[0x01, 0x00]); // CompressionMethods
        body.extend_from_slice(&(exts_total_len as u16).to_be_bytes());
        // SNI extension (0x0000)
        body.extend_from_slice(&[0x00, 0x00]);
        body.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
        body.extend_from_slice(&(name_entry_len as u16).to_be_bytes());
        body.push(0x00); // host_name
        body.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        body.extend_from_slice(host_bytes);

        let hs_len = body.len() as u32;
        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        hs.push(((hs_len >> 16) & 0xFF) as u8);
        hs.push(((hs_len >> 8) & 0xFF) as u8);
        hs.push((hs_len & 0xFF) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(0x16); // Handshake
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn extracts_tls_sni_and_http_host() {
        let hello = build_tls_client_hello("Example.COM");
        assert_eq!(extract_tls_sni(&hello).as_deref(), Some("example.com"));
        assert_eq!(sniff_hostname(&hello).as_deref(), Some("example.com"));

        let http = b"GET /test HTTP/1.1\r\nHost: API.YouTube.com:443\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(extract_http_host(http).as_deref(), Some("api.youtube.com"));
        assert_eq!(sniff_hostname(http).as_deref(), Some("api.youtube.com"));

        assert!(sniff_hostname(b"SSH-2.0-OpenSSH_9.0\r\n").is_none());
    }
}
