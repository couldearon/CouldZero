pub const MAX_SNIFF_BYTES: usize = 16384 + 64;

const MAX_TLS_RECORD_LEN: usize = 16384;
const MAX_CLIENT_HELLO_LEN: usize = 16384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniffResult {
    Found(String),
    NeedMore,
    NotFound,
}

const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
];

/// Parses a ClientHello handshake message (starting at HandshakeType = 0x01)
/// and extracts the TLS SNI hostname if present in the available bytes.
fn parse_client_hello_sni(hs: &[u8]) -> Option<String> {
    // Handshake header: HandshakeType (1) = 0x01 (ClientHello), Length (3)
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let end = (4 + hs_len).min(hs.len());
    let mut pos = 4;

    // ClientVersion (2) + Random (32)
    if pos + 34 > end {
        return None;
    }
    pos += 34;

    // SessionID
    if pos + 1 > end {
        return None;
    }
    let session_id_len = hs[pos] as usize;
    pos += 1 + session_id_len;

    // CipherSuites
    if pos + 2 > end {
        return None;
    }
    let cipher_suites_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;

    // CompressionMethods
    if pos + 1 > end {
        return None;
    }
    let comp_len = hs[pos] as usize;
    pos += 1 + comp_len;

    // Extensions length
    if pos + 2 > end {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([hs[pos], hs[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hs[pos], hs[pos + 1]]);
        let ext_len = u16::from_be_bytes([hs[pos + 2], hs[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        // SNI extension = 0x0000
        if ext_type == 0x0000 && ext_len >= 5 {
            let mut sni_pos = pos + 2; // skip server_name_list_length
            while sni_pos + 3 <= pos + ext_len {
                let name_type = hs[sni_pos];
                let name_len = u16::from_be_bytes([hs[sni_pos + 1], hs[sni_pos + 2]]) as usize;
                sni_pos += 3;
                if sni_pos + name_len > pos + ext_len {
                    break;
                }
                if name_type == 0x00 {
                    if let Ok(host) = std::str::from_utf8(&hs[sni_pos..sni_pos + name_len]) {
                        if !host.is_empty() {
                            return Some(host.to_ascii_lowercase());
                        }
                    }
                }
                sni_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

fn inspect_tls_sni(data: &[u8]) -> SniffResult {
    if data.is_empty() {
        return SniffResult::NeedMore;
    }
    if data[0] != 0x16 {
        return SniffResult::NotFound;
    }
    if data.len() < 5 {
        return SniffResult::NeedMore;
    }
    if data[1] != 0x03 || data[2] > 0x04 {
        return SniffResult::NotFound;
    }
    let first_rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if first_rec_len == 0 || first_rec_len > MAX_TLS_RECORD_LEN {
        return SniffResult::NotFound;
    }
    if data.len() < 6 {
        return SniffResult::NeedMore;
    }
    if data[5] != 0x01 {
        return SniffResult::NotFound;
    }
    if data.len() < 9 {
        return SniffResult::NeedMore;
    }
    let hs_len = ((data[6] as usize) << 16) | ((data[7] as usize) << 8) | (data[8] as usize);
    if hs_len > MAX_CLIENT_HELLO_LEN {
        return SniffResult::NotFound;
    }
    let needed_hs = 4 + hs_len;

    // Fast zero-copy single-record path
    if needed_hs <= first_rec_len {
        let avail_end = (5 + first_rec_len).min(data.len());
        if let Some(host) = parse_client_hello_sni(&data[5..avail_end]) {
            return SniffResult::Found(host);
        }
        let complete = data.len() >= 5 + needed_hs;
        return if complete || data.len() >= MAX_SNIFF_BYTES {
            SniffResult::NotFound
        } else {
            SniffResult::NeedMore
        };
    }

    // Multi-record fragmented Handshake path: coalesce contiguous 0x16 records up to needed_hs
    let cap = needed_hs.min(MAX_CLIENT_HELLO_LEN + 4);
    let mut coalesced = Vec::with_capacity(cap.min(data.len()));
    let mut offset = 0usize;
    let mut invalid_next_record = false;

    while offset + 5 <= data.len() && coalesced.len() < cap {
        if data[offset] != 0x16 || data[offset + 1] != 0x03 || data[offset + 2] > 0x04 {
            invalid_next_record = true;
            break;
        }
        let rec_len = u16::from_be_bytes([data[offset + 3], data[offset + 4]]) as usize;
        if rec_len == 0 || rec_len > MAX_TLS_RECORD_LEN {
            invalid_next_record = true;
            break;
        }
        let payload_start = offset + 5;
        let payload_end = (payload_start + rec_len).min(data.len());
        let take = (cap - coalesced.len()).min(payload_end - payload_start);
        coalesced.extend_from_slice(&data[payload_start..payload_start + take]);

        if payload_start + rec_len > data.len() {
            // Current record is still incomplete in `data`
            break;
        }
        offset = payload_start + rec_len;
    }

    if let Some(host) = parse_client_hello_sni(&coalesced) {
        return SniffResult::Found(host);
    }

    let complete = coalesced.len() >= needed_hs;
    if complete || invalid_next_record || data.len() >= MAX_SNIFF_BYTES {
        SniffResult::NotFound
    } else {
        SniffResult::NeedMore
    }
}

/// Extracts the Server Name Indication (SNI) hostname from a TLS ClientHello packet.
pub fn extract_tls_sni(data: &[u8]) -> Option<String> {
    match inspect_tls_sni(data) {
        SniffResult::Found(host) => Some(host),
        SniffResult::NeedMore | SniffResult::NotFound => None,
    }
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

/// Incrementally inspects the initial TCP stream bytes for TLS SNI or HTTP Host.
pub fn sniff_hostname_incremental(data: &[u8]) -> SniffResult {
    if data.is_empty() {
        return SniffResult::NeedMore;
    }
    if data[0] == 0x16 {
        return inspect_tls_sni(data);
    }
    if HTTP_METHODS.iter().any(|m| data.starts_with(m)) {
        if let Some(host) = extract_http_host(data) {
            return SniffResult::Found(host);
        }
        if data.windows(4).any(|w| w == b"\r\n\r\n") || data.len() >= 4096 {
            return SniffResult::NotFound;
        }
        return SniffResult::NeedMore;
    }
    if data.len() < 8 && HTTP_METHODS.iter().any(|m| m.starts_with(data)) {
        return SniffResult::NeedMore;
    }
    SniffResult::NotFound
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

    fn build_client_hello_with_key_share(sni: &str, key_share_len: usize) -> Vec<u8> {
        let host_bytes = sni.as_bytes();
        let name_entry_len = 1 + 2 + host_bytes.len();
        let sni_ext_data_len = 2 + name_entry_len;
        let exts_total_len = (4 + key_share_len) + (4 + sni_ext_data_len);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0u8; 32]); // Random
        body.push(0x00); // SessionID len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // CipherSuites
        body.extend_from_slice(&[0x01, 0x00]); // CompressionMethods
        body.extend_from_slice(&(exts_total_len as u16).to_be_bytes());
        // key_share extension (0x0033) BEFORE server_name
        body.extend_from_slice(&[0x00, 0x33]);
        body.extend_from_slice(&(key_share_len as u16).to_be_bytes());
        body.resize(body.len() + key_share_len, 0x42);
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
        hs
    }

    #[test]
    fn extracts_tls_sni_and_http_host() {
        let hello = build_tls_client_hello("Example.COM");
        assert_eq!(extract_tls_sni(&hello).as_deref(), Some("example.com"));
        assert_eq!(sniff_hostname(&hello).as_deref(), Some("example.com"));
        assert_eq!(
            sniff_hostname_incremental(&hello),
            SniffResult::Found("example.com".to_string())
        );

        let http = b"GET /test HTTP/1.1\r\nHost: API.YouTube.com:443\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(extract_http_host(http).as_deref(), Some("api.youtube.com"));
        assert_eq!(sniff_hostname(http).as_deref(), Some("api.youtube.com"));

        assert!(sniff_hostname(b"SSH-2.0-OpenSSH_9.0\r\n").is_none());
        assert_eq!(
            sniff_hostname_incremental(b"SSH-2.0-OpenSSH_9.0\r\n"),
            SniffResult::NotFound
        );
    }

    #[test]
    fn handles_fragmented_post_quantum_client_hello_across_tcp_segments() {
        // Simulate ~1800-byte ClientHello with a 1500-byte key_share before SNI, split at 1460 bytes
        let hs = build_client_hello_with_key_share("chatgpt.com", 1500);
        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert!(rec.len() > 1460);
        assert_eq!(sniff_hostname_incremental(&rec[..1460]), SniffResult::NeedMore);
        assert_eq!(
            sniff_hostname_incremental(&rec),
            SniffResult::Found("chatgpt.com".to_string())
        );
    }

    #[test]
    fn handles_multi_record_tls_client_hello() {
        let hs = build_client_hello_with_key_share("auth.openai.com", 1220);
        let split_at = hs.len() / 2;

        let mut multi_rec = Vec::new();
        multi_rec.push(0x16);
        multi_rec.extend_from_slice(&[0x03, 0x01]);
        multi_rec.extend_from_slice(&(split_at as u16).to_be_bytes());
        multi_rec.extend_from_slice(&hs[..split_at]);

        multi_rec.push(0x16);
        multi_rec.extend_from_slice(&[0x03, 0x01]);
        multi_rec.extend_from_slice(&((hs.len() - split_at) as u16).to_be_bytes());
        multi_rec.extend_from_slice(&hs[split_at..]);

        assert_eq!(
            sniff_hostname_incremental(&multi_rec[..5 + split_at]),
            SniffResult::NeedMore
        );
        assert_eq!(
            sniff_hostname_incremental(&multi_rec),
            SniffResult::Found("auth.openai.com".to_string())
        );
        assert_eq!(
            extract_tls_sni(&multi_rec).as_deref(),
            Some("auth.openai.com")
        );
    }

    #[test]
    fn handles_fragmented_http_headers() {
        assert_eq!(
            sniff_hostname_incremental(b"GET / HTTP/1.1\r\n"),
            SniffResult::NeedMore
        );
        assert_eq!(
            sniff_hostname_incremental(b"GET / HTTP/1.1\r\nHost: chatgpt.com\r\n\r\n"),
            SniffResult::Found("chatgpt.com".to_string())
        );
        assert_eq!(
            sniff_hostname_incremental(b"GET / HTTP/1.1\r\nX-Test: 1\r\n\r\n"),
            SniffResult::NotFound
        );
    }
}
