use base64::Engine;
use base64::engine::general_purpose;

/// Encode an unsigned integer as protobuf base-128 varint.
pub fn encode_varint(mut value: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    while value >= 0x80 {
        buf.push(((value & 0x7F) | 0x80) as u8);
        value >>= 7;
    }
    buf.push(value as u8);
    buf
}

/// Read a protobuf base-128 varint from `data[offset..]`.
pub fn read_varint(data: &[u8], offset: usize) -> Result<(u64, usize), String> {
    let mut result = 0u64;
    let mut shift = 0u32;
    let mut pos = offset;

    loop {
        if pos >= data.len() {
            return Err("incomplete protobuf varint".to_string());
        }
        if shift >= 64 {
            return Err("protobuf varint overflow".to_string());
        }
        let byte = data[pos];
        result |= u64::from(byte & 0x7F) << shift;
        pos += 1;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
    }

    Ok((result, pos))
}

/// Skip a protobuf wire field starting at `offset` (immediately after its tag).
pub fn skip_field(data: &[u8], offset: usize, wire_type: u8) -> Result<usize, String> {
    let next = match wire_type {
        0 => read_varint(data, offset)?.1,
        1 => offset.saturating_add(8),
        2 => {
            let (length, content_offset) = read_varint(data, offset)?;
            content_offset.saturating_add(length as usize)
        }
        5 => offset.saturating_add(4),
        _ => return Err(format!("unknown protobuf wire_type: {wire_type}")),
    };
    if next > data.len() {
        return Err("protobuf field exceeds buffer length".to_string());
    }
    Ok(next)
}

pub fn encode_len_delim_field(field_num: u32, data: &[u8]) -> Vec<u8> {
    let tag = (u64::from(field_num) << 3) | 2;
    let mut f = encode_varint(tag);
    f.extend(encode_varint(data.len() as u64));
    f.extend_from_slice(data);
    f
}

pub fn encode_string_field(field_num: u32, value: &str) -> Vec<u8> {
    encode_len_delim_field(field_num, value.as_bytes())
}

pub fn encode_varint_field(field_num: u32, value: u64) -> Vec<u8> {
    let tag = u64::from(field_num) << 3;
    let mut f = encode_varint(tag);
    f.extend(encode_varint(value));
    f
}

/// Find the first length-delimited (`wire_type == 2`) field matching `target_field`.
pub fn find_field(data: &[u8], target_field: u32) -> Result<Option<Vec<u8>>, String> {
    let mut offset = 0;
    while offset < data.len() {
        let Ok((tag, new_offset)) = read_varint(data, offset) else {
            break;
        };
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        if field_num == target_field && wire_type == 2 {
            let (length, content_offset) = read_varint(data, new_offset)?;
            let end_offset = content_offset.saturating_add(length as usize);
            if end_offset > data.len() {
                return Err("protobuf field exceeds buffer length".to_string());
            }
            return Ok(Some(data[content_offset..end_offset].to_vec()));
        }
        offset = skip_field(data, new_offset, wire_type)?;
    }
    Ok(None)
}

/// Find all length-delimited (`wire_type == 2`) fields matching `target_field`.
pub fn find_all_fields(data: &[u8], target_field: u32) -> Result<Vec<Vec<u8>>, String> {
    let mut results = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        let Ok((tag, new_offset)) = read_varint(data, offset) else {
            break;
        };
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        if field_num == target_field && wire_type == 2 {
            let (length, content_offset) = read_varint(data, new_offset)?;
            let end_offset = content_offset.saturating_add(length as usize);
            if end_offset <= data.len() {
                results.push(data[content_offset..end_offset].to_vec());
            }
            offset = end_offset;
        } else {
            offset = skip_field(data, new_offset, wire_type)?;
        }
    }
    Ok(results)
}

/// Find the first varint (`wire_type == 0`) field matching `target_field`.
pub fn find_varint_field(data: &[u8], target_field: u32) -> Result<Option<u64>, String> {
    let mut offset = 0;
    while offset < data.len() {
        let (tag, new_offset) = read_varint(data, offset)?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        if field_num == target_field && wire_type == 0 {
            let (value, _) = read_varint(data, new_offset)?;
            return Ok(Some(value));
        }
        offset = skip_field(data, new_offset, wire_type)?;
    }
    Ok(None)
}

fn decode_legacy_base64_payload_if_needed(payload: Vec<u8>) -> Vec<u8> {
    let looks_like_legacy_base64 = payload.len().is_multiple_of(4)
        && !payload.is_empty()
        && payload
            .iter()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'='));
    if !looks_like_legacy_base64 {
        return payload;
    }
    match general_purpose::STANDARD.decode(&payload) {
        Ok(decoded) if !decoded.is_empty() => decoded,
        _ => payload,
    }
}

fn decode_topic_row_payload_with_target(
    topic_blob: &[u8],
    preferred_key: Option<&str>,
) -> Result<(String, Vec<u8>), String> {
    let data_entries = find_all_fields(topic_blob, 1)?;
    if data_entries.is_empty() {
        return Err("Topic data entry not found".to_string());
    }
    let mut first_valid = None;
    for data_entry in data_entries {
        let Some(sentinel_key_bytes) = find_field(&data_entry, 1)? else {
            continue;
        };
        let Ok(sentinel_key) = String::from_utf8(sentinel_key_bytes) else {
            continue;
        };
        let Some(row_blob) = find_field(&data_entry, 2)? else {
            continue;
        };
        let Some(encoded_payload_bytes) = find_field(&row_blob, 1)? else {
            continue;
        };
        let Ok(encoded_payload) = String::from_utf8(encoded_payload_bytes) else {
            continue;
        };
        let payload = general_purpose::STANDARD
            .decode(&encoded_payload)
            .unwrap_or_else(|_| encoded_payload.into_bytes());
        if preferred_key == Some(sentinel_key.as_str()) {
            return Ok((sentinel_key, payload));
        }
        if first_valid.is_none() {
            first_valid = Some((sentinel_key, payload));
        }
    }
    first_valid.ok_or_else(|| "No valid topic row payload decoded".to_string())
}

fn decode_legacy_unified_state_entry(outer_blob: &[u8]) -> Result<(String, Vec<u8>), String> {
    let inner_blob = find_field(outer_blob, 1)?.ok_or("Outer Field 1 not found".to_string())?;
    let sentinel_key = String::from_utf8(
        find_field(&inner_blob, 1)?.ok_or("Inner Field 1 not found".to_string())?,
    )
    .map_err(|_| "Sentinel key is not UTF-8".to_string())?;
    let payload = find_field(&inner_blob, 2)?.ok_or("Inner Field 2 not found".to_string())?;
    Ok((
        sentinel_key,
        decode_legacy_base64_payload_if_needed(payload),
    ))
}

/// Decode a unified-state base64 `Topic` entry, returning `(sentinel_key, payload)`.
pub fn decode_unified_state_entry(outer_b64: &str) -> Result<(String, Vec<u8>), String> {
    decode_unified_state_entry_with_target(outer_b64, None)
}

/// Decode a unified-state base64 `Topic` entry, preferring `preferred_key` if present.
pub fn decode_unified_state_entry_with_target(
    outer_b64: &str,
    preferred_key: Option<&str>,
) -> Result<(String, Vec<u8>), String> {
    let outer_blob = general_purpose::STANDARD
        .decode(outer_b64.trim())
        .map_err(|e| format!("Outer Base64 decoding failed: {e}"))?;
    decode_topic_row_payload_with_target(&outer_blob, preferred_key)
        .or_else(|_| decode_legacy_unified_state_entry(&outer_blob))
}

/// Determine whether an email belongs to a well-known consumer email provider whose GCP TOS flag must be false.
pub fn is_consumer_personal_email(email: &str) -> bool {
    let lower = email.trim().to_ascii_lowercase();
    lower.ends_with("@gmail.com")
        || lower.ends_with("@googlemail.com")
        || lower.ends_with("@outlook.com")
        || lower.ends_with("@hotmail.com")
        || lower.ends_with("@qq.com")
        || lower.ends_with("@163.com")
}

/// Build `OAuthTokenInfo` protobuf payload for `antigravityUnifiedStateSync.oauthToken`.
pub fn create_oauth_info(
    access_token: &str,
    refresh_token: &str,
    expiry_secs: i64,
    mut is_gcp_tos: bool,
    id_token: Option<&str>,
    email: Option<&str>,
) -> Vec<u8> {
    if let Some(em) = email
        && is_consumer_personal_email(em)
        && is_gcp_tos
    {
        is_gcp_tos = false;
    }

    let field1 = encode_string_field(1, access_token);
    let field2 = encode_string_field(2, "Bearer");
    let field3 = encode_string_field(3, refresh_token);

    // message Timestamp { int64 seconds = 1; int32 nanos = 2; }
    let mut timestamp_msg = encode_varint_field(1, expiry_secs.max(0) as u64);
    timestamp_msg.extend(encode_varint_field(2, 0));
    let field4 = encode_len_delim_field(4, &timestamp_msg);

    let mut oauth_info = Vec::new();
    oauth_info.extend(field1);
    oauth_info.extend(field2);
    oauth_info.extend(field3);
    oauth_info.extend(field4);
    if let Some(it) = id_token.map(str::trim).filter(|s| !s.is_empty()) {
        oauth_info.extend(encode_string_field(5, it));
    }
    if is_gcp_tos {
        oauth_info.extend(encode_varint_field(6, 1));
    }
    oauth_info
}

/// Build unified-state `Topic` entry with base64-encoded payload.
pub fn create_unified_topic_entry(sentinel_key: &str, payload: &[u8]) -> Vec<u8> {
    let row = encode_string_field(1, &general_purpose::STANDARD.encode(payload));
    let entry = [
        encode_string_field(1, sentinel_key),
        encode_len_delim_field(2, &row),
    ]
    .concat();
    encode_len_delim_field(1, &entry)
}

/// Build unified-state `Topic` entry with raw bytes (used for JSON `authStateWithContextSentinelKey`).
pub fn create_unified_raw_topic_entry(sentinel_key: &str, raw_payload: &[u8]) -> Vec<u8> {
    let row = encode_len_delim_field(1, raw_payload);
    let entry = [
        encode_string_field(1, sentinel_key),
        encode_len_delim_field(2, &row),
    ]
    .concat();
    encode_len_delim_field(1, &entry)
}

/// Build a complete base64-encoded unified-state `Topic` containing a single sentinel entry.
pub fn create_unified_state_entry(sentinel_key: &str, payload: &[u8]) -> String {
    let topic = create_unified_topic_entry(sentinel_key, payload);
    general_purpose::STANDARD.encode(topic)
}

/// Build minimal `UserStatus` payload (fields 3 = name, 7 = email).
pub fn create_minimal_user_status_payload(email: &str) -> Vec<u8> {
    [encode_string_field(3, email), encode_string_field(7, email)].concat()
}

/// Build unified-state `stringValue` wrapper payload (field 3).
pub fn create_string_value_payload(value: &str) -> Vec<u8> {
    encode_string_field(3, value)
}

/// Remove a specific sentinel entry from `Topic.data` while preserving all other entries.
pub fn remove_unified_topic_entry(data: &[u8], target_key: &str) -> Result<Vec<u8>, String> {
    let mut result = Vec::with_capacity(data.len());
    let mut offset = 0;

    while offset < data.len() {
        let start_offset = offset;
        let (tag, new_offset) = read_varint(data, offset)?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;
        let next_offset = skip_field(data, new_offset, wire_type)?;

        let should_remove = if field_num == 1 && wire_type == 2 {
            let (length, content_offset) = read_varint(data, new_offset)?;
            let length = length as usize;
            if content_offset.saturating_add(length) > data.len() {
                return Err("incomplete unified topic entry".to_string());
            }
            let entry = &data[content_offset..content_offset + length];
            unified_topic_entry_key(entry) == Some(target_key)
        } else {
            false
        };

        if !should_remove {
            result.extend_from_slice(&data[start_offset..next_offset]);
        }
        offset = next_offset;
    }

    Ok(result)
}

pub fn unified_topic_entry_key(data: &[u8]) -> Option<&str> {
    let mut offset = 0;
    while offset < data.len() {
        let (tag, new_offset) = read_varint(data, offset).ok()?;
        let wire_type = (tag & 7) as u8;
        let field_num = (tag >> 3) as u32;

        if field_num == 1 && wire_type == 2 {
            let (length, content_offset) = read_varint(data, new_offset).ok()?;
            let length = length as usize;
            if content_offset.saturating_add(length) > data.len() {
                return None;
            }
            return std::str::from_utf8(&data[content_offset..content_offset + length]).ok();
        }

        offset = skip_field(data, new_offset, wire_type).ok()?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_topic_add_and_remove_preserves_siblings() {
        let auth_raw = create_unified_raw_topic_entry(
            "authStateWithContextSentinelKey",
            br#"{"state":"signedIn"}"#,
        );
        let oauth_pb = create_oauth_info(
            "ya29.acc",
            "1//ref",
            1_900_000_000,
            true,
            Some("eyJ.id"),
            Some("user@gmail.com"),
        );
        let oauth_entry = create_unified_topic_entry("oauthTokenInfoSentinelKey", &oauth_pb);
        let other_entry = create_unified_topic_entry("otherSentinelKey", b"keep-me");

        let mut topic = Vec::new();
        topic.extend(&other_entry);
        topic.extend(&auth_raw);
        topic.extend(&oauth_entry);

        let cleaned =
            remove_unified_topic_entry(&topic, "authStateWithContextSentinelKey").unwrap();
        let cleaned = remove_unified_topic_entry(&cleaned, "oauthTokenInfoSentinelKey").unwrap();
        assert_eq!(cleaned, other_entry);
    }

    #[test]
    fn consumer_email_auto_clears_gcp_tos_flag() {
        let personal =
            create_oauth_info("a", "r", 1_900_000_000, true, None, Some("alice@gmail.com"));
        let corp = create_oauth_info(
            "a",
            "r",
            1_900_000_000,
            true,
            None,
            Some("alice@corp.example.com"),
        );
        // Field 6 (tag = 0x30, value = 1) should be omitted for @gmail.com and present for corp.
        assert!(corp.len() > personal.len());
        assert!(corp.ends_with(&[0x30, 0x01]));
        assert!(!personal.ends_with(&[0x30, 0x01]));
    }
}
