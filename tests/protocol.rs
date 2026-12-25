use wiflyly::discovery::{decode_packet, encode_packet, DiscoveryPayload, PacketType};
use wiflyly::pairing::{b64_decode, compute_commitment, compute_sas_code};

#[test]
fn discovery_packet_roundtrip() {
    let payload = DiscoveryPayload {
        id: "abc123fingerprint".into(),
        name: "Desk PC".into(),
        os: "windows".into(),
        port: 47820,
    };
    let encoded = encode_packet(PacketType::Query, &payload).unwrap();
    assert_eq!(&encoded[0..4], b"WFLY");
    assert_eq!(encoded[4], 0x01);
    assert_eq!(encoded[5], 1);

    let (pkt_type, decoded) = decode_packet(&encoded).unwrap();
    assert_eq!(pkt_type, PacketType::Query);
    assert_eq!(decoded.id, payload.id);
    assert_eq!(decoded.port, 47820);
}

/// These are the exact vectors Android asserts in
/// `app/src/test/java/com/wiflyly/ProtocolTest.kt`. If either value ever changes,
/// the two apps can no longer pair.
#[test]
fn android_interop_vectors() {
    let fp_a = [0x01u8; 32];
    let fp_b = [0x02u8; 32];
    let n_a = [0x03u8; 32];
    let n_b = [0x04u8; 32];

    assert_eq!(
        compute_commitment(&fp_a, &n_a),
        "R9ld5PvLcO91XWou3ue5jhfqjqOlgDJk7uHPlIZD9IY"
    );
    assert_eq!(compute_sas_code(&fp_a, &fp_b, &n_a, &n_b), "4807");
}

#[test]
fn base64url_values_are_hashed_as_raw_bytes() {
    let raw = b64_decode("R9ld5PvLcO91XWou3ue5jhfqjqOlgDJk7uHPlIZD9IY").unwrap();
    assert_eq!(raw.len(), 32);
    assert!(b64_decode("not valid base64!").is_err());
}
