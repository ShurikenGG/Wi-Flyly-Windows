use wiflyly::discovery::{decode_packet, encode_packet, DiscoveryPayload, PacketType};
use wiflyly::pairing::{compute_commitment, compute_sas_code};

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

#[test]
fn sas_code_is_deterministic_4_digits() {
    let commit = compute_commitment("fpA", "nonceA");
    assert!(!commit.is_empty());

    let code = compute_sas_code("fpA", "fpB", "nonceA", "nonceB");
    assert_eq!(code.len(), 4);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
}
