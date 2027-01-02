use omnibuf::opaque::LazyFieldDir;
use omnibuf::wire::{
    Encoder, WIRE_ARRAY, WIRE_BOOL_FALSE, WIRE_MAP, WIRE_SUB_MSG, WIRE_UINT, append_varint,
    parse_array_header_typed, parse_map_header, read_sub_msg, read_tag_at, read_uint,
    read_varint_at, validate_message, validate_value,
};
use omnibuf::{Error, MAX_NESTING_DEPTH};

fn push_len_prefixed_field(buf: &mut Vec<u8>, field_num: u32, wire_type: u8, body: &[u8]) {
    let tag = (u64::from(field_num) << 4) | u64::from(wire_type & 0x0F);
    append_varint(buf, tag);
    append_varint(buf, body.len() as u64);
    buf.extend_from_slice(body);
}

fn wrap_field(field_num: u32, wire_type: u8, body: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    push_len_prefixed_field(&mut buf, field_num, wire_type, body);
    buf
}

// M01: wire.rs read_varint_at_opt must reject reserved 9-byte varint markers
// (first byte non-zero with low 3 bits == 000: 0x08, 0x10, ..., 0xF8).
#[test]
fn m01_reserved_varint_markers_rejected() {
    for k in 1u8..=31 {
        let marker = k << 3;
        let varint_buf = [marker, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(
            read_varint_at(&varint_buf, 0).is_err(),
            "read_varint_at must reject reserved marker 0x{marker:02x}"
        );

        let array_body = [WIRE_UINT, marker, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(
            parse_array_header_typed(&array_body, WIRE_UINT).is_none(),
            "parse_array_header_typed must reject reserved marker 0x{marker:02x}"
        );
    }
}

// M10 & M11: validate_message_with_max_depth & read_tag_at must reject
// field_num == 536_870_912 (MAX_FIELD_NUMBER + 1) encoded as a 9-byte varint tag.
#[test]
fn m10_m11_field_number_above_max_rejected() {
    let tag: u64 = (536_870_912u64 << 4) | u64::from(WIRE_BOOL_FALSE);
    let mut pkt = Vec::with_capacity(9);
    pkt.push(0x00);
    pkt.extend_from_slice(&tag.to_le_bytes());

    assert!(validate_message(&pkt, 0).is_err());
    assert!(read_tag_at(&pkt, 0).is_none());
}

// M12: read_sub_msg_merged must validate each WireSubMsg segment independently
// so a truncated field in segment 1 cannot fuse with bytes from segment 2.
#[test]
fn m12_merged_sub_msg_rejects_cross_boundary_truncation() {
    let mut seg1 = Encoder::new(4);
    seg1.write_tag(1, WIRE_UINT);
    let seg1_bytes = seg1.into_vec();

    // A single byte that would complete seg1's WIRE_UINT if blindly concatenated.
    let seg2_bytes = [0x01u8];

    let mut pkt = Vec::new();
    push_len_prefixed_field(&mut pkt, 1, WIRE_SUB_MSG, &seg1_bytes);
    push_len_prefixed_field(&mut pkt, 1, WIRE_SUB_MSG, &seg2_bytes);

    assert!(read_sub_msg(&pkt, 1).is_none());
}

// M09 & M13: validate_array_body & validate_container_entry must reject
// invalid bool byte 0x02 inside WireArray(WIRE_BOOL_FALSE) and WireMap(WIRE_BOOL_FALSE, WIRE_UINT).
#[test]
fn m09_m13_invalid_bool_byte_in_array_and_map() {
    // WireArray(WIRE_BOOL_FALSE): elem_wt, count=1 (0x03), invalid bool byte 0x02
    let arr_body = [WIRE_BOOL_FALSE, 0x03, 0x02];
    let arr_pkt = wrap_field(1, WIRE_ARRAY, &arr_body);
    assert!(validate_message(&arr_pkt, 0).is_err());

    // WireMap(WIRE_BOOL_FALSE, WIRE_UINT): key_wt, val_wt, count=1 (0x03), key=0x02, val=1 (0x03)
    let map_body = [WIRE_BOOL_FALSE, WIRE_UINT, 0x03, 0x02, 0x03];
    let map_pkt = wrap_field(1, WIRE_MAP, &map_body);
    assert!(validate_message(&map_pkt, 0).is_err());
}

// M04, M05, M08: parse_map_header & validate_value_with_max_depth must reject
// trailing bytes on empty maps, insufficient bytes for map count, and trailing bytes after entries.
#[test]
fn m04_m05_m08_map_header_and_trailing_bytes() {
    // M04: count=0 (0x01) with 1 trailing byte [0x01]
    let empty_with_trailing = [WIRE_UINT, WIRE_UINT, 0x01, 0x01];
    assert!(parse_map_header(&empty_with_trailing).is_none());
    let pkt_empty_trailing = wrap_field(1, WIRE_MAP, &empty_with_trailing);
    assert!(validate_message(&pkt_empty_trailing, 0).is_err());

    // M05: count=2 (0x05) with only 3 remaining bytes [0x01, 0x01, 0x01]
    let short_map = [WIRE_UINT, WIRE_UINT, 0x05, 0x01, 0x01, 0x01];
    assert!(parse_map_header(&short_map).is_none());

    // M08: count=1 (0x03), valid entry [0x01, 0x01], plus 1 trailing byte [0x00]
    let trailing_after_entry = [WIRE_UINT, WIRE_UINT, 0x03, 0x01, 0x01, 0x00];
    let pkt_trailing_entry = wrap_field(1, WIRE_MAP, &trailing_after_entry);
    assert!(validate_message(&pkt_trailing_entry, 0).is_err());
}

// M06 & M07: validate_value_with_max_depth must enforce depth limit on empty
// WIRE_ARRAY and empty WIRE_MAP at depth == MAX_NESTING_DEPTH.
#[test]
fn m06_m07_empty_array_and_map_at_max_nesting_depth() {
    // Empty WIRE_ARRAY value: len=2 (0x05), body=[WIRE_UINT, count=0 (0x01)]
    let empty_arr_val = [0x05, WIRE_UINT, 0x01];
    assert!(matches!(
        validate_value(&empty_arr_val, 0, WIRE_ARRAY, MAX_NESTING_DEPTH),
        Err(Error::DepthLimitExceeded(_))
    ));

    // Empty WIRE_MAP value: len=3 (0x07), body=[WIRE_UINT, WIRE_UINT, count=0 (0x01)]
    let empty_map_val = [0x07, WIRE_UINT, WIRE_UINT, 0x01];
    assert!(matches!(
        validate_value(&empty_map_val, 0, WIRE_MAP, MAX_NESTING_DEPTH),
        Err(Error::DepthLimitExceeded(_))
    ));
}

// M14 & M15: opaque::FieldDir multi_wt_mask and dup_sub_msg_mask must handle
// repeated fields with different wire types and duplicate WIRE_SUB_MSG occurrences
// after LazyFieldDir populates its FieldDir index (3+ reads).
#[test]
fn m14_m15_opaque_multi_wt_and_dup_sub_msg() {
    // M14: field #1 as WIRE_UINT(42) followed by field #1 as WIRE_STRING("hi")
    let mut enc = Encoder::new(16);
    enc.write_uint(1, 42);
    enc.write_string(1, "hi");
    let pkt = enc.into_vec();

    let dir = LazyFieldDir::new();
    // 1st and 2nd reads use linear scan; 3rd+ reads populate and query FieldDir.
    assert_eq!(dir.read_uint(&pkt, 1), Some(42));
    assert_eq!(dir.read_str(&pkt, 1), Some("hi"));
    assert_eq!(dir.read_uint(&pkt, 1), Some(42));
    assert_eq!(dir.read_str(&pkt, 1), Some("hi"));

    // M15: two WIRE_SUB_MSG occurrences for field #1 (sub-field #1 = 11, sub-field #2 = 22)
    let mut sub1 = Encoder::new(8);
    sub1.write_uint(1, 11);
    let sub1 = sub1.into_vec();

    let mut sub2 = Encoder::new(8);
    sub2.write_uint(2, 22);
    let sub2 = sub2.into_vec();

    let mut pkt = Vec::new();
    push_len_prefixed_field(&mut pkt, 1, WIRE_SUB_MSG, &sub1);
    push_len_prefixed_field(&mut pkt, 1, WIRE_SUB_MSG, &sub2);

    let dir = LazyFieldDir::new();
    // Trigger FieldDir::scan on the 3rd read and verify merged sub-message bytes.
    for _ in 0..4 {
        let merged = dir.read_sub_msg(&pkt, 1).expect("merged sub_msg");
        assert_eq!(read_uint(&merged, 1), Some(11));
        assert_eq!(read_uint(&merged, 2), Some(22));
    }
}
