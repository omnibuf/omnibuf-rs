use std::collections::{BTreeMap, HashMap};

use omnibuf::blind::{
    BlindValue, DecodeBlindOptions, decode_blind_with_options, encode_base64, stringify_blind_json,
};
use omnibuf::error::Error;
use omnibuf::field0::{SchemaMeta, decode_schema_meta, merge_schema_meta, validate_field0};
use omnibuf::opaque::{LazyFieldDir, append_packet, try_append_packet};
use omnibuf::wire::{
    self, Decoder, Encoder, MAX_NESTING_DEPTH, WIRE_ARRAY, WIRE_BOOL_FALSE, WIRE_BOOL_TRUE,
    WIRE_BYTES, WIRE_FIXED32, WIRE_FIXED64, WIRE_MAP, WIRE_STRING, WIRE_SUB_MSG, WIRE_UINT,
    append_tag, append_varint, backpatch_container_len_4b, backpatch_container_len_9b,
    count_sub_msg_arr_elems, encode_btree_map_string_uint, encode_map_string_uint, fast_skip_value,
    grow_capacity, locate_field_mask, lookup_map_string_str, next_container_field,
    read_arr_nested_str, read_len_slice, read_nested_str, read_str_slice, read_string_arr,
    read_uint32_arr, skip_value, skip_value_opt, validate_utf8, write_bool_tagged,
    write_bytes_tagged, write_fixed_tagged, write_varint_tagged,
};

fn tag1(field_num: u32, wt: u8) -> u8 {
    let mut b = Vec::new();
    append_tag(&mut b, field_num, wt);
    assert_eq!(b.len(), 1);
    b[0]
}

fn tag2(field_num: u32, wt: u8) -> u16 {
    let mut b = Vec::new();
    append_tag(&mut b, field_num, wt);
    assert_eq!(b.len(), 2);
    u16::from_le_bytes([b[0], b[1]])
}

#[test]
fn error_display_and_core_error_paths() {
    let parse_err = Error::parse("bad frame");
    assert_eq!(parse_err.to_string(), "omnibuf: bad frame");

    let ser_err = Error::serialize("bad value");
    assert_eq!(ser_err.to_string(), "omnibuf: bad value");

    let utf8_err = Error::InvalidUtf8;
    assert_eq!(utf8_err.to_string(), "omnibuf: invalid UTF-8 in WireString");

    let depth_err = Error::DepthLimitExceeded(MAX_NESTING_DEPTH + 1);
    assert!(depth_err.to_string().contains("exceeds MAX_NESTING_DEPTH"));

    // Decoder::with_depth_and_alloc rejects depth > MAX_NESTING_DEPTH.
    assert_eq!(
        Decoder::with_depth_and_alloc(&[], MAX_NESTING_DEPTH + 1, 1024).unwrap_err(),
        Error::DepthLimitExceeded(MAX_NESTING_DEPTH + 1)
    );

    // Decoder::charge_alloc enforces remaining budget.
    let mut dec = Decoder::with_depth_and_alloc(&[], 0, 16).unwrap();
    dec.charge_alloc(10).unwrap();
    dec.charge_alloc(6).unwrap();
    assert!(dec.charge_alloc(1).is_err());

    // validate_utf8 and read_str_slice return InvalidUtf8 on invalid bytes.
    assert_eq!(
        validate_utf8(&[0xff, 0xfe]).unwrap_err(),
        Error::InvalidUtf8
    );
    assert_eq!(validate_utf8(b"hello").unwrap(), "hello");

    let mut invalid_str_buf = Vec::new();
    append_varint(&mut invalid_str_buf, 2);
    invalid_str_buf.extend_from_slice(&[0xff, 0xfe]);
    assert_eq!(
        read_str_slice(&invalid_str_buf, 0).unwrap_err(),
        Error::InvalidUtf8
    );

    // Truncated length-prefixed slice and min_len violation.
    let mut trunc = Vec::new();
    append_varint(&mut trunc, 10);
    trunc.extend_from_slice(&[1, 2, 3]);
    assert!(read_len_slice(&trunc, 0, 0).is_err());

    let mut short = Vec::new();
    append_varint(&mut short, 2);
    short.extend_from_slice(&[1, 2]);
    assert!(read_len_slice(&short, 0, 3).is_err());
    assert_eq!(read_len_slice(&short, 0, 2).unwrap(), (&[1u8, 2][..], 3));
}

#[test]
fn encoder_low_level_and_tagged_writers() {
    let mut enc = Encoder::from_vec(Vec::with_capacity(64));
    enc.write_raw(&[]);
    enc.buf_mut().reserve(16);

    // Tagged writers
    write_varint_tagged(enc.buf_mut(), [tag1(1, WIRE_UINT)], 300);
    write_bool_tagged(
        enc.buf_mut(),
        [tag1(2, WIRE_BOOL_FALSE)],
        [tag1(2, WIRE_BOOL_TRUE)],
        true,
    );
    write_bool_tagged(
        enc.buf_mut(),
        [tag1(3, WIRE_BOOL_FALSE)],
        [tag1(3, WIRE_BOOL_TRUE)],
        false,
    );
    write_fixed_tagged(enc.buf_mut(), [tag1(4, WIRE_FIXED32)], 42u32.to_le_bytes());
    write_bytes_tagged(enc.buf_mut(), [tag1(5, WIRE_BYTES)], b"payload");

    // begin_container + end_container
    enc.write_tag(6, WIRE_SUB_MSG);
    enc.begin_container();
    enc.write_string(1, "nested");
    enc.end_container();

    let pkt = enc.into_vec();
    assert_eq!(read_nested_str(&pkt, 6, 1), Some("nested"));

    // grow_capacity edge cases
    assert!(grow_capacity(0, 1) >= 1);
    assert!(grow_capacity(16, 100) >= 100);
    assert!(grow_capacity(64, 32) >= 64);
}

#[test]
fn backpatch_container_len_4b_and_9b_large_containers() {
    // 4-byte backpatch with >16KiB payload
    let mut buf4 = Vec::new();
    append_tag(&mut buf4, 1, WIRE_SUB_MSG);
    let len_pos4 = buf4.len();
    buf4.extend_from_slice(&[0u8; 4]);
    let payload4 = vec![b'a'; 20_000];
    append_tag(&mut buf4, 1, WIRE_BYTES);
    append_varint(&mut buf4, payload4.len() as u64);
    buf4.extend_from_slice(&payload4);
    backpatch_container_len_4b(&mut buf4, len_pos4);

    let (val4, _) = wire::locate_field(&buf4, 1).unwrap();
    let (body4, _) = read_len_slice(val4, 0, 0).unwrap();
    assert_eq!(wire::read_bytes(body4, 1), Some(payload4.as_slice()));

    // 9-byte backpatch with >16KiB payload
    let mut buf9 = Vec::new();
    append_tag(&mut buf9, 1, WIRE_SUB_MSG);
    let len_pos9 = buf9.len();
    buf9.extend_from_slice(&[0u8; 9]);
    let payload9 = vec![b'b'; 20_000];
    append_tag(&mut buf9, 1, WIRE_BYTES);
    append_varint(&mut buf9, payload9.len() as u64);
    buf9.extend_from_slice(&payload9);
    backpatch_container_len_9b(&mut buf9, len_pos9);

    let (val9, _) = wire::locate_field(&buf9, 1).unwrap();
    let (body9, _) = read_len_slice(val9, 0, 0).unwrap();
    assert_eq!(wire::read_bytes(body9, 1), Some(payload9.as_slice()));
}

#[test]
fn decoder_consume_tags_next_raw_tag_and_skip_field0() {
    let mut enc = Encoder::new(64);
    // Emit Field #0 schema meta first.
    let mut meta = SchemaMeta {
        type_name: "TestMsg".into(),
        ..SchemaMeta::default()
    };
    meta.fields.insert(1, "flag1".into());
    meta.append_field0(enc.buf_mut()).unwrap();

    // 1-byte tag (field 1, bool true)
    enc.write_bool(1, true);
    // 1-byte tag (field 2, uint)
    enc.write_uint(2, 77);
    // 2-byte tag (field 100, bool false)
    enc.write_bool(100, false);
    // 2-byte tag (field 101, uint)
    enc.write_uint(101, 99);

    let pkt = enc.into_vec();
    let mut dec = Decoder::new(&pkt);
    // Read Field #0 tag via next_raw_tag, then skip its payload via skip_field0.
    let f0_raw_tag = dec.next_raw_tag().unwrap().unwrap();
    assert_eq!(f0_raw_tag, WIRE_SUB_MSG as u64);
    dec.skip_field0().unwrap();

    let t1_false = tag1(1, WIRE_BOOL_FALSE);
    let t1_true = tag1(1, WIRE_BOOL_TRUE);
    assert_eq!(dec.consume_bool_tag1(t1_false, t1_true), Some(true));
    assert_eq!(dec.consume_bool_tag1(t1_false, t1_true), None);

    assert!(dec.consume_tag1(tag1(2, WIRE_UINT)));
    assert_eq!(dec.read_uint().unwrap(), 77);

    assert_eq!(
        dec.consume_bool_tag2(tag2(100, WIRE_BOOL_FALSE), tag2(100, WIRE_BOOL_TRUE)),
        Some(false)
    );

    assert!(dec.consume_tag2(tag2(101, WIRE_UINT)));
    assert_eq!(dec.read_uint().unwrap(), 99);

    assert_eq!(dec.next_raw_tag().unwrap(), None);
}

#[test]
fn wire_skip_helpers_and_random_access_readers() {
    let mut enc = Encoder::new(256);
    // Field 1: string array
    enc.write_tag(1, WIRE_ARRAY);
    enc.begin_container();
    enc.buf_mut().push(WIRE_STRING);
    append_varint(enc.buf_mut(), 2);
    append_varint(enc.buf_mut(), 3);
    enc.write_raw(b"foo");
    append_varint(enc.buf_mut(), 3);
    enc.write_raw(b"bar");
    enc.end_container();

    // Field 2: uint32 array
    enc.write_tag(2, WIRE_ARRAY);
    enc.begin_container();
    enc.buf_mut().push(WIRE_UINT);
    append_varint(enc.buf_mut(), 3);
    append_varint(enc.buf_mut(), 10);
    append_varint(enc.buf_mut(), 20);
    append_varint(enc.buf_mut(), 30);
    enc.end_container();

    // Field 3: sub-message array with nested string at field 1
    enc.write_tag(3, WIRE_ARRAY);
    enc.begin_container();
    enc.buf_mut().push(WIRE_SUB_MSG);
    append_varint(enc.buf_mut(), 2);
    for s in ["first", "second"] {
        let mut sub = Encoder::new(32);
        sub.write_string(1, s);
        let sb = sub.into_vec();
        append_varint(enc.buf_mut(), sb.len() as u64);
        enc.write_raw(&sb);
    }
    enc.end_container();

    // Field 4: map<string, string>
    enc.write_tag(4, WIRE_MAP);
    enc.begin_container();
    enc.buf_mut().extend_from_slice(&[WIRE_STRING, WIRE_STRING]);
    append_varint(enc.buf_mut(), 2);
    for (k, v) in [("k1", "v1"), ("k2", "v2")] {
        append_varint(enc.buf_mut(), k.len() as u64);
        enc.write_raw(k.as_bytes());
        append_varint(enc.buf_mut(), v.len() as u64);
        enc.write_raw(v.as_bytes());
    }
    enc.end_container();

    // Field 5: map<string, uint64> via encode_map_string_uint
    let mut hmap = HashMap::new();
    hmap.insert("alpha".to_string(), 1u64);
    hmap.insert("beta".to_string(), 2u64);
    enc.write_tag(5, WIRE_MAP);
    encode_map_string_uint(enc.buf_mut(), &hmap, true);

    // Field 6: map<string, uint64> via encode_btree_map_string_uint
    let mut bmap = BTreeMap::new();
    bmap.insert("gamma".to_string(), 3u64);
    bmap.insert("delta".to_string(), 4u64);
    enc.write_tag(6, WIRE_MAP);
    encode_btree_map_string_uint(enc.buf_mut(), &bmap);

    let pkt = enc.into_vec();

    assert_eq!(read_string_arr(&pkt, 1), Some(vec!["foo", "bar"]));
    assert_eq!(read_uint32_arr(&pkt, 2), Some(vec![10, 20, 30]));
    assert_eq!(read_arr_nested_str(&pkt, 3, 0, 1), Some("first"));
    assert_eq!(read_arr_nested_str(&pkt, 3, 1, 1), Some("second"));
    assert_eq!(read_arr_nested_str(&pkt, 3, 2, 1), None);
    assert_eq!(lookup_map_string_str(&pkt, 4, "k1"), Some("v1"));
    assert_eq!(lookup_map_string_str(&pkt, 4, "k2"), Some("v2"));
    assert_eq!(lookup_map_string_str(&pkt, 4, "missing"), None);

    // count_sub_msg_arr_elems
    let (arr3_val, _) = wire::locate_field(&pkt, 3).unwrap();
    let (arr3_body, _) = read_len_slice(arr3_val, 0, 0).unwrap();
    assert_eq!(count_sub_msg_arr_elems(arr3_body), Some(2));

    // locate_field_mask & next_container_field
    let mask = (1u16 << WIRE_MAP) | (1u16 << WIRE_ARRAY);
    let (_, wt5) = locate_field_mask(&pkt, 5, mask).unwrap();
    assert_eq!(wt5, WIRE_MAP);
    assert!(locate_field_mask(&pkt, 5, 1u16 << WIRE_UINT).is_none());

    let (body6, next_pos) = next_container_field(&pkt, 0, 6, WIRE_MAP, 1, false)
        .0
        .unwrap();
    assert!(!body6.is_empty());
    assert!(next_pos <= pkt.len());

    // fast_skip_value, skip_value_opt, skip_value across wire types + invalid cases
    let mut skip_buf = Vec::new();
    append_varint(&mut skip_buf, 12345);
    assert_eq!(
        fast_skip_value(&skip_buf, 0, WIRE_UINT),
        Some(skip_buf.len())
    );
    assert_eq!(
        skip_value_opt(&skip_buf, 0, WIRE_UINT),
        Some(skip_buf.len())
    );
    assert_eq!(skip_value(&skip_buf, 0, WIRE_UINT).unwrap(), skip_buf.len());
    assert_eq!(fast_skip_value(&[], 0, WIRE_BOOL_TRUE), Some(0));
    assert_eq!(skip_value(&[0u8; 4], 0, WIRE_FIXED32).unwrap(), 4);
    assert_eq!(skip_value(&[0u8; 8], 0, WIRE_FIXED64).unwrap(), 8);
    assert!(skip_value(&[0u8; 3], 0, WIRE_FIXED32).is_err());
    assert_eq!(fast_skip_value(&[0u8; 3], 0, WIRE_FIXED32), None);
    assert_eq!(skip_value_opt(&[0u8; 3], 0, WIRE_FIXED32), None);
}

#[test]
fn opaque_append_packet_and_lazy_field_dir_helpers() {
    let mut enc = Encoder::new(64);
    enc.write_uint(1, 42);
    enc.write_tag(2, WIRE_SUB_MSG);
    enc.begin_container();
    enc.write_string(1, "inner");
    enc.end_container();
    let pkt = enc.into_vec();

    // append_packet & try_append_packet
    let mut dst = Vec::new();
    append_packet(&mut dst, &pkt);
    assert_eq!(dst, pkt);

    let mut dst2 = Vec::new();
    try_append_packet(&mut dst2, &pkt).unwrap();
    assert_eq!(dst2, pkt);

    // Truncated packet fails try_append_packet
    let bad = vec![tag1(1, WIRE_STRING), 20, b'a'];
    assert!(try_append_packet(&mut dst2, &bad).is_err());

    // LazyFieldDir::locate_mask and has_sub_msg
    let dir = LazyFieldDir::default();
    let (_, wt1) = dir.locate_mask(&pkt, 1, 1u16 << WIRE_UINT).unwrap();
    assert_eq!(wt1, WIRE_UINT);
    assert!(dir.locate_mask(&pkt, 1, 1u16 << WIRE_STRING).is_none());
    assert!(dir.has_sub_msg(&pkt, 2));
    assert!(!dir.has_sub_msg(&pkt, 1));
    assert!(!dir.has_sub_msg(&pkt, 99));
}

#[test]
fn field0_schema_meta_merge_decode_and_validate() {
    let mut base = SchemaMeta {
        type_name: "Base".into(),
        ..SchemaMeta::default()
    };
    base.fields.insert(1, "id".into());
    let mut child_a = SchemaMeta {
        type_name: "Child".into(),
        ..SchemaMeta::default()
    };
    child_a.fields.insert(1, "x".into());
    base.children.insert(2, child_a);

    let mut overlay = SchemaMeta {
        type_name: "Overlay".into(),
        ..SchemaMeta::default()
    };
    overlay.fields.insert(3, "extra".into());
    let mut child_b = SchemaMeta {
        type_name: "Child".into(),
        ..SchemaMeta::default()
    };
    child_b.fields.insert(2, "y".into());
    overlay.children.insert(2, child_b);

    let merged = merge_schema_meta(Some(base), overlay.clone());
    assert_eq!(merged.type_name, "Overlay");
    assert_eq!(merged.fields.get(&1).map(String::as_str), Some("id"));
    assert_eq!(merged.fields.get(&3).map(String::as_str), Some("extra"));
    let merged_child = merged.children.get(&2).unwrap();
    assert_eq!(merged_child.fields.get(&1).map(String::as_str), Some("x"));
    assert_eq!(merged_child.fields.get(&2).map(String::as_str), Some("y"));

    // merge_schema_meta with None base returns next directly.
    let from_none = merge_schema_meta(None, overlay.clone());
    assert_eq!(from_none, overlay);

    // decode_schema_meta roundtrip + depth limit
    let f0_with_tag = merged.encode_field0().unwrap();
    // Skip the leading Field #0 tag byte (field 0, WIRE_SUB_MSG) and length prefix to get raw body.
    let (f0_val, _) = wire::locate_field(&f0_with_tag, 0).unwrap();
    let (f0_body, _) = read_len_slice(f0_val, 0, 0).unwrap();
    let decoded = decode_schema_meta(f0_body, 0).unwrap();
    assert_eq!(decoded, merged);
    assert_eq!(
        decode_schema_meta(f0_body, MAX_NESTING_DEPTH + 1).unwrap_err(),
        Error::DepthLimitExceeded(MAX_NESTING_DEPTH + 1)
    );

    // validate_field0 on valid and invalid Field #0 (expects position right after Field #0 tag)
    let after_tag = 1;
    assert_eq!(
        validate_field0(&f0_with_tag, after_tag, 0).unwrap(),
        f0_with_tag.len()
    );
    assert_eq!(
        validate_field0(&f0_with_tag, after_tag, MAX_NESTING_DEPTH).unwrap_err(),
        Error::DepthLimitExceeded(MAX_NESTING_DEPTH + 1)
    );
    assert!(validate_field0(&[0xff], 0, 0).is_err());
}

#[test]
fn blind_encode_base64_options_and_stringify_json() {
    assert_eq!(encode_base64(b""), "");
    assert_eq!(encode_base64(b"f"), "Zg==");
    assert_eq!(encode_base64(b"fo"), "Zm8=");
    assert_eq!(encode_base64(b"foo"), "Zm9v");
    assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");

    // decode_blind_with_options with external schema overlay
    let mut enc = Encoder::new(64);
    enc.write_uint(1, 123);
    enc.write_float64(2, f64::NAN);
    enc.write_float64(3, f64::INFINITY);
    enc.write_float64(4, f64::NEG_INFINITY);
    let pkt = enc.into_vec();

    let mut schema = SchemaMeta {
        type_name: "Metrics".into(),
        ..SchemaMeta::default()
    };
    schema.fields.insert(1, "count".into());
    schema.fields.insert(2, "nan_val".into());
    schema.fields.insert(3, "inf_val".into());
    schema.fields.insert(4, "ninf_val".into());

    let map = decode_blind_with_options(
        &pkt,
        DecodeBlindOptions {
            inherited_schema: Some(&schema),
            ..DecodeBlindOptions::default()
        },
    )
    .unwrap();
    assert_eq!(map.get("count"), Some(&BlindValue::Uint(123)));

    // fallback_on_non_finite = true returns "{}" when NaN/Infinity is present.
    assert_eq!(stringify_blind_json(&map, Some(2), true), "{}");

    // fallback_on_non_finite = false emits null for non-finite floats and pretty-prints.
    let pretty = stringify_blind_json(&map, Some(2), false);
    assert!(pretty.contains("\"count\": 123"));
    assert!(pretty.contains("\"nan_val\": null"));
    assert!(pretty.contains("\"inf_val\": null"));
    assert!(pretty.contains("\"ninf_val\": null"));

    let compact = stringify_blind_json(&map, None, false);
    assert!(compact.contains("\"nan_val\":null"));
}

#[test]
fn message_borrowed_and_top_level_option_helpers() {
    use omnibuf::{
        DecodeBorrowed, DecodeOptions, decode_into_borrowed, decode_into_borrowed_with_options,
        from_slice_borrowed_with_options,
    };

    #[derive(Debug, Default, PartialEq)]
    struct BorrowedRec<'a> {
        id: u32,
        label: &'a str,
        raw: &'a [u8],
    }

    impl<'de> DecodeBorrowed<'de> for BorrowedRec<'de> {
        fn decode_omnibuf_borrowed_at_depth(
            &mut self,
            data: &'de [u8],
            depth: usize,
            merge: bool,
        ) -> omnibuf::Result<()> {
            if !merge {
                *self = Self::default();
            }
            let mut dec = Decoder::with_depth_and_alloc(data, depth, usize::MAX)?;
            while let Some((field_num, wt)) = dec.next_tag()? {
                match (field_num, wt) {
                    (1, WIRE_UINT) => self.id = dec.read_uint()? as u32,
                    (2, WIRE_STRING) => self.label = dec.read_str()?,
                    (3, WIRE_BYTES) => self.raw = dec.read_bytes()?,
                    _ => dec.skip_unknown(field_num, wt)?,
                }
            }
            Ok(())
        }
    }

    let mut enc = Encoder::new(64);
    enc.write_uint(1, 7);
    enc.write_string(2, "hello-borrowed");
    enc.write_bytes(3, b"\x01\x02\x03");
    let pkt = enc.into_vec();

    let expected = BorrowedRec {
        id: 7,
        label: "hello-borrowed",
        raw: b"\x01\x02\x03",
    };

    let decoded: BorrowedRec<'_> =
        from_slice_borrowed_with_options(&pkt, DecodeOptions::default()).unwrap();
    assert_eq!(decoded, expected);

    let mut reused = BorrowedRec::default();
    decode_into_borrowed(&pkt, &mut reused).unwrap();
    assert_eq!(reused, expected);

    let mut reused2 = BorrowedRec::default();
    decode_into_borrowed_with_options(&pkt, &mut reused2, DecodeOptions::default()).unwrap();
    assert_eq!(reused2, expected);
}
