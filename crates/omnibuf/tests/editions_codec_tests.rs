#![cfg(any(feature = "buffa", feature = "prost"))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "omnibuf_codec_editions_{prefix}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn compile_fds(files: &[(&str, &str)], targets: &[&str]) -> Vec<u8> {
    let tmp = TempDir::new("fds");
    for (name, content) in files {
        fs::write(tmp.path().join(name), content).unwrap();
    }
    let out_pb = tmp.path().join("out.pb");
    let mut cmd = Command::new("protoc");
    cmd.arg("-I")
        .arg(tmp.path())
        .arg("--include_imports")
        .arg("-o")
        .arg(&out_pb);
    for t in targets {
        cmd.arg(tmp.path().join(t));
    }
    let out = cmd.output().expect("failed to execute protoc");
    assert!(
        out.status.success(),
        "protoc failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    fs::read(out_pb).expect("read FileDescriptorSet bytes")
}

#[cfg(feature = "buffa")]
mod buffa_editions_tests {
    use std::sync::Arc;

    use buffa::Message as _;
    use buffa_descriptor::generated::descriptor::{
        DescriptorProto, Edition, FieldDescriptorProto, FileDescriptorProto, FileDescriptorSet,
        field_descriptor_proto::{Label, Type},
    };
    use buffa_descriptor::{
        DescriptorPool, DynamicMessage, MapKey, MapValue, ReflectMessage, ReflectMessageMut, Value,
        ValueRef,
    };
    use omnibuf::buffa_codec::{
        decode_buffa, decode_buffa_dynamic, decode_buffa_into, encode_buffa, encode_buffa_dynamic,
        field_default_value, get_buffa_field_or_default, schema_meta_from_buffa_name,
    };
    use omnibuf::wire::{Decoder, WIRE_SINT};
    use omnibuf::{EncodeOptions, decode_blind_json};

    use super::compile_fds;

    #[test]
    fn buffa_codec_supports_editions_2023_2024_and_2026_roundtrip_and_delimited() {
        let schemas: &[(&str, &str, &str)] = &[
            (
                "e2023.proto",
                "ed23.Rec",
                r#"edition = "2023";
package ed23;
enum Color {
  COLOR_UNSPECIFIED = 0;
  COLOR_BLUE = 1;
}
message Child {
  int32 x = 1 [default = 0];
}
message Rec {
  int32 exp_i32 = 1 [default = 0];
  bool exp_bool = 2 [default = false];
  string exp_str = 3 [default = ""];
  bytes exp_bytes = 4 [default = ""];
  Color exp_color = 5 [default = COLOR_UNSPECIFIED];
  int32 imp_i32 = 6 [features.field_presence = IMPLICIT];
  repeated int32 packed_arr = 7 [features.repeated_field_encoding = PACKED];
  repeated int32 expanded_arr = 8 [features.repeated_field_encoding = EXPANDED];
  map<string, int32> scores = 9;
  Child delim_child = 10 [features.message_encoding = DELIMITED];
  repeated Child delim_list = 11 [features.message_encoding = DELIMITED];
  oneof choice {
    int32 oneof_i32 = 12;
    bool oneof_bool = 13;
  }
}
"#,
            ),
            (
                "e2024.proto",
                "ed24.Rec",
                r#"edition = "2024";
package ed24;
option features.default_symbol_visibility = STRICT;
option features.enforce_naming_style = STYLE2024;
option features.json_format = LEGACY_BEST_EFFORT;
export enum Color {
  COLOR_UNSPECIFIED = 0;
  COLOR_BLUE = 1;
}
local message Child {
  int32 x = 1;
}
export message Rec {
  int32 exp_i32 = 1;
  bool exp_bool = 2;
  string exp_str = 3;
  bytes exp_bytes = 4;
  Color exp_color = 5;
  int32 imp_i32 = 6 [features.field_presence = IMPLICIT];
  repeated int32 packed_arr = 7 [features.repeated_field_encoding = PACKED];
  repeated int32 expanded_arr = 8 [features.repeated_field_encoding = EXPANDED];
  map<string, int32> scores = 9;
  Child delim_child = 10 [features.message_encoding = DELIMITED];
  repeated Child delim_list = 11 [features.message_encoding = DELIMITED];
  oneof choice {
    int32 oneof_i32 = 12;
    bool oneof_bool = 13;
  }
}
"#,
            ),
            (
                "e2026.proto",
                "ed26.Rec",
                r#"edition = "2026";
package ed26;
option features.enforce_naming_style = STYLE2026;
export enum Color {
  COLOR_UNSPECIFIED = 0;
  COLOR_BLUE = 1;
}
local message Child {
  option features.enforce_proto_limits = PROTO_LIMITS2026;
  int32 x = 1;
}
export message Rec {
  option features.enforce_proto_limits = PROTO_LIMITS2026;
  int32 exp_i32 = 1;
  bool exp_bool = 2;
  string exp_str = 3;
  bytes exp_bytes = 4;
  Color exp_color = 5;
  int32 imp_i32 = 6 [features.field_presence = IMPLICIT];
  repeated int32 packed_arr = 7 [features.repeated_field_encoding = PACKED];
  repeated int32 expanded_arr = 8 [features.repeated_field_encoding = EXPANDED];
  map<string, int32> scores = 9;
  Child delim_child = 10 [features.message_encoding = DELIMITED];
  repeated Child delim_list = 11 [features.message_encoding = DELIMITED];
  oneof choice {
    int32 oneof_i32 = 12;
    bool oneof_bool = 13;
  }
}
"#,
            ),
        ];

        for (file_name, rec_fqn, src) in schemas {
            let fds_bytes = compile_fds(&[(file_name, src)], &[file_name]);
            let pool = Arc::new(DescriptorPool::decode(&fds_bytes).unwrap());
            let rec_idx = pool.message_index(rec_fqn).unwrap();
            let child_fqn = rec_fqn.replace("Rec", "Child");
            let child_idx = pool.message_index(&child_fqn).unwrap();
            let md = pool.message(rec_idx);
            let cmd = pool.message(child_idx);

            // SchemaMeta includes delimited children in Editions.
            let meta = schema_meta_from_buffa_name(&pool, rec_fqn).unwrap();
            assert!(
                meta.children.contains_key(&10),
                "{file_name}: SchemaMeta must include delimited singular child #10"
            );
            assert!(
                meta.children.contains_key(&11),
                "{file_name}: SchemaMeta must include delimited repeated child #11"
            );

            // Absent vs explicit zeros/false/empty.
            let empty_msg = DynamicMessage::new(Arc::clone(&pool), rec_idx);
            let wire_empty =
                encode_buffa_dynamic(&empty_msg, EncodeOptions::deterministic()).unwrap();

            let mut zero_msg = DynamicMessage::new(Arc::clone(&pool), rec_idx);
            zero_msg.set(md.field_by_name("exp_i32").unwrap(), Value::I32(0));
            zero_msg.set(md.field_by_name("exp_bool").unwrap(), Value::Bool(false));
            zero_msg.set(
                md.field_by_name("exp_str").unwrap(),
                Value::String(String::new()),
            );
            zero_msg.set(
                md.field_by_name("exp_bytes").unwrap(),
                Value::Bytes(Vec::new()),
            );
            zero_msg.set(md.field_by_name("exp_color").unwrap(), Value::EnumNumber(0));
            zero_msg.set(md.field_by_name("oneof_bool").unwrap(), Value::Bool(false));
            let wire_zero =
                encode_buffa_dynamic(&zero_msg, EncodeOptions::deterministic()).unwrap();
            assert_ne!(
                wire_empty, wire_zero,
                "{file_name}: absent vs explicit zero must differ"
            );

            let mut zero_rt = DynamicMessage::new(Arc::clone(&pool), rec_idx);
            decode_buffa_dynamic(&wire_zero, &mut zero_rt).unwrap();
            assert!(zero_rt.has(md.field_by_name("exp_i32").unwrap()));
            assert!(zero_rt.has(md.field_by_name("exp_bool").unwrap()));
            assert!(zero_rt.has(md.field_by_name("exp_str").unwrap()));
            assert!(zero_rt.has(md.field_by_name("exp_bytes").unwrap()));
            assert!(zero_rt.has(md.field_by_name("exp_color").unwrap()));
            assert!(zero_rt.has(md.field_by_name("oneof_bool").unwrap()));
            assert!(!zero_rt.has(md.field_by_name("oneof_i32").unwrap()));

            // Populated message with unknown open enum, maps, packed/expanded, delimited singular & repeated.
            let mut full = DynamicMessage::new(Arc::clone(&pool), rec_idx);
            full.set(md.field_by_name("exp_i32").unwrap(), Value::I32(-9));
            full.set(
                md.field_by_name("exp_color").unwrap(),
                Value::EnumNumber(777),
            );
            full.set(md.field_by_name("imp_i32").unwrap(), Value::I32(12));
            full.set(
                md.field_by_name("packed_arr").unwrap(),
                Value::List(vec![Value::I32(1), Value::I32(2)]),
            );
            full.set(
                md.field_by_name("expanded_arr").unwrap(),
                Value::List(vec![Value::I32(3), Value::I32(4)]),
            );
            full.set(
                md.field_by_name("scores").unwrap(),
                Value::Map(MapValue::from_entries(vec![(
                    MapKey::String("k".into()),
                    Value::I32(99),
                )])),
            );
            let mut dc = DynamicMessage::new(Arc::clone(&pool), child_idx);
            dc.set(cmd.field_by_name("x").unwrap(), Value::I32(42));
            full.set(md.field_by_name("delim_child").unwrap(), Value::Message(dc));
            let mut dl = DynamicMessage::new(Arc::clone(&pool), child_idx);
            dl.set(cmd.field_by_name("x").unwrap(), Value::I32(55));
            full.set(
                md.field_by_name("delim_list").unwrap(),
                Value::List(vec![Value::Message(dl)]),
            );
            full.set(md.field_by_name("oneof_i32").unwrap(), Value::I32(0));

            let wire_sd = encode_buffa_dynamic(&full, EncodeOptions::self_describing()).unwrap();
            let json = decode_blind_json(&wire_sd).unwrap();
            assert!(
                json.contains("\"delim_child\":{\"x\":42}"),
                "{file_name}: {json}"
            );
            assert!(json.contains("\"exp_color\":777"), "{file_name}: {json}");

            let mut rt = DynamicMessage::new(Arc::clone(&pool), rec_idx);
            decode_buffa_dynamic(&wire_sd, &mut rt).unwrap();
            assert!(matches!(
                rt.get(md.field_by_name("exp_color").unwrap()),
                ValueRef::EnumNumber(777)
            ));
            assert!(rt.has(md.field_by_name("oneof_i32").unwrap()));
            let ValueRef::Message(sub) = rt.get(md.field_by_name("delim_child").unwrap()) else {
                panic!("{file_name}: expected delim_child message");
            };
            assert!(matches!(
                sub.get(cmd.field_by_name("x").unwrap()),
                ValueRef::I32(42)
            ));
        }
    }

    #[test]
    fn buffa_codec_rejects_unsupported_editions_and_disallowed_features() {
        // 1. Unsupported edition numbers: 0, 1003, 9999 are rejected at DescriptorPool link time,
        // while EDITION_PROTO2 (998) and EDITION_PROTO3 (999) with syntax = "editions" link into
        // DescriptorPool and are rejected by buffa_codec.
        let make_edition_bytes = |raw_edition: i32| -> Vec<u8> {
            let mut file = FileDescriptorProto {
                name: Some("bad_ed.proto".into()),
                package: Some("baded".into()),
                syntax: Some("editions".into()),
                message_type: vec![DescriptorProto {
                    name: Some("M".into()),
                    field: vec![FieldDescriptorProto {
                        name: Some("x".into()),
                        number: Some(1),
                        label: Some(Label::LABEL_OPTIONAL),
                        r#type: Some(Type::TYPE_INT32),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            };
            match raw_edition {
                0 => file.edition = Some(Edition::EDITION_UNKNOWN),
                998 => file.edition = Some(Edition::EDITION_PROTO2),
                999 => file.edition = Some(Edition::EDITION_PROTO3),
                9999 => file.edition = Some(Edition::EDITION_UNSTABLE),
                other => {
                    file.__buffa_unknown_fields.push(buffa::UnknownField {
                        number: 14,
                        data: buffa::UnknownFieldData::Varint(other as u64),
                    });
                }
            }
            FileDescriptorSet {
                file: vec![file],
                ..Default::default()
            }
            .encode_to_vec()
        };

        for unsupported in [0, 1003, 9999] {
            let bytes = make_edition_bytes(unsupported);
            let pool_err = DescriptorPool::decode(&bytes).unwrap_err().to_string();
            assert!(
                pool_err.contains("edition"),
                "edition {unsupported} pool error: {pool_err}"
            );
        }

        for unsupported in [998, 999] {
            let bytes = make_edition_bytes(unsupported);
            let pool = Arc::new(DescriptorPool::decode(&bytes).unwrap());
            let idx = pool.message_index("baded.M").unwrap();
            let mut msg = DynamicMessage::new(Arc::clone(&pool), idx);
            let enc_err = encode_buffa_dynamic(&msg, EncodeOptions::default())
                .unwrap_err()
                .to_string();
            assert!(
                enc_err.contains("unsupported protobuf edition"),
                "edition {unsupported} encode error: {enc_err}"
            );
            let dec_err = decode_buffa_dynamic(&[], &mut msg).unwrap_err().to_string();
            assert!(
                dec_err.contains("unsupported protobuf edition"),
                "edition {unsupported} decode error: {dec_err}"
            );
        }

        // 2. Real protoc negative Editions schemas rejected by buffa_codec (both encode and decode).
        type NegativeCodecCase<'a> = (&'a str, &'a [(&'a str, &'a str)], &'a str, &'a str, &'a str);
        let negative_cases: &[NegativeCodecCase<'_>] = &[
            (
                "legacy_required",
                &[(
                    "req.proto",
                    r#"edition = "2023";
package neg;
message M { int32 r = 1 [features.field_presence = LEGACY_REQUIRED]; }
"#,
                )],
                "req.proto",
                "neg.M",
                "LEGACY_REQUIRED",
            ),
            (
                "utf8_none_string",
                &[(
                    "u1.proto",
                    r#"edition = "2024";
package neg;
message M { string s = 1 [features.utf8_validation = NONE]; }
"#,
                )],
                "u1.proto",
                "neg.M",
                "utf8_validation",
            ),
            (
                "utf8_none_repeated_string",
                &[(
                    "u2.proto",
                    r#"edition = "2026";
package neg;
export message M { repeated string ss = 1 [features.utf8_validation = NONE]; }
"#,
                )],
                "u2.proto",
                "neg.M",
                "utf8_validation",
            ),
            (
                "utf8_none_map_key",
                &[(
                    "u3.proto",
                    r#"edition = "2023";
package neg;
message M { map<string, int32> m = 1 [features.utf8_validation = NONE]; }
"#,
                )],
                "u3.proto",
                "neg.M",
                "utf8_validation",
            ),
            (
                "utf8_none_map_value",
                &[(
                    "u4.proto",
                    r#"edition = "2026";
package neg;
option features.utf8_validation = NONE;
export message M { map<int32, string> m = 1; }
"#,
                )],
                "u4.proto",
                "neg.M",
                "utf8_validation",
            ),
            (
                "non_option_extension",
                &[(
                    "ext.proto",
                    r#"edition = "2023";
package neg;
message M {
  int32 a = 1;
  extensions 100 to 200;
}
"#,
                )],
                "ext.proto",
                "neg.M",
                "extension",
            ),
        ];

        for (label, files, target, msg_fqn, expected) in negative_cases {
            let fds_bytes = compile_fds(files, &[target]);
            let pool = Arc::new(DescriptorPool::decode(&fds_bytes).unwrap());
            let idx = pool.message_index(msg_fqn).unwrap();
            let mut msg = DynamicMessage::new(Arc::clone(&pool), idx);
            let enc_err = encode_buffa_dynamic(&msg, EncodeOptions::default())
                .expect_err(label)
                .to_string();
            assert!(
                enc_err.contains(expected),
                "case {label} encode expected {expected:?}, got: {enc_err}"
            );
            let dec_err = decode_buffa_dynamic(&[], &mut msg)
                .expect_err(label)
                .to_string();
            assert!(
                dec_err.contains(expected),
                "case {label} decode expected {expected:?}, got: {dec_err}"
            );
        }
    }

    #[test]
    fn buffa_codec_supports_closed_enums_across_editions_and_imports() {
        let fds_bytes = compile_fds(
            &[
                (
                    "p2_closed.proto",
                    r#"syntax = "proto2";
package p2c;
enum LegacyStatus {
  LEGACY_FIRST = 10;
  LEGACY_ZERO = 0;
  LEGACY_NEG = -4;
}
"#,
                ),
                (
                    "ed_closed.proto",
                    r#"edition = "2026";
package edc;
import "p2_closed.proto";

export enum LocalClosed {
  option features.enum_type = CLOSED;
  LOCAL_FIRST = 7;
  LOCAL_SECOND = 8;
}

export enum ClosedMapVal {
  option features.enum_type = CLOSED;
  MAP_ZERO = 0;
  MAP_ONE = 1;
}

export message Holder {
  enum NestedClosed {
    option features.enum_type = CLOSED;
    NESTED_START = 42;
    NESTED_ALT = 43;
  }

  LocalClosed local_e = 1;
  LocalClosed local_explicit = 2 [default = LOCAL_SECOND];
  NestedClosed nested_e = 3;
  p2c.LegacyStatus imported_e = 4;
  repeated LocalClosed list_e = 5;
  map<string, ClosedMapVal> map_e = 6;
  oneof pick {
    LocalClosed oneof_e = 7;
  }
}
"#,
                ),
            ],
            &["ed_closed.proto"],
        );

        let pool = Arc::new(DescriptorPool::decode(&fds_bytes).unwrap());
        let idx = pool.message_index("edc.Holder").unwrap();
        let md = pool.message(idx);

        // Absent fields resolve to closed-enum first declared enumerator (non-zero) or explicit default.
        let absent = DynamicMessage::new(Arc::clone(&pool), idx);
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("local_e").unwrap()).unwrap(),
            Value::EnumNumber(7)
        );
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("local_explicit").unwrap())
                .unwrap(),
            Value::EnumNumber(8)
        );
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("nested_e").unwrap()).unwrap(),
            Value::EnumNumber(42)
        );
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("imported_e").unwrap()).unwrap(),
            Value::EnumNumber(10)
        );

        // Populated with unknown numeric values (999, -77, 888, 555) across singular, repeated, map, and oneof.
        let mut msg = DynamicMessage::new(Arc::clone(&pool), idx);
        msg.set(md.field_by_name("local_e").unwrap(), Value::EnumNumber(999));
        msg.set(
            md.field_by_name("local_explicit").unwrap(),
            Value::EnumNumber(0),
        );
        msg.set(
            md.field_by_name("nested_e").unwrap(),
            Value::EnumNumber(-77),
        );
        msg.set(
            md.field_by_name("imported_e").unwrap(),
            Value::EnumNumber(10),
        );
        msg.set(
            md.field_by_name("list_e").unwrap(),
            Value::List(vec![
                Value::EnumNumber(7),
                Value::EnumNumber(999),
                Value::EnumNumber(-12),
            ]),
        );
        msg.set(
            md.field_by_name("map_e").unwrap(),
            Value::Map(MapValue::from_entries(vec![
                (MapKey::String("known".into()), Value::EnumNumber(1)),
                (MapKey::String("unknown".into()), Value::EnumNumber(555)),
            ])),
        );
        msg.set(md.field_by_name("oneof_e").unwrap(), Value::EnumNumber(888));

        let wire = encode_buffa_dynamic(&msg, EncodeOptions::deterministic()).unwrap();

        // Verify singular closed enum encodes on the wire as WireSint.
        let mut dec = Decoder::new(&wire);
        let (first_fnum, first_wt) = dec.next_tag().unwrap().unwrap();
        assert_eq!(first_fnum, 1);
        assert_eq!(first_wt, WIRE_SINT);
        assert_eq!(dec.read_sint().unwrap(), 999);

        // Round-trip through DynamicMessage preserves all unknown numeric values.
        let mut rt = DynamicMessage::new(Arc::clone(&pool), idx);
        decode_buffa_dynamic(&wire, &mut rt).unwrap();
        assert!(matches!(
            rt.get(md.field_by_name("local_e").unwrap()),
            ValueRef::EnumNumber(999)
        ));
        assert!(matches!(
            rt.get(md.field_by_name("local_explicit").unwrap()),
            ValueRef::EnumNumber(0)
        ));
        assert!(matches!(
            rt.get(md.field_by_name("nested_e").unwrap()),
            ValueRef::EnumNumber(-77)
        ));
        assert!(matches!(
            rt.get(md.field_by_name("imported_e").unwrap()),
            ValueRef::EnumNumber(10)
        ));
        assert!(matches!(
            rt.get(md.field_by_name("oneof_e").unwrap()),
            ValueRef::EnumNumber(888)
        ));
        let wire_rt = encode_buffa_dynamic(&rt, EncodeOptions::deterministic()).unwrap();
        assert_eq!(wire_rt, wire);
    }

    #[test]
    fn buffa_codec_skips_unknown_closed_enum_values_on_typed_buffa_message() {
        use std::collections::HashMap;

        use buffa::encoding::{Tag, WireType, decode_unknown_field};
        use buffa::{DecodeContext, DecodeError, EncodeSink, Enumeration, MessageName, SizeCache};

        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
        #[repr(i32)]
        enum ClosedStatus {
            #[default]
            First = 7,
            Second = 8,
        }

        impl Enumeration for ClosedStatus {
            fn from_i32(v: i32) -> Option<Self> {
                match v {
                    7 => Some(Self::First),
                    8 => Some(Self::Second),
                    _ => None,
                }
            }
            fn to_i32(&self) -> i32 {
                *self as i32
            }
            fn proto_name(&self) -> &'static str {
                match self {
                    Self::First => "FIRST",
                    Self::Second => "SECOND",
                }
            }
            fn from_proto_name(name: &str) -> Option<Self> {
                match name {
                    "FIRST" => Some(Self::First),
                    "SECOND" => Some(Self::Second),
                    _ => None,
                }
            }
        }

        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
        #[repr(i32)]
        enum ClosedMapEnum {
            #[default]
            Zero = 0,
            One = 1,
        }

        impl Enumeration for ClosedMapEnum {
            fn from_i32(v: i32) -> Option<Self> {
                match v {
                    0 => Some(Self::Zero),
                    1 => Some(Self::One),
                    _ => None,
                }
            }
            fn to_i32(&self) -> i32 {
                *self as i32
            }
            fn proto_name(&self) -> &'static str {
                match self {
                    Self::Zero => "MAP_ZERO",
                    Self::One => "MAP_ONE",
                }
            }
            fn from_proto_name(name: &str) -> Option<Self> {
                match name {
                    "MAP_ZERO" => Some(Self::Zero),
                    "MAP_ONE" => Some(Self::One),
                    _ => None,
                }
            }
        }

        #[derive(Clone, Debug, Default, PartialEq)]
        struct TypedClosedMsg {
            unknown_slot: Option<ClosedStatus>,
            known_slot: Option<ClosedStatus>,
            list_slot: Vec<ClosedStatus>,
            map_slot: HashMap<String, ClosedMapEnum>,
            __buffa_unknown_fields: buffa::UnknownFields,
        }

        buffa::impl_default_instance!(TypedClosedMsg);

        impl MessageName for TypedClosedMsg {
            const PACKAGE: &'static str = "typedc";
            const NAME: &'static str = "TypedClosedMsg";
            const FULL_NAME: &'static str = "typedc.TypedClosedMsg";
            const TYPE_URL: &'static str = "type.googleapis.com/typedc.TypedClosedMsg";
        }

        impl buffa::Message for TypedClosedMsg {
            fn compute_size(&self, _cache: &mut SizeCache) -> u32 {
                let mut sz = 0u32;
                if let Some(v) = self.unknown_slot {
                    sz += 1 + buffa::types::int32_encoded_len(v.to_i32()) as u32;
                }
                if let Some(v) = self.known_slot {
                    sz += 1 + buffa::types::int32_encoded_len(v.to_i32()) as u32;
                }
                for v in &self.list_slot {
                    sz += 1 + buffa::types::int32_encoded_len(v.to_i32()) as u32;
                }
                sz += buffa::map_codec::field_len::<
                    buffa::map_codec::Str,
                    buffa::map_codec::ClosedEnum<ClosedMapEnum>,
                    _,
                >(&self.map_slot, 1) as u32;
                sz
            }

            fn write_to(&self, _cache: &mut SizeCache, buf: &mut impl EncodeSink) {
                if let Some(v) = self.unknown_slot {
                    Tag::new(1, WireType::Varint).encode(buf);
                    buffa::types::encode_int32(v.to_i32(), buf);
                }
                if let Some(v) = self.known_slot {
                    Tag::new(2, WireType::Varint).encode(buf);
                    buffa::types::encode_int32(v.to_i32(), buf);
                }
                for v in &self.list_slot {
                    Tag::new(3, WireType::Varint).encode(buf);
                    buffa::types::encode_int32(v.to_i32(), buf);
                }
                buffa::map_codec::write_field::<
                    buffa::map_codec::Str,
                    buffa::map_codec::ClosedEnum<ClosedMapEnum>,
                    _,
                >(&self.map_slot, 4, buf);
            }

            fn merge_field(
                &mut self,
                tag: Tag,
                buf: &mut impl buffa::bytes::Buf,
                ctx: DecodeContext<'_>,
            ) -> Result<(), DecodeError> {
                match tag.field_number() {
                    1 => {
                        let raw = buffa::types::decode_int32(buf)?;
                        if let Some(v) = ClosedStatus::from_i32(raw) {
                            self.unknown_slot = Some(v);
                        } else {
                            self.__buffa_unknown_fields.push(buffa::UnknownField {
                                number: 1,
                                data: buffa::UnknownFieldData::Varint(raw as i64 as u64),
                            });
                        }
                    }
                    2 => {
                        let raw = buffa::types::decode_int32(buf)?;
                        if let Some(v) = ClosedStatus::from_i32(raw) {
                            self.known_slot = Some(v);
                        } else {
                            self.__buffa_unknown_fields.push(buffa::UnknownField {
                                number: 2,
                                data: buffa::UnknownFieldData::Varint(raw as i64 as u64),
                            });
                        }
                    }
                    3 => {
                        let raw = buffa::types::decode_int32(buf)?;
                        if let Some(v) = ClosedStatus::from_i32(raw) {
                            self.list_slot.push(v);
                        } else {
                            self.__buffa_unknown_fields.push(buffa::UnknownField {
                                number: 3,
                                data: buffa::UnknownFieldData::Varint(raw as i64 as u64),
                            });
                        }
                    }
                    4 => {
                        buffa::map_codec::merge_entry_with_unknowns::<
                            buffa::map_codec::Str,
                            buffa::map_codec::ClosedEnum<ClosedMapEnum>,
                            _,
                        >(
                            &mut self.map_slot,
                            buf,
                            ctx,
                            Some((4, &mut self.__buffa_unknown_fields)),
                        )?;
                    }
                    _ => {
                        self.__buffa_unknown_fields
                            .push(decode_unknown_field(tag, buf, ctx)?);
                    }
                }
                Ok(())
            }

            fn clear(&mut self) {
                self.unknown_slot = None;
                self.known_slot = None;
                self.list_slot.clear();
                self.map_slot.clear();
                self.__buffa_unknown_fields.clear();
            }
        }

        let fds_bytes = compile_fds(
            &[(
                "typed_closed.proto",
                r#"edition = "2023";
package typedc;
enum ClosedStatus {
  option features.enum_type = CLOSED;
  FIRST = 7;
  SECOND = 8;
}
enum ClosedMapEnum {
  option features.enum_type = CLOSED;
  MAP_ZERO = 0;
  MAP_ONE = 1;
}
message TypedClosedMsg {
  ClosedStatus unknown_slot = 1;
  ClosedStatus known_slot = 2;
  repeated ClosedStatus list_slot = 3;
  map<string, ClosedMapEnum> map_slot = 4;
}
"#,
            )],
            &["typed_closed.proto"],
        );
        let pool = Arc::new(DescriptorPool::decode(&fds_bytes).unwrap());
        let idx = pool.message_index("typedc.TypedClosedMsg").unwrap();
        let md = pool.message(idx);

        let mut dyn_src = DynamicMessage::new(Arc::clone(&pool), idx);
        dyn_src.set(
            md.field_by_name("unknown_slot").unwrap(),
            Value::EnumNumber(999),
        );
        dyn_src.set(
            md.field_by_name("known_slot").unwrap(),
            Value::EnumNumber(8),
        );
        dyn_src.set(
            md.field_by_name("list_slot").unwrap(),
            Value::List(vec![
                Value::EnumNumber(7),
                Value::EnumNumber(999),
                Value::EnumNumber(8),
                Value::EnumNumber(-55),
            ]),
        );
        dyn_src.set(
            md.field_by_name("map_slot").unwrap(),
            Value::Map(MapValue::from_entries(vec![
                (MapKey::String("ok".into()), Value::EnumNumber(0)),
                (MapKey::String("bad".into()), Value::EnumNumber(999)),
                (MapKey::String("also_ok".into()), Value::EnumNumber(1)),
            ])),
        );
        let wire = encode_buffa_dynamic(&dyn_src, EncodeOptions::deterministic()).unwrap();

        // Decoding into typed buffa struct skips unknown closed-enum ints cleanly without error/panic.
        let mut typed: TypedClosedMsg = decode_buffa(&wire, &pool).unwrap();
        assert_eq!(typed.unknown_slot, None);
        assert_eq!(typed.known_slot, Some(ClosedStatus::Second));
        assert_eq!(
            typed.list_slot,
            vec![ClosedStatus::First, ClosedStatus::Second]
        );
        assert_eq!(typed.map_slot.len(), 2);
        assert_eq!(typed.map_slot.get("ok"), Some(&ClosedMapEnum::Zero));
        assert_eq!(typed.map_slot.get("also_ok"), Some(&ClosedMapEnum::One));
        assert!(!typed.map_slot.contains_key("bad"));

        // Encoding present default value (`First = 7`) emits it on the wire.
        let with_default = TypedClosedMsg {
            unknown_slot: Some(ClosedStatus::First),
            ..Default::default()
        };
        let wire_with_def =
            encode_buffa(&with_default, &pool, EncodeOptions::deterministic()).unwrap();
        let wire_empty = encode_buffa(
            &TypedClosedMsg::default(),
            &pool,
            EncodeOptions::deterministic(),
        )
        .unwrap();
        assert_ne!(wire_with_def, wire_empty);

        // Replace mode resets absent fields cleanly.
        decode_buffa_into(&wire_empty, &pool, &mut typed).unwrap();
        assert_eq!(typed.unknown_slot, None);
        assert_eq!(typed.known_slot, None);
        assert!(typed.list_slot.is_empty());
        assert!(typed.map_slot.is_empty());
    }

    #[test]
    fn buffa_codec_supports_nonzero_defaults_and_special_values() {
        let fds_bytes = compile_fds(
            &[(
                "defaults.proto",
                r#"edition = "2023";
package defs;

enum OpenMode {
  OPEN_ZERO = 0;
  OPEN_FAST = 9;
}

enum ClosedLevel {
  option features.enum_type = CLOSED;
  LEVEL_INIT = 15;
  LEVEL_HIGH = 25;
}

message AllDefaults {
  bool b = 1 [default = true];
  int32 i32_v = 2 [default = -42];
  int64 i64_v = 3 [default = -9223372036854775808];
  uint32 u32_v = 4 [default = 4294967295];
  uint64 u64_v = 5 [default = 18446744073709551615];
  float f32_neg0 = 6 [default = -0.0];
  float f32_inf = 7 [default = inf];
  float f32_ninf = 8 [default = -inf];
  float f32_nan = 9 [default = nan];
  double f64_neg0 = 10 [default = -0.0];
  double f64_inf = 11 [default = inf];
  double f64_ninf = 12 [default = -inf];
  double f64_nan = 13 [default = nan];
  string s = 14 [default = "hello\n\t\"world\"\\é"];
  bytes raw = 15 [default = "\x00\x01\xff\n\"\\\007\377a"];
  OpenMode open_m = 16 [default = OPEN_FAST];
  ClosedLevel closed_first = 17;
  ClosedLevel closed_explicit = 18 [default = LEVEL_HIGH];
}
"#,
            )],
            &["defaults.proto"],
        );

        let pool = Arc::new(DescriptorPool::decode(&fds_bytes).unwrap());
        let idx = pool.message_index("defs.AllDefaults").unwrap();
        let md = pool.message(idx);

        let want_str = "hello\n\t\"world\"\\é";
        let want_bytes = vec![0x00, 0x01, 0xff, b'\n', b'"', b'\\', 0x07, 0xff, b'a'];

        let absent = DynamicMessage::new(Arc::clone(&pool), idx);
        assert_eq!(
            field_default_value(&pool, md, md.field_by_name("b").unwrap()).unwrap(),
            Value::Bool(true)
        );
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("i32_v").unwrap()).unwrap(),
            Value::I32(-42)
        );
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("i64_v").unwrap()).unwrap(),
            Value::I64(i64::MIN)
        );
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("u32_v").unwrap()).unwrap(),
            Value::U32(u32::MAX)
        );
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("u64_v").unwrap()).unwrap(),
            Value::U64(u64::MAX)
        );
        match get_buffa_field_or_default(&absent, md.field_by_name("f32_neg0").unwrap()).unwrap() {
            Value::F32(v) => assert_eq!(v.to_bits(), (-0.0_f32).to_bits()),
            other => panic!("expected F32(-0.0), got {other:?}"),
        }
        match get_buffa_field_or_default(&absent, md.field_by_name("f32_inf").unwrap()).unwrap() {
            Value::F32(v) => assert!(v.is_infinite() && v.is_sign_positive()),
            other => panic!("expected F32(inf), got {other:?}"),
        }
        match get_buffa_field_or_default(&absent, md.field_by_name("f32_ninf").unwrap()).unwrap() {
            Value::F32(v) => assert!(v.is_infinite() && v.is_sign_negative()),
            other => panic!("expected F32(-inf), got {other:?}"),
        }
        match get_buffa_field_or_default(&absent, md.field_by_name("f32_nan").unwrap()).unwrap() {
            Value::F32(v) => assert!(v.is_nan()),
            other => panic!("expected F32(nan), got {other:?}"),
        }
        match get_buffa_field_or_default(&absent, md.field_by_name("f64_neg0").unwrap()).unwrap() {
            Value::F64(v) => assert_eq!(v.to_bits(), (-0.0_f64).to_bits()),
            other => panic!("expected F64(-0.0), got {other:?}"),
        }
        match get_buffa_field_or_default(&absent, md.field_by_name("f64_inf").unwrap()).unwrap() {
            Value::F64(v) => assert!(v.is_infinite() && v.is_sign_positive()),
            other => panic!("expected F64(inf), got {other:?}"),
        }
        match get_buffa_field_or_default(&absent, md.field_by_name("f64_ninf").unwrap()).unwrap() {
            Value::F64(v) => assert!(v.is_infinite() && v.is_sign_negative()),
            other => panic!("expected F64(-inf), got {other:?}"),
        }
        match get_buffa_field_or_default(&absent, md.field_by_name("f64_nan").unwrap()).unwrap() {
            Value::F64(v) => assert!(v.is_nan()),
            other => panic!("expected F64(nan), got {other:?}"),
        }
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("s").unwrap()).unwrap(),
            Value::String(want_str.to_owned())
        );
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("raw").unwrap()).unwrap(),
            Value::Bytes(want_bytes)
        );
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("open_m").unwrap()).unwrap(),
            Value::EnumNumber(9)
        );
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("closed_first").unwrap()).unwrap(),
            Value::EnumNumber(15)
        );
        assert_eq!(
            get_buffa_field_or_default(&absent, md.field_by_name("closed_explicit").unwrap())
                .unwrap(),
            Value::EnumNumber(25)
        );

        let wire_absent = encode_buffa_dynamic(&absent, EncodeOptions::deterministic()).unwrap();

        // Present fields equal to declared defaults are emitted on the wire.
        let mut with_defaults = DynamicMessage::new(Arc::clone(&pool), idx);
        with_defaults.set(md.field_by_name("b").unwrap(), Value::Bool(true));
        with_defaults.set(md.field_by_name("i32_v").unwrap(), Value::I32(-42));
        with_defaults.set(md.field_by_name("f64_neg0").unwrap(), Value::F64(-0.0));
        with_defaults.set(
            md.field_by_name("closed_first").unwrap(),
            Value::EnumNumber(15),
        );
        let wire_defaults =
            encode_buffa_dynamic(&with_defaults, EncodeOptions::deterministic()).unwrap();
        assert_ne!(wire_defaults, wire_absent);

        // Present fields with explicit 0 / +0.0 / false / empty are emitted and override defaults.
        let mut with_zeros = DynamicMessage::new(Arc::clone(&pool), idx);
        with_zeros.set(md.field_by_name("b").unwrap(), Value::Bool(false));
        with_zeros.set(md.field_by_name("i32_v").unwrap(), Value::I32(0));
        with_zeros.set(md.field_by_name("f32_neg0").unwrap(), Value::F32(0.0));
        with_zeros.set(md.field_by_name("f64_neg0").unwrap(), Value::F64(0.0));
        with_zeros.set(md.field_by_name("s").unwrap(), Value::String(String::new()));
        with_zeros.set(md.field_by_name("raw").unwrap(), Value::Bytes(Vec::new()));
        with_zeros.set(
            md.field_by_name("closed_first").unwrap(),
            Value::EnumNumber(0),
        );
        let wire_zeros = encode_buffa_dynamic(&with_zeros, EncodeOptions::deterministic()).unwrap();
        assert_ne!(wire_zeros, wire_absent);

        let mut rt = DynamicMessage::new(Arc::clone(&pool), idx);
        decode_buffa_dynamic(&wire_zeros, &mut rt).unwrap();
        assert_eq!(
            get_buffa_field_or_default(&rt, md.field_by_name("b").unwrap()).unwrap(),
            Value::Bool(false)
        );
        assert_eq!(
            get_buffa_field_or_default(&rt, md.field_by_name("i32_v").unwrap()).unwrap(),
            Value::I32(0)
        );
        match get_buffa_field_or_default(&rt, md.field_by_name("f32_neg0").unwrap()).unwrap() {
            Value::F32(v) => assert_eq!(v.to_bits(), 0),
            other => panic!("expected F32(+0.0), got {other:?}"),
        }
        match get_buffa_field_or_default(&rt, md.field_by_name("f64_neg0").unwrap()).unwrap() {
            Value::F64(v) => assert_eq!(v.to_bits(), 0),
            other => panic!("expected F64(+0.0), got {other:?}"),
        }
        assert_eq!(
            get_buffa_field_or_default(&rt, md.field_by_name("closed_first").unwrap()).unwrap(),
            Value::EnumNumber(0)
        );

        // Replace mode resets absent fields back to declared defaults.
        decode_buffa_dynamic(&wire_absent, &mut rt).unwrap();
        assert!(!rt.has(md.field_by_name("b").unwrap()));
        assert!(!rt.has(md.field_by_name("f64_neg0").unwrap()));
        assert!(!rt.has(md.field_by_name("closed_first").unwrap()));
        assert_eq!(
            get_buffa_field_or_default(&rt, md.field_by_name("b").unwrap()).unwrap(),
            Value::Bool(true)
        );
        match get_buffa_field_or_default(&rt, md.field_by_name("f64_neg0").unwrap()).unwrap() {
            Value::F64(v) => assert_eq!(v.to_bits(), (-0.0_f64).to_bits()),
            other => panic!("expected F64(-0.0), got {other:?}"),
        }
        assert_eq!(
            get_buffa_field_or_default(&rt, md.field_by_name("closed_first").unwrap()).unwrap(),
            Value::EnumNumber(15)
        );
    }
}

#[cfg(feature = "prost")]
mod prost_editions_tests {
    use super::compile_fds;

    /// Documents exact `prost-reflect 0.16.5` behavior on real Editions 2023, 2024, and 2026
    /// `FileDescriptorSet`s produced by `protoc 36.2`: `prost-reflect` cannot parse
    /// `syntax = "editions"` (returning an error or panicking inside `Label::new` while building
    /// `DescriptorErrorKind::UnknownSyntax` before pushing the file to its pool).
    #[test]
    fn prost_reflect_rejects_editions_2023_2024_and_2026_descriptors() {
        let cases = [
            (
                "e2023.proto",
                r#"edition = "2023";
package p23;
message M { int32 a = 1; }
"#,
            ),
            (
                "e2024.proto",
                r#"edition = "2024";
package p24;
export message M { int32 a = 1; }
"#,
            ),
            (
                "e2026.proto",
                r#"edition = "2026";
package p26;
export message M { int32 a = 1; }
"#,
            ),
        ];

        for (name, src) in cases {
            let fds_bytes = compile_fds(&[(name, src)], &[name]);
            let outcome = std::panic::catch_unwind(|| {
                prost_reflect::DescriptorPool::decode(fds_bytes.as_slice())
            });
            match outcome {
                Ok(Ok(_)) => {
                    panic!("{name}: did not expect prost-reflect 0.16 to accept editions")
                }
                Ok(Err(err)) => {
                    let msg = err.to_string();
                    assert!(
                        msg.contains("editions"),
                        "{name}: expected editions syntax error from prost-reflect, got: {msg}"
                    );
                }
                Err(_) => {
                    // Upstream prost-reflect 0.16.5 bug: `NameVisitor::visit_file` calls
                    // `Label::new(&self.pool.files, ..., index, ...)` on `UnknownSyntax` before
                    // pushing the file at `index`, panicking with index out of bounds.
                }
            }
        }
    }
}
