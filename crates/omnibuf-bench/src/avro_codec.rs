use std::fmt;

use apache_avro::Schema;
use apache_avro::reader::datum::GenericDatumReader;
use apache_avro::writer::datum::GenericDatumWriter;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::DerivePeerUpdate;

pub(crate) const PEER_AVRO_SCHEMA_JSON: &str = r#"{
  "type": "record",
  "name": "PeerUpdate",
  "namespace": "omnibuf.bench.v1",
  "fields": [
    {"name": "asn", "type": "int"},
    {"name": "router_id", "type": "string"},
    {"name": "active", "type": "boolean"},
    {"name": "uptime_sec", "type": "long"},
    {"name": "rssi_dbm", "type": "int"},
    {"name": "cpu_load", "type": "double"},
    {"name": "tags", "type": {"type": "array", "items": "string"}},
    {"name": "prefixes", "type": {"type": "array", "items": "int"}},
    {"name": "location", "type": {
      "type": "record",
      "name": "Location",
      "fields": [
        {"name": "region", "type": "string"},
        {"name": "datacenter", "type": "string"},
        {"name": "city", "type": "string"},
        {"name": "rack", "type": "int"},
        {"name": "latitude", "type": "float"},
        {"name": "longitude", "type": "float"}
      ]
    }},
    {"name": "neighbors", "type": {"type": "array", "items": {
      "type": "record",
      "name": "Neighbor",
      "fields": [
        {"name": "peer_asn", "type": "int"},
        {"name": "router", "type": "string"},
        {"name": "latency_us", "type": "int"},
        {"name": "established", "type": "boolean"}
      ]
    }}},
    {"name": "sequence", "type": "long"}
  ]
}"#;

// Struct names match the Avro schema record names (`Location`, `Neighbor`, `PeerUpdate`) so
// `apache_avro::GenericDatumWriter::write_ser` and `GenericDatumReader::read_deser` serialize and
// deserialize directly without allocating intermediate `apache_avro::types::Value` trees.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Location {
    pub(crate) region: String,
    pub(crate) datacenter: String,
    pub(crate) city: String,
    pub(crate) rack: i32,
    pub(crate) latitude: f32,
    pub(crate) longitude: f32,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Neighbor {
    pub(crate) peer_asn: i32,
    pub(crate) router: String,
    pub(crate) latency_us: i32,
    pub(crate) established: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct PeerUpdate {
    pub(crate) asn: i32,
    pub(crate) router_id: String,
    pub(crate) active: bool,
    pub(crate) uptime_sec: i64,
    pub(crate) rssi_dbm: i32,
    pub(crate) cpu_load: f64,
    pub(crate) tags: Vec<String>,
    pub(crate) prefixes: Vec<i32>,
    pub(crate) location: Location,
    pub(crate) neighbors: Vec<Neighbor>,
    pub(crate) sequence: i64,
}

impl From<&DerivePeerUpdate> for PeerUpdate {
    fn from(p: &DerivePeerUpdate) -> Self {
        let loc = p
            .location
            .as_ref()
            .expect("Avro PeerUpdate requires location");
        Self {
            asn: p.asn as i32,
            router_id: p.router_id.clone(),
            active: p.active,
            uptime_sec: p.uptime_sec as i64,
            rssi_dbm: p.rssi_dbm,
            cpu_load: p.cpu_load,
            tags: p.tags.clone(),
            prefixes: p.prefixes.iter().map(|&v| v as i32).collect(),
            location: Location {
                region: loc.region.clone(),
                datacenter: loc.datacenter.clone(),
                city: loc.city.clone(),
                rack: loc.rack as i32,
                latitude: loc.latitude,
                longitude: loc.longitude,
            },
            neighbors: p
                .neighbors
                .iter()
                .map(|n| Neighbor {
                    peer_asn: n.peer_asn as i32,
                    router: n.router.clone(),
                    latency_us: n.latency_us as i32,
                    established: n.established,
                })
                .collect(),
            sequence: p.sequence as i64,
        }
    }
}

pub(crate) fn parse_schema() -> Schema {
    Schema::parse_str(PEER_AVRO_SCHEMA_JSON).expect("valid Avro schema")
}

pub(crate) struct AvroCodec<'s> {
    writer: GenericDatumWriter<'s>,
    reader: GenericDatumReader<'s>,
}

impl<'s> AvroCodec<'s> {
    pub(crate) fn new(schema: &'s Schema) -> Self {
        let writer = GenericDatumWriter::builder(schema)
            .validate(false)
            .build()
            .expect("build Avro datum writer");
        let reader = GenericDatumReader::builder(schema)
            .build()
            .expect("build Avro datum reader");
        Self { writer, reader }
    }

    #[inline]
    pub(crate) fn encode_into(&self, msg: &PeerUpdate, out: &mut Vec<u8>) {
        out.clear();
        self.writer
            .write_ser(out, msg)
            .expect("Avro raw binary encode failed");
    }

    #[inline]
    pub(crate) fn decode(&self, mut buf: &[u8]) -> PeerUpdate {
        self.reader
            .read_deser::<PeerUpdate>(&mut buf)
            .expect("Avro raw binary decode failed")
    }

    /// Streams through preceding positional fields via `apache-avro`'s `RecordDeserializer` and
    /// stops immediately after reading `location.city`, without decoding `neighbors` or `sequence`.
    #[inline]
    pub(crate) fn lookup_city(&self, mut buf: &[u8]) -> String {
        self.reader
            .read_deser::<PeerCityOnly>(&mut buf)
            .expect("Avro city lookup failed")
            .0
    }
}

enum LocationField {
    City,
    Ignore,
}

impl<'de> Deserialize<'de> for LocationField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldVisitor;
        impl Visitor<'_> for FieldVisitor {
            type Value = LocationField;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("Avro Location field identifier")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(if value == "city" {
                    LocationField::City
                } else {
                    LocationField::Ignore
                })
            }
        }
        deserializer.deserialize_identifier(FieldVisitor)
    }
}

struct LocationCityOnly(String);

impl<'de> Deserialize<'de> for LocationCityOnly {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct LocationCityVisitor;

        impl<'de> Visitor<'de> for LocationCityVisitor {
            type Value = LocationCityOnly;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("Avro Location record")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while let Some(key) = map.next_key::<LocationField>()? {
                    match key {
                        LocationField::City => {
                            let city: String = map.next_value()?;
                            return Ok(LocationCityOnly(city));
                        }
                        LocationField::Ignore => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Err(de::Error::missing_field("city"))
            }
        }

        deserializer.deserialize_struct("Location", &["city"], LocationCityVisitor)
    }
}

enum PeerField {
    Location,
    Ignore,
}

impl<'de> Deserialize<'de> for PeerField {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FieldVisitor;
        impl Visitor<'_> for FieldVisitor {
            type Value = PeerField;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("Avro PeerUpdate field identifier")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(if value == "location" {
                    PeerField::Location
                } else {
                    PeerField::Ignore
                })
            }
        }
        deserializer.deserialize_identifier(FieldVisitor)
    }
}

struct PeerCityOnly(String);

impl<'de> Deserialize<'de> for PeerCityOnly {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct PeerCityVisitor;

        impl<'de> Visitor<'de> for PeerCityVisitor {
            type Value = PeerCityOnly;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("Avro PeerUpdate record")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while let Some(key) = map.next_key::<PeerField>()? {
                    match key {
                        PeerField::Location => {
                            let loc: LocationCityOnly = map.next_value()?;
                            return Ok(PeerCityOnly(loc.0));
                        }
                        PeerField::Ignore => {
                            let _: IgnoredAny = map.next_value()?;
                        }
                    }
                }
                Err(de::Error::missing_field("location"))
            }
        }

        deserializer.deserialize_struct("PeerUpdate", &["location"], PeerCityVisitor)
    }
}

#[inline]
pub(crate) fn checksum(m: &PeerUpdate) -> u64 {
    let mut acc = u64::from(m.asn as u32)
        .wrapping_add(m.router_id.len() as u64)
        .wrapping_add(u64::from(m.active))
        .wrapping_add(m.uptime_sec as u64)
        .wrapping_add(i64::from(m.rssi_dbm) as u64)
        .wrapping_add(m.cpu_load.to_bits())
        .wrapping_add(m.sequence as u64);
    for t in &m.tags {
        acc = acc.wrapping_add(t.len() as u64);
    }
    for &p in &m.prefixes {
        acc = acc.wrapping_add(u64::from(p as u32));
    }
    acc = acc
        .wrapping_add(m.location.region.len() as u64)
        .wrapping_add(m.location.datacenter.len() as u64)
        .wrapping_add(m.location.city.len() as u64)
        .wrapping_add(u64::from(m.location.rack as u32))
        .wrapping_add(u64::from(m.location.latitude.to_bits()))
        .wrapping_add(u64::from(m.location.longitude.to_bits()));
    for n in &m.neighbors {
        acc = acc
            .wrapping_add(u64::from(n.peer_asn as u32))
            .wrapping_add(n.router.len() as u64)
            .wrapping_add(u64::from(n.latency_us as u32))
            .wrapping_add(u64::from(n.established));
    }
    acc
}
