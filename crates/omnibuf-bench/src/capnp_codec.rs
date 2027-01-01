use capnp::Word;
use capnp::introspect;
use capnp::message::{self, ReaderOptions, SingleSegmentAllocator};
use capnp::primitive_list;
use capnp::private::layout::{
    PointerBuilder, PointerReader, StructBuilder, StructReader, StructSize,
};
use capnp::serialize;
use capnp::struct_list;
use capnp::text;
use capnp::text_list;
use capnp::traits::{
    FromPointerBuilder, FromPointerReader, HasStructSize, IntoInternalStructReader, OwnedStruct,
    SetterInput,
};

use crate::DerivePeerUpdate;

// Canonical Cap'n Proto struct layout matching `testdata/schemas/peer.capnp` and Go's peer_codecs_test.go:
//
// PeerUpdate (5 data words = 40 B, 5 pointers = 40 B):
//   data[u32 @ 0]:  asn (byte 0)
//   data[bit @ 32]: active (byte 4, bit 0)
//   data[u64 @ 1]:  uptime_sec (byte 8)
//   data[i32 @ 4]:  rssi_dbm (byte 16)
//   data[f64 @ 3]:  cpu_load (byte 24)
//   data[u64 @ 4]:  sequence (byte 32)
//   ptr 0: router_id (Text)
//   ptr 1: tags (List(Text))
//   ptr 2: prefixes (List(UInt32))
//   ptr 3: location (Location struct)
//   ptr 4: neighbors (List(Neighbor))
//
// Location (2 data words = 16 B, 3 pointers = 24 B):
//   data[u32 @ 0]: rack (byte 0)
//   data[f32 @ 1]: latitude (byte 4)
//   data[f32 @ 2]: longitude (byte 8)
//   ptr 0: region (Text)
//   ptr 1: datacenter (Text)
//   ptr 2: city (Text)
//
// Neighbor (2 data words = 16 B, 1 pointer = 8 B):
//   data[u32 @ 0]:  peer_asn (byte 0)
//   data[u32 @ 1]:  latency_us (byte 4)
//   data[bit @ 64]: established (byte 8, bit 0)
//   ptr 0: router (Text)

const PEER_SIZE: StructSize = StructSize {
    data: 5,
    pointers: 5,
};
const LOC_SIZE: StructSize = StructSize {
    data: 2,
    pointers: 3,
};
const NEIGH_SIZE: StructSize = StructSize {
    data: 2,
    pointers: 1,
};

struct PeerBuilder<'a>(StructBuilder<'a>);

impl<'a> FromPointerBuilder<'a> for PeerBuilder<'a> {
    #[inline]
    fn init_pointer(builder: PointerBuilder<'a>, _size: u32) -> Self {
        Self(builder.init_struct(PEER_SIZE))
    }

    #[inline]
    fn get_from_pointer(
        builder: PointerBuilder<'a>,
        default: Option<&'a [Word]>,
    ) -> capnp::Result<Self> {
        Ok(Self(builder.get_struct(PEER_SIZE, default)?))
    }
}

struct PeerReader<'a>(StructReader<'a>);

impl<'a> FromPointerReader<'a> for PeerReader<'a> {
    #[inline]
    fn get_from_pointer(
        reader: &PointerReader<'a>,
        default: Option<&'a [Word]>,
    ) -> capnp::Result<Self> {
        Ok(Self(reader.get_struct(default)?))
    }
}

#[derive(Clone, Copy)]
struct NeighborOwned;

impl introspect::Introspect for NeighborOwned {
    fn introspect() -> introspect::Type {
        introspect::TypeVariant::Void.into()
    }
}

#[derive(Clone, Copy)]
struct NeighborReader<'a>(StructReader<'a>);

impl<'a> From<StructReader<'a>> for NeighborReader<'a> {
    #[inline]
    fn from(reader: StructReader<'a>) -> Self {
        Self(reader)
    }
}

impl<'a> IntoInternalStructReader<'a> for NeighborReader<'a> {
    #[inline]
    fn into_internal_struct_reader(self) -> StructReader<'a> {
        self.0
    }
}

impl<'a> SetterInput<NeighborOwned> for NeighborReader<'a> {
    #[inline]
    fn set_pointer_builder(
        mut pointer: PointerBuilder<'_>,
        input: Self,
        canonicalize: bool,
    ) -> capnp::Result<()> {
        pointer.set_struct(&input.0, canonicalize)
    }
}

struct NeighborBuilder<'a>(StructBuilder<'a>);

impl<'a> From<StructBuilder<'a>> for NeighborBuilder<'a> {
    #[inline]
    fn from(builder: StructBuilder<'a>) -> Self {
        Self(builder)
    }
}

impl HasStructSize for NeighborBuilder<'_> {
    const STRUCT_SIZE: StructSize = NEIGH_SIZE;
}

impl OwnedStruct for NeighborOwned {
    type Reader<'a> = NeighborReader<'a>;
    type Builder<'a> = NeighborBuilder<'a>;
}

/// Encodes `DerivePeerUpdate` into a single-segment framed Cap'n Proto message, reusing both
/// `alloc` and `out`.
pub(crate) fn encode_peer_into(
    alloc: &mut SingleSegmentAllocator<'_>,
    out: &mut Vec<u8>,
    p: &DerivePeerUpdate,
) {
    let mut message = message::Builder::new(alloc);
    {
        let mut root = message.init_root::<PeerBuilder<'_>>().0;
        root.set_data_field::<u32>(0, p.asn);
        root.set_bool_field(32, p.active);
        root.set_data_field::<u64>(1, p.uptime_sec);
        root.set_data_field::<i32>(4, p.rssi_dbm);
        root.set_data_field::<f64>(3, p.cpu_load);
        root.set_data_field::<u64>(4, p.sequence);

        root.reborrow()
            .get_pointer_field(0)
            .set_text(text::Reader(p.router_id.as_bytes()));

        let mut tags = <text_list::Builder<'_> as FromPointerBuilder<'_>>::init_pointer(
            root.reborrow().get_pointer_field(1),
            p.tags.len() as u32,
        );
        for (i, t) in p.tags.iter().enumerate() {
            tags.set(i as u32, text::Reader(t.as_bytes()));
        }

        let mut prefs = <primitive_list::Builder<'_, u32> as FromPointerBuilder<'_>>::init_pointer(
            root.reborrow().get_pointer_field(2),
            p.prefixes.len() as u32,
        );
        for (i, &pr) in p.prefixes.iter().enumerate() {
            prefs.set(i as u32, pr);
        }

        if let Some(loc) = &p.location {
            let mut loc_st = root.reborrow().get_pointer_field(3).init_struct(LOC_SIZE);
            loc_st.set_data_field::<u32>(0, loc.rack);
            loc_st.set_data_field::<f32>(1, loc.latitude);
            loc_st.set_data_field::<f32>(2, loc.longitude);
            loc_st
                .reborrow()
                .get_pointer_field(0)
                .set_text(text::Reader(loc.region.as_bytes()));
            loc_st
                .reborrow()
                .get_pointer_field(1)
                .set_text(text::Reader(loc.datacenter.as_bytes()));
            loc_st
                .reborrow()
                .get_pointer_field(2)
                .set_text(text::Reader(loc.city.as_bytes()));
        }

        let mut neighs =
            <struct_list::Builder<'_, NeighborOwned> as FromPointerBuilder<'_>>::init_pointer(
                root.reborrow().get_pointer_field(4),
                p.neighbors.len() as u32,
            );
        for (i, nb) in p.neighbors.iter().enumerate() {
            let elem = neighs.reborrow().get(i as u32).0;
            elem.set_data_field::<u32>(0, nb.peer_asn);
            elem.set_data_field::<u32>(1, nb.latency_us);
            elem.set_bool_field(64, nb.established);
            elem.get_pointer_field(0)
                .set_text(text::Reader(nb.router.as_bytes()));
        }
    }

    out.clear();
    serialize::write_message(&mut *out, &message).expect("capnp write_message failed");
}

/// Encodes `DerivePeerUpdate` into an 8-byte aligned `Vec<Word>` suitable for zero-alloc reading.
pub(crate) fn encode_peer_aligned(p: &DerivePeerUpdate, scratch_words: usize) -> Vec<Word> {
    let mut scratch = Word::allocate_zeroed_vec(scratch_words);
    let mut alloc = SingleSegmentAllocator::new(Word::words_to_bytes_mut(&mut scratch));
    let mut bytes = Vec::with_capacity(scratch_words * 8);
    encode_peer_into(&mut alloc, &mut bytes, p);
    assert_eq!(
        bytes.len() % 8,
        0,
        "Cap'n Proto wire output must be word-aligned"
    );
    let mut aligned = Word::allocate_zeroed_vec(bytes.len() / 8);
    Word::words_to_bytes_mut(&mut aligned).copy_from_slice(&bytes);
    aligned
}

/// Full 11-field decode and checksum matching `checksum_generated`, validating UTF-8 on every text field.
#[inline]
pub(crate) fn decode_checksum(buf: &[u8]) -> capnp::Result<u64> {
    let mut slice = buf;
    let reader =
        serialize::read_message_from_flat_slice_no_alloc(&mut slice, ReaderOptions::new())?;
    let root = reader.get_root::<PeerReader<'_>>()?.0;

    let asn = root.get_data_field::<u32>(0);
    let active = root.get_bool_field(32);
    let uptime_sec = root.get_data_field::<u64>(1);
    let rssi_dbm = root.get_data_field::<i32>(4);
    let cpu_load = root.get_data_field::<f64>(3);
    let sequence = root.get_data_field::<u64>(4);
    let router_id = root.get_pointer_field(0).get_text(None)?.to_str()?;

    let mut acc = u64::from(asn)
        .wrapping_add(router_id.len() as u64)
        .wrapping_add(u64::from(active))
        .wrapping_add(uptime_sec)
        .wrapping_add(i64::from(rssi_dbm) as u64)
        .wrapping_add(cpu_load.to_bits())
        .wrapping_add(sequence);

    let tags = <text_list::Reader<'_> as FromPointerReader<'_>>::get_from_pointer(
        &root.get_pointer_field(1),
        None,
    )?;
    for i in 0..tags.len() {
        let t = tags.get(i)?.to_str()?;
        acc = acc.wrapping_add(t.len() as u64);
    }

    let prefixes = <primitive_list::Reader<'_, u32> as FromPointerReader<'_>>::get_from_pointer(
        &root.get_pointer_field(2),
        None,
    )?;
    for i in 0..prefixes.len() {
        acc = acc.wrapping_add(u64::from(prefixes.get(i)));
    }

    let loc = root.get_pointer_field(3).get_struct(None)?;
    let region = loc.get_pointer_field(0).get_text(None)?.to_str()?;
    let datacenter = loc.get_pointer_field(1).get_text(None)?.to_str()?;
    let city = loc.get_pointer_field(2).get_text(None)?.to_str()?;
    acc = acc
        .wrapping_add(region.len() as u64)
        .wrapping_add(datacenter.len() as u64)
        .wrapping_add(city.len() as u64)
        .wrapping_add(u64::from(loc.get_data_field::<u32>(0)))
        .wrapping_add(u64::from(loc.get_data_field::<f32>(1).to_bits()))
        .wrapping_add(u64::from(loc.get_data_field::<f32>(2).to_bits()));

    let neighs =
        <struct_list::Reader<'_, NeighborOwned> as FromPointerReader<'_>>::get_from_pointer(
            &root.get_pointer_field(4),
            None,
        )?;
    for i in 0..neighs.len() {
        let elem = neighs.get(i).0;
        let router = elem.get_pointer_field(0).get_text(None)?.to_str()?;
        acc = acc
            .wrapping_add(u64::from(elem.get_data_field::<u32>(0)))
            .wrapping_add(router.len() as u64)
            .wrapping_add(u64::from(elem.get_data_field::<u32>(1)))
            .wrapping_add(u64::from(elem.get_bool_field(64)));
    }

    Ok(acc)
}

/// Direct O(1) zero-copy pointer traversal for `peer.location.city` with UTF-8 validation.
#[inline]
pub(crate) fn with_lookup_city<R>(buf: &[u8], f: impl FnOnce(&str) -> R) -> capnp::Result<R> {
    let mut slice = buf;
    let reader =
        serialize::read_message_from_flat_slice_no_alloc(&mut slice, ReaderOptions::new())?;
    let root = reader.get_root::<PeerReader<'_>>()?.0;
    let loc = root.get_pointer_field(3).get_struct(None)?;
    let city = loc.get_pointer_field(2).get_text(None)?.to_str()?;
    Ok(f(city))
}

/// Read-modify-write helper for Cap'n Proto (reads all fields with UTF-8 validation and re-encodes
/// into reused allocator + output buffer with optional sequence or datacenter overrides).
pub(crate) fn mutate_into(
    buf: &[u8],
    alloc: &mut SingleSegmentAllocator<'_>,
    out: &mut Vec<u8>,
    increment_sequence: bool,
    datacenter_override: Option<&str>,
) -> capnp::Result<()> {
    let mut slice = buf;
    let reader =
        serialize::read_message_from_flat_slice_no_alloc(&mut slice, ReaderOptions::new())?;
    let src = reader.get_root::<PeerReader<'_>>()?.0;

    let src_loc = src.get_pointer_field(3).get_struct(None)?;
    let city = src_loc.get_pointer_field(2).get_text(None)?.to_str()?;
    assert_eq!(city, "Frankfurt");

    let seq = src.get_data_field::<u64>(4);
    let next_seq = if increment_sequence { seq + 1 } else { seq };

    let mut message = message::Builder::new(alloc);
    {
        let mut dst = message.init_root::<PeerBuilder<'_>>().0;
        dst.set_data_field::<u32>(0, src.get_data_field::<u32>(0));
        dst.set_bool_field(32, src.get_bool_field(32));
        dst.set_data_field::<u64>(1, src.get_data_field::<u64>(1));
        dst.set_data_field::<i32>(4, src.get_data_field::<i32>(4));
        dst.set_data_field::<f64>(3, src.get_data_field::<f64>(3));
        dst.set_data_field::<u64>(4, next_seq);

        let router_id = src.get_pointer_field(0).get_text(None)?.to_str()?;
        dst.reborrow()
            .get_pointer_field(0)
            .set_text(text::Reader(router_id.as_bytes()));

        let src_tags = <text_list::Reader<'_> as FromPointerReader<'_>>::get_from_pointer(
            &src.get_pointer_field(1),
            None,
        )?;
        let mut dst_tags = <text_list::Builder<'_> as FromPointerBuilder<'_>>::init_pointer(
            dst.reborrow().get_pointer_field(1),
            src_tags.len(),
        );
        for i in 0..src_tags.len() {
            let t = src_tags.get(i)?.to_str()?;
            dst_tags.set(i, text::Reader(t.as_bytes()));
        }

        let src_prefs =
            <primitive_list::Reader<'_, u32> as FromPointerReader<'_>>::get_from_pointer(
                &src.get_pointer_field(2),
                None,
            )?;
        let mut dst_prefs =
            <primitive_list::Builder<'_, u32> as FromPointerBuilder<'_>>::init_pointer(
                dst.reborrow().get_pointer_field(2),
                src_prefs.len(),
            );
        for i in 0..src_prefs.len() {
            dst_prefs.set(i, src_prefs.get(i));
        }

        let region = src_loc.get_pointer_field(0).get_text(None)?.to_str()?;
        let datacenter = match datacenter_override {
            Some(dc) => dc,
            None => src_loc.get_pointer_field(1).get_text(None)?.to_str()?,
        };
        let mut dst_loc = dst.reborrow().get_pointer_field(3).init_struct(LOC_SIZE);
        dst_loc.set_data_field::<u32>(0, src_loc.get_data_field::<u32>(0));
        dst_loc.set_data_field::<f32>(1, src_loc.get_data_field::<f32>(1));
        dst_loc.set_data_field::<f32>(2, src_loc.get_data_field::<f32>(2));
        dst_loc
            .reborrow()
            .get_pointer_field(0)
            .set_text(text::Reader(region.as_bytes()));
        dst_loc
            .reborrow()
            .get_pointer_field(1)
            .set_text(text::Reader(datacenter.as_bytes()));
        dst_loc
            .reborrow()
            .get_pointer_field(2)
            .set_text(text::Reader(city.as_bytes()));

        let src_neighs =
            <struct_list::Reader<'_, NeighborOwned> as FromPointerReader<'_>>::get_from_pointer(
                &src.get_pointer_field(4),
                None,
            )?;
        let mut dst_neighs =
            <struct_list::Builder<'_, NeighborOwned> as FromPointerBuilder<'_>>::init_pointer(
                dst.reborrow().get_pointer_field(4),
                src_neighs.len(),
            );
        for i in 0..src_neighs.len() {
            let s = src_neighs.get(i).0;
            let rtr = s.get_pointer_field(0).get_text(None)?.to_str()?;
            let d = dst_neighs.reborrow().get(i).0;
            d.set_data_field::<u32>(0, s.get_data_field::<u32>(0));
            d.set_data_field::<u32>(1, s.get_data_field::<u32>(1));
            d.set_bool_field(64, s.get_bool_field(64));
            d.get_pointer_field(0)
                .set_text(text::Reader(rtr.as_bytes()));
        }
    }

    out.clear();
    serialize::write_message(&mut *out, &message)?;
    Ok(())
}
