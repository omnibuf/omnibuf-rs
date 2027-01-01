use flatbuffers::{
    FlatBufferBuilder, Follow, ForwardsUOffset, InvalidFlatbuffer, Table, TableFinishedWIPOffset,
    VOffsetT, Vector, Verifiable, Verifier, WIPOffset,
};

use crate::DerivePeerUpdate;

// FlatBuffers vtable byte offsets: 4 + slot_index * 2
const VT_LOC_REGION: VOffsetT = 4;
const VT_LOC_DATACENTER: VOffsetT = 6;
const VT_LOC_CITY: VOffsetT = 8;
const VT_LOC_RACK: VOffsetT = 10;
const VT_LOC_LATITUDE: VOffsetT = 12;
const VT_LOC_LONGITUDE: VOffsetT = 14;

const VT_NEIGH_PEER_ASN: VOffsetT = 4;
const VT_NEIGH_ROUTER: VOffsetT = 6;
const VT_NEIGH_LATENCY_US: VOffsetT = 8;
const VT_NEIGH_ESTABLISHED: VOffsetT = 10;

const VT_PEER_ASN: VOffsetT = 4;
const VT_PEER_ROUTER_ID: VOffsetT = 6;
const VT_PEER_ACTIVE: VOffsetT = 8;
const VT_PEER_UPTIME_SEC: VOffsetT = 10;
const VT_PEER_RSSI_DBM: VOffsetT = 12;
const VT_PEER_CPU_LOAD: VOffsetT = 14;
const VT_PEER_TAGS: VOffsetT = 16;
const VT_PEER_PREFIXES: VOffsetT = 18;
const VT_PEER_LOCATION: VOffsetT = 20;
const VT_PEER_NEIGHBORS: VOffsetT = 22;
const VT_PEER_SEQUENCE: VOffsetT = 24;

#[derive(Clone, Copy)]
pub(crate) struct FbLocation<'a> {
    tab: Table<'a>,
}

impl<'a> Follow<'a> for FbLocation<'a> {
    type Inner = FbLocation<'a>;

    #[inline]
    unsafe fn follow(buf: &'a [u8], loc: usize) -> Self::Inner {
        // SAFETY: Caller upholds Follow's contract that `buf[loc..]` is a verified Location table.
        let tab = unsafe { Table::new(buf, loc) };
        Self { tab }
    }
}

impl Verifiable for FbLocation<'_> {
    #[inline]
    fn run_verifier(v: &mut Verifier, pos: usize) -> Result<(), InvalidFlatbuffer> {
        v.visit_table(pos)?
            .visit_field::<ForwardsUOffset<&str>>("region", VT_LOC_REGION, false)?
            .visit_field::<ForwardsUOffset<&str>>("datacenter", VT_LOC_DATACENTER, false)?
            .visit_field::<ForwardsUOffset<&str>>("city", VT_LOC_CITY, false)?
            .visit_field::<u32>("rack", VT_LOC_RACK, false)?
            .visit_field::<f32>("latitude", VT_LOC_LATITUDE, false)?
            .visit_field::<f32>("longitude", VT_LOC_LONGITUDE, false)?
            .finish();
        Ok(())
    }
}

impl<'a> FbLocation<'a> {
    #[inline]
    pub(crate) fn region(&self) -> &'a str {
        // SAFETY: FbLocation is only constructed from verified FlatBuffers data with UTF-8 checked.
        unsafe {
            self.tab
                .get::<ForwardsUOffset<&str>>(VT_LOC_REGION, None)
                .unwrap_or("")
        }
    }

    #[inline]
    pub(crate) fn datacenter(&self) -> &'a str {
        // SAFETY: FbLocation is only constructed from verified FlatBuffers data with UTF-8 checked.
        unsafe {
            self.tab
                .get::<ForwardsUOffset<&str>>(VT_LOC_DATACENTER, None)
                .unwrap_or("")
        }
    }

    #[inline]
    pub(crate) fn city(&self) -> &'a str {
        // SAFETY: FbLocation is only constructed from verified FlatBuffers data with UTF-8 checked.
        unsafe {
            self.tab
                .get::<ForwardsUOffset<&str>>(VT_LOC_CITY, None)
                .unwrap_or("")
        }
    }

    #[inline]
    pub(crate) fn rack(&self) -> u32 {
        // SAFETY: FbLocation is only constructed from verified FlatBuffers data.
        unsafe { self.tab.get::<u32>(VT_LOC_RACK, Some(0)).unwrap_or(0) }
    }

    #[inline]
    pub(crate) fn latitude(&self) -> f32 {
        // SAFETY: FbLocation is only constructed from verified FlatBuffers data.
        unsafe {
            self.tab
                .get::<f32>(VT_LOC_LATITUDE, Some(0.0))
                .unwrap_or(0.0)
        }
    }

    #[inline]
    pub(crate) fn longitude(&self) -> f32 {
        // SAFETY: FbLocation is only constructed from verified FlatBuffers data.
        unsafe {
            self.tab
                .get::<f32>(VT_LOC_LONGITUDE, Some(0.0))
                .unwrap_or(0.0)
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct FbNeighbor<'a> {
    tab: Table<'a>,
}

impl<'a> Follow<'a> for FbNeighbor<'a> {
    type Inner = FbNeighbor<'a>;

    #[inline]
    unsafe fn follow(buf: &'a [u8], loc: usize) -> Self::Inner {
        // SAFETY: Caller upholds Follow's contract that `buf[loc..]` is a verified Neighbor table.
        let tab = unsafe { Table::new(buf, loc) };
        Self { tab }
    }
}

impl Verifiable for FbNeighbor<'_> {
    #[inline]
    fn run_verifier(v: &mut Verifier, pos: usize) -> Result<(), InvalidFlatbuffer> {
        v.visit_table(pos)?
            .visit_field::<u32>("peer_asn", VT_NEIGH_PEER_ASN, false)?
            .visit_field::<ForwardsUOffset<&str>>("router", VT_NEIGH_ROUTER, false)?
            .visit_field::<u32>("latency_us", VT_NEIGH_LATENCY_US, false)?
            .visit_field::<bool>("established", VT_NEIGH_ESTABLISHED, false)?
            .finish();
        Ok(())
    }
}

impl<'a> FbNeighbor<'a> {
    #[inline]
    pub(crate) fn peer_asn(&self) -> u32 {
        // SAFETY: FbNeighbor is only constructed from verified FlatBuffers data.
        unsafe { self.tab.get::<u32>(VT_NEIGH_PEER_ASN, Some(0)).unwrap_or(0) }
    }

    #[inline]
    pub(crate) fn router(&self) -> &'a str {
        // SAFETY: FbNeighbor is only constructed from verified FlatBuffers data with UTF-8 checked.
        unsafe {
            self.tab
                .get::<ForwardsUOffset<&str>>(VT_NEIGH_ROUTER, None)
                .unwrap_or("")
        }
    }

    #[inline]
    pub(crate) fn latency_us(&self) -> u32 {
        // SAFETY: FbNeighbor is only constructed from verified FlatBuffers data.
        unsafe {
            self.tab
                .get::<u32>(VT_NEIGH_LATENCY_US, Some(0))
                .unwrap_or(0)
        }
    }

    #[inline]
    pub(crate) fn established(&self) -> bool {
        // SAFETY: FbNeighbor is only constructed from verified FlatBuffers data.
        unsafe {
            self.tab
                .get::<bool>(VT_NEIGH_ESTABLISHED, Some(false))
                .unwrap_or(false)
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct FbPeerUpdate<'a> {
    tab: Table<'a>,
}

impl<'a> Follow<'a> for FbPeerUpdate<'a> {
    type Inner = FbPeerUpdate<'a>;

    #[inline]
    unsafe fn follow(buf: &'a [u8], loc: usize) -> Self::Inner {
        // SAFETY: Caller upholds Follow's contract that `buf[loc..]` is a verified PeerUpdate table.
        let tab = unsafe { Table::new(buf, loc) };
        Self { tab }
    }
}

impl Verifiable for FbPeerUpdate<'_> {
    #[inline]
    fn run_verifier(v: &mut Verifier, pos: usize) -> Result<(), InvalidFlatbuffer> {
        v.visit_table(pos)?
            .visit_field::<u32>("asn", VT_PEER_ASN, false)?
            .visit_field::<ForwardsUOffset<&str>>("router_id", VT_PEER_ROUTER_ID, false)?
            .visit_field::<bool>("active", VT_PEER_ACTIVE, false)?
            .visit_field::<u64>("uptime_sec", VT_PEER_UPTIME_SEC, false)?
            .visit_field::<i32>("rssi_dbm", VT_PEER_RSSI_DBM, false)?
            .visit_field::<f64>("cpu_load", VT_PEER_CPU_LOAD, false)?
            .visit_field::<ForwardsUOffset<Vector<'_, ForwardsUOffset<&str>>>>(
                "tags",
                VT_PEER_TAGS,
                false,
            )?
            .visit_field::<ForwardsUOffset<Vector<'_, u32>>>("prefixes", VT_PEER_PREFIXES, false)?
            .visit_field::<ForwardsUOffset<FbLocation<'_>>>("location", VT_PEER_LOCATION, false)?
            .visit_field::<ForwardsUOffset<Vector<'_, ForwardsUOffset<FbNeighbor<'_>>>>>(
                "neighbors",
                VT_PEER_NEIGHBORS,
                false,
            )?
            .visit_field::<u64>("sequence", VT_PEER_SEQUENCE, false)?
            .finish();
        Ok(())
    }
}

impl<'a> FbPeerUpdate<'a> {
    #[inline]
    pub(crate) fn asn(&self) -> u32 {
        // SAFETY: FbPeerUpdate is only constructed from verified FlatBuffers data.
        unsafe { self.tab.get::<u32>(VT_PEER_ASN, Some(0)).unwrap_or(0) }
    }

    #[inline]
    pub(crate) fn router_id(&self) -> &'a str {
        // SAFETY: FbPeerUpdate is only constructed from verified FlatBuffers data with UTF-8 checked.
        unsafe {
            self.tab
                .get::<ForwardsUOffset<&str>>(VT_PEER_ROUTER_ID, None)
                .unwrap_or("")
        }
    }

    #[inline]
    pub(crate) fn active(&self) -> bool {
        // SAFETY: FbPeerUpdate is only constructed from verified FlatBuffers data.
        unsafe {
            self.tab
                .get::<bool>(VT_PEER_ACTIVE, Some(false))
                .unwrap_or(false)
        }
    }

    #[inline]
    pub(crate) fn uptime_sec(&self) -> u64 {
        // SAFETY: FbPeerUpdate is only constructed from verified FlatBuffers data.
        unsafe {
            self.tab
                .get::<u64>(VT_PEER_UPTIME_SEC, Some(0))
                .unwrap_or(0)
        }
    }

    #[inline]
    pub(crate) fn rssi_dbm(&self) -> i32 {
        // SAFETY: FbPeerUpdate is only constructed from verified FlatBuffers data.
        unsafe { self.tab.get::<i32>(VT_PEER_RSSI_DBM, Some(0)).unwrap_or(0) }
    }

    #[inline]
    pub(crate) fn cpu_load(&self) -> f64 {
        // SAFETY: FbPeerUpdate is only constructed from verified FlatBuffers data.
        unsafe {
            self.tab
                .get::<f64>(VT_PEER_CPU_LOAD, Some(0.0))
                .unwrap_or(0.0)
        }
    }

    #[inline]
    pub(crate) fn tags(&self) -> Option<Vector<'a, ForwardsUOffset<&'a str>>> {
        // SAFETY: FbPeerUpdate is only constructed from verified FlatBuffers data.
        unsafe {
            self.tab
                .get::<ForwardsUOffset<Vector<'a, ForwardsUOffset<&'a str>>>>(VT_PEER_TAGS, None)
        }
    }

    #[inline]
    pub(crate) fn prefixes(&self) -> Option<Vector<'a, u32>> {
        // SAFETY: FbPeerUpdate is only constructed from verified FlatBuffers data.
        unsafe {
            self.tab
                .get::<ForwardsUOffset<Vector<'a, u32>>>(VT_PEER_PREFIXES, None)
        }
    }

    #[inline]
    pub(crate) fn location(&self) -> Option<FbLocation<'a>> {
        // SAFETY: FbPeerUpdate is only constructed from verified FlatBuffers data.
        unsafe {
            self.tab
                .get::<ForwardsUOffset<FbLocation<'a>>>(VT_PEER_LOCATION, None)
        }
    }

    #[inline]
    pub(crate) fn neighbors(&self) -> Option<Vector<'a, ForwardsUOffset<FbNeighbor<'a>>>> {
        // SAFETY: FbPeerUpdate is only constructed from verified FlatBuffers data.
        unsafe {
            self.tab
                .get::<ForwardsUOffset<Vector<'a, ForwardsUOffset<FbNeighbor<'a>>>>>(
                    VT_PEER_NEIGHBORS,
                    None,
                )
        }
    }

    #[inline]
    pub(crate) fn sequence(&self) -> u64 {
        // SAFETY: FbPeerUpdate is only constructed from verified FlatBuffers data.
        unsafe { self.tab.get::<u64>(VT_PEER_SEQUENCE, Some(0)).unwrap_or(0) }
    }
}

/// Encodes `DerivePeerUpdate` matching the canonical 600-byte FlatBuffers layout in Go & Java.
pub(crate) fn encode_peer<'b>(
    b: &'b mut FlatBufferBuilder<'_>,
    p: &DerivePeerUpdate,
    neigh_offs: &mut Vec<WIPOffset<TableFinishedWIPOffset>>,
    tag_offs: &mut Vec<WIPOffset<&'static str>>,
) -> &'b [u8] {
    b.reset();

    // 1. Serialize Location strings & Location table first
    let loc_off = p.location.as_ref().map(|loc| {
        let reg_off = b.create_string(&loc.region);
        let dc_off = b.create_string(&loc.datacenter);
        let city_off = b.create_string(&loc.city);

        let start = b.start_table();
        b.push_slot_always(VT_LOC_REGION, reg_off);
        b.push_slot_always(VT_LOC_DATACENTER, dc_off);
        b.push_slot_always(VT_LOC_CITY, city_off);
        b.push_slot::<u32>(VT_LOC_RACK, loc.rack, 0);
        b.push_slot::<f32>(VT_LOC_LATITUDE, loc.latitude, 0.0);
        b.push_slot::<f32>(VT_LOC_LONGITUDE, loc.longitude, 0.0);
        b.end_table(start)
    });

    // 2. Serialize each Neighbor string & table in reverse order, then Neighbors vector
    let n_count = p.neighbors.len();
    neigh_offs.clear();
    neigh_offs.resize(n_count, WIPOffset::new(0));
    for i in (0..n_count).rev() {
        let nb = &p.neighbors[i];
        let rtr_off = b.create_string(&nb.router);
        let start = b.start_table();
        b.push_slot::<u32>(VT_NEIGH_PEER_ASN, nb.peer_asn, 0);
        b.push_slot_always(VT_NEIGH_ROUTER, rtr_off);
        b.push_slot::<u32>(VT_NEIGH_LATENCY_US, nb.latency_us, 0);
        b.push_slot::<bool>(VT_NEIGH_ESTABLISHED, nb.established, false);
        neigh_offs[i] = b.end_table(start);
    }
    b.start_vector::<WIPOffset<TableFinishedWIPOffset>>(n_count);
    for i in (0..n_count).rev() {
        b.push(neigh_offs[i]);
    }
    let neighbors_vec_off = b.end_vector::<WIPOffset<TableFinishedWIPOffset>>(n_count);

    // 3. Serialize Tags strings in reverse order and vector
    let t_count = p.tags.len();
    tag_offs.clear();
    tag_offs.resize(t_count, WIPOffset::new(0));
    for i in (0..t_count).rev() {
        let off = b.create_string(&p.tags[i]);
        tag_offs[i] = WIPOffset::new(off.value());
    }
    b.start_vector::<WIPOffset<&str>>(t_count);
    for i in (0..t_count).rev() {
        b.push(tag_offs[i]);
    }
    let tags_vec_off = b.end_vector::<WIPOffset<&str>>(t_count);

    // 4. Serialize Prefixes uint32 vector
    let p_count = p.prefixes.len();
    b.start_vector::<u32>(p_count);
    for i in (0..p_count).rev() {
        b.push(p.prefixes[i]);
    }
    let prefixes_vec_off = b.end_vector::<u32>(p_count);

    // 5. Serialize RouterID string and root PeerUpdate table
    let router_id_off = b.create_string(&p.router_id);

    let root_start = b.start_table();
    b.push_slot::<u32>(VT_PEER_ASN, p.asn, 0);
    b.push_slot_always(VT_PEER_ROUTER_ID, router_id_off);
    b.push_slot::<bool>(VT_PEER_ACTIVE, p.active, false);
    b.push_slot::<u64>(VT_PEER_UPTIME_SEC, p.uptime_sec, 0);
    b.push_slot::<i32>(VT_PEER_RSSI_DBM, p.rssi_dbm, 0);
    b.push_slot::<f64>(VT_PEER_CPU_LOAD, p.cpu_load, 0.0);
    b.push_slot_always(VT_PEER_TAGS, tags_vec_off);
    b.push_slot_always(VT_PEER_PREFIXES, prefixes_vec_off);
    if let Some(loc_off) = loc_off {
        b.push_slot_always(VT_PEER_LOCATION, loc_off);
    }
    b.push_slot_always(VT_PEER_NEIGHBORS, neighbors_vec_off);
    b.push_slot::<u64>(VT_PEER_SEQUENCE, p.sequence, 0);
    let root = b.end_table(root_start);

    b.finish(root, None);
    b.finished_data()
}

/// Re-encodes from a verified zero-copy `FbPeerUpdate` with optional field overrides (zero String allocs).
pub(crate) fn reencode_from_fb<'b>(
    b: &'b mut FlatBufferBuilder<'_>,
    src: &FbPeerUpdate<'_>,
    sequence_override: Option<u64>,
    datacenter_override: Option<&str>,
    neigh_offs: &mut Vec<WIPOffset<TableFinishedWIPOffset>>,
    tag_offs: &mut Vec<WIPOffset<&'static str>>,
) -> &'b [u8] {
    b.reset();

    let loc_off = src.location().map(|loc| {
        let reg_off = b.create_string(loc.region());
        let dc_off = b.create_string(datacenter_override.unwrap_or_else(|| loc.datacenter()));
        let city_off = b.create_string(loc.city());

        let start = b.start_table();
        b.push_slot_always(VT_LOC_REGION, reg_off);
        b.push_slot_always(VT_LOC_DATACENTER, dc_off);
        b.push_slot_always(VT_LOC_CITY, city_off);
        b.push_slot::<u32>(VT_LOC_RACK, loc.rack(), 0);
        b.push_slot::<f32>(VT_LOC_LATITUDE, loc.latitude(), 0.0);
        b.push_slot::<f32>(VT_LOC_LONGITUDE, loc.longitude(), 0.0);
        b.end_table(start)
    });

    let neighbors_vec_off = src.neighbors().map(|neighs| {
        let n_count = neighs.len();
        neigh_offs.clear();
        neigh_offs.resize(n_count, WIPOffset::new(0));
        for i in (0..n_count).rev() {
            let nb = neighs.get(i);
            let rtr_off = b.create_string(nb.router());
            let start = b.start_table();
            b.push_slot::<u32>(VT_NEIGH_PEER_ASN, nb.peer_asn(), 0);
            b.push_slot_always(VT_NEIGH_ROUTER, rtr_off);
            b.push_slot::<u32>(VT_NEIGH_LATENCY_US, nb.latency_us(), 0);
            b.push_slot::<bool>(VT_NEIGH_ESTABLISHED, nb.established(), false);
            neigh_offs[i] = b.end_table(start);
        }
        b.start_vector::<WIPOffset<TableFinishedWIPOffset>>(n_count);
        for i in (0..n_count).rev() {
            b.push(neigh_offs[i]);
        }
        b.end_vector::<WIPOffset<TableFinishedWIPOffset>>(n_count)
    });

    let tags_vec_off = src.tags().map(|tags| {
        let t_count = tags.len();
        tag_offs.clear();
        tag_offs.resize(t_count, WIPOffset::new(0));
        for i in (0..t_count).rev() {
            let off = b.create_string(tags.get(i));
            tag_offs[i] = WIPOffset::new(off.value());
        }
        b.start_vector::<WIPOffset<&str>>(t_count);
        for i in (0..t_count).rev() {
            b.push(tag_offs[i]);
        }
        b.end_vector::<WIPOffset<&str>>(t_count)
    });

    let prefixes_vec_off = src.prefixes().map(|prefs| {
        let p_count = prefs.len();
        b.start_vector::<u32>(p_count);
        for i in (0..p_count).rev() {
            b.push(prefs.get(i));
        }
        b.end_vector::<u32>(p_count)
    });

    let router_id_off = b.create_string(src.router_id());

    let root_start = b.start_table();
    b.push_slot::<u32>(VT_PEER_ASN, src.asn(), 0);
    b.push_slot_always(VT_PEER_ROUTER_ID, router_id_off);
    b.push_slot::<bool>(VT_PEER_ACTIVE, src.active(), false);
    b.push_slot::<u64>(VT_PEER_UPTIME_SEC, src.uptime_sec(), 0);
    b.push_slot::<i32>(VT_PEER_RSSI_DBM, src.rssi_dbm(), 0);
    b.push_slot::<f64>(VT_PEER_CPU_LOAD, src.cpu_load(), 0.0);
    if let Some(tags_vec_off) = tags_vec_off {
        b.push_slot_always(VT_PEER_TAGS, tags_vec_off);
    }
    if let Some(prefixes_vec_off) = prefixes_vec_off {
        b.push_slot_always(VT_PEER_PREFIXES, prefixes_vec_off);
    }
    if let Some(loc_off) = loc_off {
        b.push_slot_always(VT_PEER_LOCATION, loc_off);
    }
    if let Some(neighbors_vec_off) = neighbors_vec_off {
        b.push_slot_always(VT_PEER_NEIGHBORS, neighbors_vec_off);
    }
    b.push_slot::<u64>(
        VT_PEER_SEQUENCE,
        sequence_override.unwrap_or_else(|| src.sequence()),
        0,
    );
    let root = b.end_table(root_start);

    b.finish(root, None);
    b.finished_data()
}

/// Full 11-field verified decode and checksum matching `checksum_generated`.
#[inline]
pub(crate) fn decode_checksum(buf: &[u8]) -> Result<u64, InvalidFlatbuffer> {
    let m = flatbuffers::root::<FbPeerUpdate<'_>>(buf)?;
    let mut acc = u64::from(m.asn())
        .wrapping_add(m.router_id().len() as u64)
        .wrapping_add(u64::from(m.active()))
        .wrapping_add(m.uptime_sec())
        .wrapping_add(i64::from(m.rssi_dbm()) as u64)
        .wrapping_add(m.cpu_load().to_bits())
        .wrapping_add(m.sequence());
    if let Some(tags) = m.tags() {
        for t in tags.iter() {
            acc = acc.wrapping_add(t.len() as u64);
        }
    }
    if let Some(prefixes) = m.prefixes() {
        for p in prefixes.iter() {
            acc = acc.wrapping_add(u64::from(p));
        }
    }
    if let Some(loc) = m.location() {
        acc = acc
            .wrapping_add(loc.region().len() as u64)
            .wrapping_add(loc.datacenter().len() as u64)
            .wrapping_add(loc.city().len() as u64)
            .wrapping_add(u64::from(loc.rack()))
            .wrapping_add(u64::from(loc.latitude().to_bits()))
            .wrapping_add(u64::from(loc.longitude().to_bits()));
    }
    if let Some(neighbors) = m.neighbors() {
        for n in neighbors.iter() {
            acc = acc
                .wrapping_add(u64::from(n.peer_asn()))
                .wrapping_add(n.router().len() as u64)
                .wrapping_add(u64::from(n.latency_us()))
                .wrapping_add(u64::from(n.established()));
        }
    }
    Ok(acc)
}

#[inline]
fn read_u16_le(buf: &[u8], pos: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(pos..pos.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[inline]
fn read_u32_le(buf: &[u8], pos: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(pos..pos.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

#[inline]
fn read_i32_le(buf: &[u8], pos: usize) -> Option<i32> {
    let bytes: [u8; 4] = buf.get(pos..pos.checked_add(4)?)?.try_into().ok()?;
    Some(i32::from_le_bytes(bytes))
}

#[inline]
fn table_field_pos(buf: &[u8], table_pos: usize, vtable_offset: VOffsetT) -> Option<usize> {
    let vtable_rel = read_i32_le(buf, table_pos)?;
    let vtable_pos = if vtable_rel >= 0 {
        table_pos.checked_sub(vtable_rel as usize)?
    } else {
        table_pos.checked_add(vtable_rel.unsigned_abs() as usize)?
    };
    let vtable_len = usize::from(read_u16_le(buf, vtable_pos)?);
    let slot = usize::from(vtable_offset);
    if slot + 2 > vtable_len {
        return None;
    }
    let field_off = usize::from(read_u16_le(buf, vtable_pos.checked_add(slot)?)?);
    if field_off == 0 {
        return None;
    }
    table_pos.checked_add(field_off)
}

/// Direct O(1) zero-copy vtable lookup for `peer.location.city` with bounds and UTF-8 validation.
#[inline]
pub(crate) fn lookup_city(buf: &[u8]) -> Option<&str> {
    let root_pos = read_u32_le(buf, 0)? as usize;
    let loc_field = table_field_pos(buf, root_pos, VT_PEER_LOCATION)?;
    let loc_pos = loc_field.checked_add(read_u32_le(buf, loc_field)? as usize)?;
    let city_field = table_field_pos(buf, loc_pos, VT_LOC_CITY)?;
    let city_pos = city_field.checked_add(read_u32_le(buf, city_field)? as usize)?;
    let len = read_u32_le(buf, city_pos)? as usize;
    let start = city_pos.checked_add(4)?;
    let end = start.checked_add(len)?;
    std::str::from_utf8(buf.get(start..end)?).ok()
}
