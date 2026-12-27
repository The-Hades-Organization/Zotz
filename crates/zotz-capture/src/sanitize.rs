//! Saneamento de capturas `pcap`/`pcapng`: mascara os valores sensíveis da carga (por fluxo TCP remontado e por
//! datagrama UDP), troca os endereços MAC e IP dos cabeçalhos por fictícios consistentes e recalcula os checksums
//! de IPv4, TCP e UDP. Quadros que o saneador não sabe ler por inteiro (ARP, ICMP, fragmentos, cortados) não saem
//! no arquivo: o que não dá para inspecionar não é compartilhado.

use std::collections::HashMap;
use std::fmt;
use std::io;

use crate::mask::{Masker, SensitiveKind};
use crate::pcap::{Capture, CaptureError, LinkType, Timestamp};
use crate::relay::RecordingError;

/// Bytes that stand for a hole in a stream, however large it is: what is on its two sides is not read as one value, and
/// a sequence number far from the others does not cost memory.
const MAX_HOLE_BYTES: i64 = 16;
/// How many connections with the same addresses and ports a segment can belong to.
const MAX_RECENT_FLOWS: usize = 8;
/// How far from each other the segments of one connection can be captured out of order, its SYN included. Beyond it a
/// segment starts a flow of its own.
const MAX_REORDER_BYTES: i64 = 1 << 20;
const ETHERNET_HEADER_LEN: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;
const LINUX_SLL_HEADER_LEN: usize = 16;
const TCP_SYN: u8 = 0x02;
const PROTOCOL_TCP: u8 = 6;
const PROTOCOL_UDP: u8 = 17;
const MAC_LEN: usize = 6;

/// Erro do saneamento ou da exportação.
#[derive(Debug)]
pub enum SanitizeError {
    Capture(CaptureError),
    Recording(RecordingError),
    Io(io::Error),
    /// Tipo de enlace que o saneador não reescreve.
    UnsupportedLink(u32),
}

impl fmt::Display for SanitizeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capture(err) => write!(f, "{err}"),
            Self::Recording(err) => write!(f, "{err}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::UnsupportedLink(code) => write!(
                f,
                "link type {code} cannot be sanitized (Ethernet, raw IP and Linux cooked are supported)"
            ),
        }
    }
}

impl std::error::Error for SanitizeError {}

impl From<CaptureError> for SanitizeError {
    fn from(err: CaptureError) -> Self {
        Self::Capture(err)
    }
}

impl From<RecordingError> for SanitizeError {
    fn from(err: RecordingError) -> Self {
        Self::Recording(err)
    }
}

impl From<io::Error> for SanitizeError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Um quadro já saneado, pronto para o escritor de `pcap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedFrame {
    pub timestamp: Timestamp,
    pub data: Vec<u8>,
    pub original_len: u32,
}

/// Contagens do saneamento (nunca valores).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SanitizeStats {
    pub frames_in: u64,
    pub frames_out: u64,
    /// Quadros descartados por não serem IPv4/IPv6 com TCP/UDP inteiro e sem fragmentação.
    pub frames_dropped: u64,
}

/// Resultado: o tipo de enlace comum, os quadros e as contagens.
#[derive(Debug)]
pub struct Sanitized {
    pub link_type: LinkType,
    pub frames: Vec<SanitizedFrame>,
    pub stats: SanitizeStats,
}

/// Onde as partes de um quadro estão. Os deslocamentos são do início do quadro.
#[derive(Debug, Clone, Copy)]
struct Layout {
    /// Endereços de enlace a trocar (início de um MAC de 6 bytes), até dois.
    macs: [Option<usize>; 2],
    ip: usize,
    ip_header_len: usize,
    v6: bool,
    l4: usize,
    tcp: bool,
    payload: usize,
    /// Fim do quadro IP segundo o cabeçalho, limitado ao que foi capturado.
    end: usize,
    /// O cabeçalho IP declara mais bytes do que a captura guardou: os checksums não dá para refazer.
    cut: bool,
}

fn be16(data: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([data[at], data[at + 1]]))
}

/// Localiza as camadas de um quadro, ou `None` se ele não é IPv4/IPv6 + TCP/UDP completo e sem fragmentação.
fn locate(link: LinkType, data: &[u8]) -> Option<Layout> {
    let mut macs = [None, None];
    let (ether_type, ip) = match link {
        LinkType::Ethernet => {
            if data.len() < ETHERNET_HEADER_LEN {
                return None;
            }
            macs = [Some(0), Some(MAC_LEN)];
            let mut ether_type = be16(data, 12) as u16;
            let mut at = ETHERNET_HEADER_LEN;
            while ether_type == ETHERTYPE_VLAN || ether_type == ETHERTYPE_QINQ {
                if data.len() < at + 4 {
                    return None;
                }
                ether_type = be16(data, at + 2) as u16;
                at += 4;
            }
            (ether_type, at)
        }
        LinkType::RawIp => (
            match data.first()? >> 4 {
                4 => ETHERTYPE_IPV4,
                6 => ETHERTYPE_IPV6,
                _ => return None,
            },
            0,
        ),
        LinkType::LinuxSll => {
            if data.len() < LINUX_SLL_HEADER_LEN {
                return None;
            }
            if be16(data, 4) == MAC_LEN {
                macs[0] = Some(6);
            }
            (be16(data, 14) as u16, LINUX_SLL_HEADER_LEN)
        }
        _ => return None,
    };
    let (v6, ip_header_len, protocol, l4, end) = match ether_type {
        ETHERTYPE_IPV4 => {
            if data.len() < ip + 20 || data[ip] >> 4 != 4 {
                return None;
            }
            let header_len = usize::from(data[ip] & 0x0F) * 4;
            let fragment = be16(data, ip + 6) & 0x3FFF;
            if header_len < 20 || fragment != 0 || data.len() < ip + header_len {
                return None;
            }
            let total = be16(data, ip + 2);
            if total < header_len {
                return None;
            }
            (false, header_len, data[ip + 9], ip + header_len, ip + total)
        }
        ETHERTYPE_IPV6 => {
            if data.len() < ip + 40 || data[ip] >> 4 != 6 {
                return None;
            }
            let mut next = data[ip + 6];
            let mut at = ip + 40;
            // Cabeçalhos de extensão que dá para atravessar; fragmento e o resto saem.
            while matches!(next, 0 | 43 | 60) {
                if data.len() < at + 8 {
                    return None;
                }
                next = data[at];
                at += (usize::from(data[at + 1]) + 1) * 8;
            }
            if data.len() < at {
                return None;
            }
            (true, 40, next, at, ip + 40 + be16(data, ip + 4))
        }
        _ => return None,
    };
    let tcp = match protocol {
        PROTOCOL_TCP => true,
        PROTOCOL_UDP => false,
        _ => return None,
    };
    let cut = end > data.len();
    let end = end.min(data.len());
    let header = if tcp {
        if end < l4 + 20 {
            return None;
        }
        usize::from(data[l4 + 12] >> 4) * 4
    } else {
        8
    };
    if header < if tcp { 20 } else { 8 } || end < l4 + header {
        return None;
    }
    Some(Layout {
        macs,
        ip,
        ip_header_len,
        v6,
        l4,
        tcp,
        payload: l4 + header,
        end,
        cut,
    })
}

/// Soma de complemento de um de 16 bits.
fn ones_complement_sum(parts: &[&[u8]]) -> u32 {
    let mut sum = 0u32;
    let mut carry: Option<u8> = None;
    for part in parts {
        for byte in *part {
            match carry.take() {
                Some(high) => sum += u32::from(u16::from_be_bytes([high, *byte])),
                None => carry = Some(*byte),
            }
        }
    }
    if let Some(high) = carry {
        sum += u32::from(u16::from_be_bytes([high, 0]));
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum
}

fn checksum(parts: &[&[u8]]) -> u16 {
    !(ones_complement_sum(parts) as u16)
}

/// Refaz o checksum do cabeçalho IPv4 e o do TCP/UDP. O do transporte só é refeito se o quadro está inteiro.
fn recompute_checksums(data: &mut [u8], layout: &Layout) {
    if !layout.v6 {
        let ip = layout.ip;
        data[ip + 10] = 0;
        data[ip + 11] = 0;
        let sum = checksum(&[&data[ip..ip + layout.ip_header_len]]);
        data[ip + 10..ip + 12].copy_from_slice(&sum.to_be_bytes());
    }
    if layout.cut {
        return;
    }
    let l4 = layout.l4;
    let segment_len = layout.end - l4;
    let at = if layout.tcp { l4 + 16 } else { l4 + 6 };
    // UDP sobre IPv4 com checksum zero significa "sem checksum": continua assim.
    if !layout.tcp && !layout.v6 && data[at] == 0 && data[at + 1] == 0 {
        return;
    }
    data[at] = 0;
    data[at + 1] = 0;
    let (source, destination) = if layout.v6 {
        (layout.ip + 8..layout.ip + 24, layout.ip + 24..layout.ip + 40)
    } else {
        (layout.ip + 12..layout.ip + 16, layout.ip + 16..layout.ip + 20)
    };
    let protocol = if layout.tcp { PROTOCOL_TCP } else { PROTOCOL_UDP };
    let length = (segment_len as u32).to_be_bytes();
    let tail = [0, 0, 0, protocol];
    let v4_tail = [0, protocol];
    let mut sum = if layout.v6 {
        checksum(&[&data[source], &data[destination], &length, &tail, &data[l4..layout.end]])
    } else {
        checksum(&[
            &data[source],
            &data[destination],
            &v4_tail,
            &(segment_len as u16).to_be_bytes(),
            &data[l4..layout.end],
        ])
    };
    // UDP: um checksum calculado em zero vai como 0xFFFF.
    if !layout.tcp && sum == 0 {
        sum = 0xFFFF;
    }
    data[at..at + 2].copy_from_slice(&sum.to_be_bytes());
}

/// Refaz os checksums de um quadro montado por quem conhece o formato (usado pelo exportador).
pub(crate) fn fix_checksums(link: LinkType, data: &mut [u8]) {
    if let Some(layout) = locate(link, data) {
        recompute_checksums(data, &layout);
    }
}

struct Segment {
    frame: usize,
    start: usize,
    end: usize,
    /// Posição do primeiro byte da carga no fluxo, relativa ao primeiro segmento visto.
    offset: i64,
}

/// One direction of a TCP connection.
struct Flow {
    /// The sequence number of its SYN, when the capture has it.
    syn: Option<u32>,
    /// The sequence number of the last segment and its offset: the numbers wrap, the offsets do not.
    last: (u32, i64),
    /// The offsets between which there are segments.
    low: i64,
    high: i64,
    segments: Vec<Segment>,
}

impl Flow {
    fn offset_of(&self, sequence: u32) -> i64 {
        let (last, offset) = self.last;
        offset + i64::from(sequence.wrapping_sub(last) as i32)
    }

    /// How far `sequence` is from what the flow has: 0 inside it and right after it.
    fn distance(&self, sequence: u32) -> i64 {
        let offset = self.offset_of(sequence);
        (self.low - offset).max(offset - self.high).max(0)
    }

    /// Whether the SYN of `sequence` is the one of this flow, repeated or captured after the data.
    fn is_opened_by(&self, sequence: u32) -> bool {
        let before = self.low - self.offset_of(sequence.wrapping_add(1));
        self.syn
            .map_or((0..MAX_REORDER_BYTES).contains(&before), |syn| syn == sequence)
    }

    fn push(&mut self, frame: usize, payload: std::ops::Range<usize>, sequence: u32) {
        let offset = self.offset_of(sequence);
        self.last = (sequence, offset);
        let end = offset + payload.len() as i64;
        let empty = self.segments.is_empty();
        self.low = if empty { offset } else { self.low.min(offset) };
        self.high = if empty { end } else { self.high.max(end) };
        self.segments.push(Segment {
            frame,
            start: payload.start,
            end: payload.end,
            offset,
        });
    }
}

/// Addresses and ports of one direction, before any replacement.
type FlowKey = (bool, Vec<u8>, Vec<u8>);

/// A port can be used again by another connection, whose numbers start elsewhere. Captures can be out of order and have
/// a SYN that opens nothing, so a SYN only adds a flow: each segment goes to the one whose data it is nearest to.
#[derive(Default)]
struct Flows {
    /// The last flows of each pair of addresses and ports, the newest at the end.
    recent: HashMap<FlowKey, Vec<usize>>,
    all: Vec<Flow>,
}

impl Flows {
    /// The flow of a segment with this number, which is the one of its SYN when `syn` is set.
    fn of(&mut self, key: FlowKey, sequence: u32, syn: bool) -> &mut Flow {
        let recent = self.recent.entry(key).or_default();
        let newest_first = recent.iter().rev().copied();
        let known = if syn {
            newest_first
                .clone()
                .find(|index| self.all[*index].is_opened_by(sequence))
        } else {
            newest_first
                .min_by_key(|index| self.all[*index].distance(sequence))
                .filter(|index| self.all[*index].distance(sequence) <= MAX_REORDER_BYTES)
        };
        let index = known.unwrap_or_else(|| {
            // A SYN that nothing followed makes room for this one.
            if recent.last().is_some_and(|index| self.all[*index].segments.is_empty()) {
                recent.pop();
            } else if recent.len() == MAX_RECENT_FLOWS {
                recent.remove(0);
            }
            self.all.push(Flow {
                syn: None,
                last: (sequence.wrapping_add(u32::from(syn)), 0),
                low: 0,
                high: 0,
                segments: Vec::new(),
            });
            recent.push(self.all.len() - 1);
            self.all.len() - 1
        });
        let flow = &mut self.all[index];
        if syn {
            flow.syn = Some(sequence);
        }
        flow
    }
}

/// Saneia todos os quadros de uma captura.
pub fn sanitize_capture(capture: &Capture, masker: &mut Masker) -> Result<Sanitized, SanitizeError> {
    let mut stats = SanitizeStats::default();
    let mut link_type = None;
    let mut frames: Vec<(SanitizedFrame, Layout)> = Vec::new();
    let mut flows = Flows::default();

    for packet in capture.packets()? {
        let packet = packet?;
        stats.frames_in += 1;
        let link = *link_type.get_or_insert(packet.link_type);
        if !matches!(link, LinkType::Ethernet | LinkType::RawIp | LinkType::LinuxSll) {
            return Err(SanitizeError::UnsupportedLink(link.code()));
        }
        if packet.link_type != link {
            stats.frames_dropped += 1;
            continue;
        }
        let Some(layout) = locate(link, packet.data) else {
            stats.frames_dropped += 1;
            continue;
        };
        let data = packet.data.to_vec();
        let index = frames.len();
        let syn = layout.tcp && data[layout.l4 + 13] & TCP_SYN != 0;
        if layout.tcp && (syn || layout.payload < layout.end) {
            let at = layout.l4 + 4;
            let sequence = u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]]);
            let (source, destination) = address_ranges(&layout);
            let source = [&data[source], &data[layout.l4..layout.l4 + 2]].concat();
            let destination = [&data[destination], &data[layout.l4 + 2..layout.l4 + 4]].concat();
            let flow = flows.of((layout.v6, source, destination), sequence, syn);
            if layout.payload < layout.end {
                flow.push(index, layout.payload..layout.end, sequence.wrapping_add(u32::from(syn)));
            }
        }
        frames.push((
            SanitizedFrame {
                timestamp: packet.timestamp,
                data,
                original_len: packet.original_len,
            },
            layout,
        ));
    }

    // Fluxos TCP: remonta cada direção, mascara o fluxo inteiro e devolve a carga aos segmentos.
    for flow in &flows.all {
        mask_flow(&mut frames, flow, masker);
    }
    for (frame, layout) in &mut frames {
        if !layout.tcp && layout.payload < layout.end {
            masker.mask_in_place(&mut frame.data[layout.payload..layout.end]);
        }
        mask_addresses(&mut frame.data, layout, masker);
        recompute_checksums(&mut frame.data, layout);
    }

    let link_type = link_type.unwrap_or(LinkType::Ethernet);
    stats.frames_out = frames.len() as u64;
    Ok(Sanitized {
        link_type,
        frames: frames.into_iter().map(|(frame, _)| frame).collect(),
        stats,
    })
}

fn address_ranges(layout: &Layout) -> (std::ops::Range<usize>, std::ops::Range<usize>) {
    if layout.v6 {
        (layout.ip + 8..layout.ip + 24, layout.ip + 24..layout.ip + 40)
    } else {
        (layout.ip + 12..layout.ip + 16, layout.ip + 16..layout.ip + 20)
    }
}

/// Masks the segments of a flow as one stream. Two connections can have the same ports and the same numbers, and then
/// there are different bytes for the same place. Each reading of the stream puts on top the segments that no reading had
/// whole yet, over all the others, and a byte is masked when any reading masks it. No segment gets bytes of another.
fn mask_flow(frames: &mut [(SanitizedFrame, Layout)], flow: &Flow, masker: &mut Masker) {
    let segments = &flow.segments;
    let (places, length) = places_of(segments);
    let mut stream = vec![0u8; length];
    // From the last to the first, which is the one that stays: a keep-alive repeats a byte with another value.
    for (segment, place) in segments.iter().zip(&places).rev() {
        let payload = &frames[segment.frame].0.data[segment.start..segment.end];
        stream[*place..place + payload.len()].copy_from_slice(payload);
    }
    let is_whole = |stream: &[u8], place: usize, payload: &[u8]| stream[place..place + payload.len()] == *payload;
    let mut left: Vec<usize> = (0..segments.len())
        .filter(|index| {
            let segment = &segments[*index];
            let payload = &frames[segment.frame].0.data[segment.start..segment.end];
            !is_whole(&stream, places[*index], payload)
        })
        .collect();
    if left.is_empty() {
        masker.mask_in_place(&mut stream);
        for (segment, place) in segments.iter().zip(&places) {
            let payload = &mut frames[segment.frame].0.data[segment.start..segment.end];
            payload.copy_from_slice(&stream[*place..place + payload.len()]);
        }
        return;
    }

    let originals: Vec<Vec<u8>> = segments
        .iter()
        .map(|segment| frames[segment.frame].0.data[segment.start..segment.end].to_vec())
        .collect();
    for reading in 0..MAX_RECENT_FLOWS {
        if reading > 0 {
            if left.is_empty() {
                return;
            }
            for index in (0..segments.len()).rev().chain(left.iter().rev().copied()) {
                let place = places[index];
                stream[place..place + originals[index].len()].copy_from_slice(&originals[index]);
            }
            left.retain(|index| !is_whole(&stream, places[*index], &originals[*index]));
        }
        let mut masked = stream.clone();
        masker.mask_in_place(&mut masked);
        for ((segment, place), original) in segments.iter().zip(&places).zip(&originals) {
            if !is_whole(&stream, *place, original) {
                continue;
            }
            let payload = &mut frames[segment.frame].0.data[segment.start..segment.end];
            for ((byte, original), masked) in payload.iter_mut().zip(original).zip(&masked[*place..]) {
                if byte == original {
                    *byte = *masked;
                }
            }
        }
    }
    for index in left {
        let segment = &segments[index];
        masker.mask_in_place(&mut frames[segment.frame].0.data[segment.start..segment.end]);
    }
}

/// Where each segment goes in the stream, with the holes made short, and the length of the stream.
fn places_of(segments: &[Segment]) -> (Vec<usize>, usize) {
    let mut order: Vec<usize> = (0..segments.len()).collect();
    order.sort_by_key(|index| segments[*index].offset);
    let mut places = vec![0usize; segments.len()];
    let (mut length, mut covered) = (0usize, None);
    for index in order {
        let segment = &segments[index];
        let end = *covered.get_or_insert(segment.offset);
        let hole = segment.offset - end;
        // A segment that starts before what is covered so far overlaps it: the order says it does not start before all.
        let place = if hole > 0 {
            length + hole.min(MAX_HOLE_BYTES) as usize
        } else {
            length - hole.unsigned_abs() as usize
        };
        let size = segment.end - segment.start;
        places[index] = place;
        length = length.max(place + size);
        covered = Some(end.max(segment.offset + size as i64));
    }
    (places, length)
}

fn mask_addresses(data: &mut [u8], layout: &Layout, masker: &mut Masker) {
    for at in layout.macs.into_iter().flatten() {
        masker.mask_whole(&mut data[at..at + MAC_LEN], SensitiveKind::Mac);
    }
    let (source, destination) = address_ranges(layout);
    masker.mask_whole(&mut data[source], SensitiveKind::Ip);
    masker.mask_whole(&mut data[destination], SensitiveKind::Ip);
}
