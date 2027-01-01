//! The message layer (Matter Core spec 4.4): the message header that travels in clear, and the
//! protocol (exchange) header that is encrypted with the payload in a secure session.

use crate::Error;

/// The unsecured session's id.
pub const UNSECURED_SESSION: u16 = 0;
/// Bytes of the AES-CCM tag that follows an encrypted payload.
pub const MIC_LEN: usize = 16;
/// The largest UDP message mtsm sends or accepts (spec 4.4.4: 1280-byte IPv6 minimum MTU minus
/// the IPv6 and UDP headers).
pub const MAX_UDP_MESSAGE: usize = 1232;

/// Where a message goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    None,
    Node(u64),
    Group(u16),
}

/// The message header (spec 4.4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageHeader {
    pub session_id: u16,
    /// Group session (`true`) or unicast (`false`).
    pub group: bool,
    pub privacy: bool,
    pub control: bool,
    pub counter: u32,
    pub source: Option<u64>,
    pub destination: Destination,
    /// Message extensions, kept as they came (no extension is defined yet).
    pub extensions: Option<Vec<u8>>,
}

impl MessageHeader {
    pub fn unicast(session_id: u16, counter: u32) -> MessageHeader {
        MessageHeader {
            session_id,
            group: false,
            privacy: false,
            control: false,
            counter,
            source: None,
            destination: Destination::None,
            extensions: None,
        }
    }

    /// The security flags byte, which is also the first byte of the AES-CCM nonce.
    pub fn security_flags(&self) -> u8 {
        let mut f = 0u8;
        if self.privacy {
            f |= 0x80;
        }
        if self.control {
            f |= 0x40;
        }
        if self.extensions.is_some() {
            f |= 0x20;
        }
        if self.group {
            f |= 0x01;
        }
        f
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let mut flags = 0u8;
        if self.source.is_some() {
            flags |= 0x04;
        }
        match self.destination {
            Destination::None => {}
            Destination::Node(_) => flags |= 0x01,
            Destination::Group(_) => flags |= 0x02,
        }
        out.push(flags);
        out.extend_from_slice(&self.session_id.to_le_bytes());
        out.push(self.security_flags());
        out.extend_from_slice(&self.counter.to_le_bytes());
        if let Some(s) = self.source {
            out.extend_from_slice(&s.to_le_bytes());
        }
        match self.destination {
            Destination::None => {}
            Destination::Node(n) => out.extend_from_slice(&n.to_le_bytes()),
            Destination::Group(g) => out.extend_from_slice(&g.to_le_bytes()),
        }
        if let Some(x) = &self.extensions {
            out.extend_from_slice(&(x.len() as u16).to_le_bytes());
            out.extend_from_slice(x);
        }
    }

    /// Decodes the header at the start of `data`; returns it and the header's length (the
    /// additional authenticated data of a secure message is `data[..len]`).
    pub fn decode(data: &[u8]) -> Result<(MessageHeader, usize), Error> {
        let mut r = Cursor { data, pos: 0 };
        let flags = r.u8()?;
        if flags >> 4 != 0 {
            return Err(Error::Malformed("message version"));
        }
        let session_id = r.u16()?;
        let sec = r.u8()?;
        let group = match sec & 0x03 {
            0 => false,
            1 => true,
            _ => return Err(Error::Malformed("session type")),
        };
        let counter = r.u32()?;
        let source = if flags & 0x04 != 0 { Some(r.u64()?) } else { None };
        let destination = match flags & 0x03 {
            0 => Destination::None,
            1 => Destination::Node(r.u64()?),
            2 => Destination::Group(r.u16()?),
            _ => return Err(Error::Malformed("destination flags")),
        };
        let extensions = if sec & 0x20 != 0 {
            let n = r.u16()? as usize;
            Some(r.take(n)?.to_vec())
        } else {
            None
        };
        let header = MessageHeader {
            session_id,
            group,
            privacy: sec & 0x80 != 0,
            control: sec & 0x40 != 0,
            counter,
            source,
            destination,
            extensions,
        };
        Ok((header, r.pos))
    }

    /// The AES-CCM nonce (spec 4.8.1.1): security flags, counter, source node id.
    pub fn nonce(&self, source_node: u64) -> [u8; 13] {
        let mut n = [0u8; 13];
        n[0] = self.security_flags();
        n[1..5].copy_from_slice(&self.counter.to_le_bytes());
        n[5..13].copy_from_slice(&source_node.to_le_bytes());
        n
    }
}

/// The protocol header (spec 4.4.3), at the start of the (decrypted) payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolHeader {
    pub initiator: bool,
    /// Carries an acknowledgement of `ack`.
    pub ack: Option<u32>,
    pub needs_ack: bool,
    pub opcode: u8,
    pub exchange_id: u16,
    pub vendor_id: u16,
    pub protocol_id: u16,
    pub secured_extensions: Option<Vec<u8>>,
}

impl ProtocolHeader {
    pub fn new(protocol_id: u16, opcode: u8, exchange_id: u16, initiator: bool) -> ProtocolHeader {
        ProtocolHeader {
            initiator,
            ack: None,
            needs_ack: false,
            opcode,
            exchange_id,
            vendor_id: 0,
            protocol_id,
            secured_extensions: None,
        }
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let mut f = 0u8;
        if self.initiator {
            f |= 0x01;
        }
        if self.ack.is_some() {
            f |= 0x02;
        }
        if self.needs_ack {
            f |= 0x04;
        }
        if self.secured_extensions.is_some() {
            f |= 0x08;
        }
        if self.vendor_id != 0 {
            f |= 0x10;
        }
        out.push(f);
        out.push(self.opcode);
        out.extend_from_slice(&self.exchange_id.to_le_bytes());
        if self.vendor_id != 0 {
            out.extend_from_slice(&self.vendor_id.to_le_bytes());
        }
        out.extend_from_slice(&self.protocol_id.to_le_bytes());
        if let Some(a) = self.ack {
            out.extend_from_slice(&a.to_le_bytes());
        }
        if let Some(x) = &self.secured_extensions {
            out.extend_from_slice(&(x.len() as u16).to_le_bytes());
            out.extend_from_slice(x);
        }
    }

    /// Decodes the protocol header; returns it and where the application payload starts.
    pub fn decode(data: &[u8]) -> Result<(ProtocolHeader, usize), Error> {
        let mut r = Cursor { data, pos: 0 };
        let f = r.u8()?;
        let opcode = r.u8()?;
        let exchange_id = r.u16()?;
        let vendor_id = if f & 0x10 != 0 { r.u16()? } else { 0 };
        let protocol_id = r.u16()?;
        let ack = if f & 0x02 != 0 { Some(r.u32()?) } else { None };
        let secured_extensions = if f & 0x08 != 0 {
            let n = r.u16()? as usize;
            Some(r.take(n)?.to_vec())
        } else {
            None
        };
        Ok((
            ProtocolHeader {
                initiator: f & 0x01 != 0,
                ack,
                needs_ack: f & 0x04 != 0,
                opcode,
                exchange_id,
                vendor_id,
                protocol_id,
                secured_extensions,
            },
            r.pos,
        ))
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let s = self.data.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Error> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, Error> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        let s = self.take(8)?;
        let mut b = [0u8; 8];
        b.copy_from_slice(s);
        Ok(u64::from_le_bytes(b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip() {
        let mut h = MessageHeader::unicast(0x1234, 0xdead_beef);
        h.source = Some(0x0102_0304_0506_0708);
        h.destination = Destination::Node(42);
        let mut out = Vec::new();
        h.encode_into(&mut out);
        assert_eq!(out[0], 0x05);
        let (d, len) = MessageHeader::decode(&out).unwrap();
        assert_eq!(d, h);
        assert_eq!(len, out.len());
        let n = h.nonce(7);
        assert_eq!(n[0], 0);
        assert_eq!(&n[1..5], &0xdead_beefu32.to_le_bytes());
    }

    #[test]
    fn protocol_header_round_trip() {
        let mut p = ProtocolHeader::new(1, 0x05, 0x4321, false);
        p.ack = Some(99);
        p.needs_ack = true;
        let mut out = Vec::new();
        p.encode_into(&mut out);
        out.extend_from_slice(b"payload");
        let (d, at) = ProtocolHeader::decode(&out).unwrap();
        assert_eq!(d, p);
        assert_eq!(&out[at..], b"payload");
    }

    #[test]
    fn rejects_bad_version() {
        assert!(MessageHeader::decode(&[0x10, 0, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(MessageHeader::decode(&[0x00, 0, 0]).is_err());
    }
}
