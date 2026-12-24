//! Outgoing transport: UDP exchange with strict response matching, TCP
//! fallback on truncation, and multi-server querying with server selection.
//!
//! Source ports: every UDP exchange binds a fresh socket to port 0, so the OS
//! picks an ephemeral source port per query (randomised on Linux, BSD and
//! Windows). Together with the random 16-bit id this gives the usual
//! anti-spoofing entropy; we do not manage our own port pool. On top of that,
//! every outgoing query is sent with a case-randomized qname (DNS 0x20,
//! draft-vixie-dnsext-dns0x20) and only a response echoing that exact wire
//! form is accepted, so a spoofer must also guess the case of every letter.
//! A server that mangles the qname case (some middleboxes and load
//! balancers do) would never match; such a server is detected by its
//! silence and switched, per server and temporarily, to canonical
//! lowercase queries with case-insensitive matching (see
//! [`query_servers_observed`] and [`ServerStats::uses_case_randomization`]).

use std::net::SocketAddr;
use std::time::Duration;

use crate::server_selection::ServerStats;

use dnscraft_proto::{Edns, Message, Name, ProtoError, Rcode, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::Instant;

/// EDNS UDP payload size advertised to authoritative servers.
pub const EDNS_PAYLOAD: u16 = 1232;

/// Why an exchange produced no usable response.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("no matching response within the timeout")]
    Timeout,
    #[error("socket error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cannot encode query: {0}")]
    Encode(#[from] ProtoError),
    #[error("invalid response: {0}")]
    BadResponse(&'static str),
    #[error("no candidate servers")]
    NoServers,
}

/// Builds a non-recursive query with EDNS (1232 bytes, DO set) and a random
/// id.
///
/// The qname is sent in a case-randomized wire form (DNS 0x20,
/// draft-vixie-dnsext-dns0x20); see [`randomize_case`]. Callers keep the
/// canonical name as the resolution identity.
pub fn build_query(name: &Name, qtype: RecordType) -> Message {
    let mut msg = Message::query(rand::random::<u16>(), randomize_case(name), qtype);
    msg.header.rd = false;
    let mut edns = Edns::new(EDNS_PAYLOAD);
    edns.dnssec_ok = true;
    msg.edns = Some(edns);
    msg
}

/// Builds a recursive query (RD set) with EDNS (1232 bytes, DO set) and a
/// random id, for stub forwarding.
///
/// Iterative lookups use [`build_query`], which leaves RD clear.
pub fn build_forward_query(name: &Name, qtype: RecordType) -> Message {
    let mut msg = build_query(name, qtype);
    msg.header.rd = true;
    msg
}

/// Sends `query` over UDP to `server` and waits for a matching response;
/// a truncated (TC=1) response is retried over TCP.
///
/// The UDP socket is connected to `server` (the kernel drops datagrams from
/// other sources) and bound to an OS-chosen ephemeral source port. Datagrams
/// that do not decode or do not match (id, QR, opcode, question) are ignored
/// until `timeout` expires. The TCP retry gets its own `timeout` for connect,
/// write and read.
pub async fn exchange(
    server: SocketAddr,
    query: &Message,
    timeout: Duration,
) -> Result<Message, TransportError> {
    exchange_case(server, query, timeout, false).await
}

/// One exchange whose response question is matched byte-exactly (`false`,
/// DNS 0x20) or case-insensitively (`true`, the 0x20 fallback).
async fn exchange_case(
    server: SocketAddr,
    query: &Message,
    timeout: Duration,
    insensitive: bool,
) -> Result<Message, TransportError> {
    let resp = exchange_udp(server, query, timeout, insensitive).await?;
    if resp.header.tc {
        tracing::debug!(%server, "truncated response, retrying over TCP");
        return exchange_tcp_case(server, query, timeout, insensitive).await;
    }
    Ok(resp)
}

async fn exchange_udp(
    server: SocketAddr,
    query: &Message,
    timeout: Duration,
    insensitive: bool,
) -> Result<Message, TransportError> {
    let bind: SocketAddr = if server.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(server).await?;
    socket.send(&query.encode()?).await?;
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 65535];
    loop {
        let len = match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
            Err(_) => return Err(TransportError::Timeout),
            Ok(result) => result?,
        };
        match Message::decode(&buf[..len]) {
            Ok(resp) if matches_query_case(query, &resp, insensitive) => return Ok(resp),
            Ok(_) | Err(_) => {
                tracing::debug!(%server, "ignoring unmatched or malformed datagram");
            }
        }
    }
}

/// One query over a fresh TCP connection (RFC 7766 framing).
pub async fn exchange_tcp(
    server: SocketAddr,
    query: &Message,
    timeout: Duration,
) -> Result<Message, TransportError> {
    exchange_tcp_case(server, query, timeout, false).await
}

async fn exchange_tcp_case(
    server: SocketAddr,
    query: &Message,
    timeout: Duration,
    insensitive: bool,
) -> Result<Message, TransportError> {
    let wire = query.encode()?;
    let frame_len =
        u16::try_from(wire.len()).map_err(|_| TransportError::BadResponse("query too large"))?;
    let work = async {
        let mut stream = TcpStream::connect(server).await?;
        let mut framed = Vec::with_capacity(wire.len() + 2);
        framed.extend_from_slice(&frame_len.to_be_bytes());
        framed.extend_from_slice(&wire);
        stream.write_all(&framed).await?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut buf).await?;
        Ok::<_, std::io::Error>(buf)
    };
    let buf = match tokio::time::timeout(timeout, work).await {
        Err(_) => return Err(TransportError::Timeout),
        Ok(r) => r?,
    };
    let resp =
        Message::decode(&buf).map_err(|_| TransportError::BadResponse("undecodable TCP reply"))?;
    if matches_query_case(query, &resp, insensitive) {
        Ok(resp)
    } else {
        Err(TransportError::BadResponse(
            "TCP reply does not match query",
        ))
    }
}

/// A response together with the server that produced it.
#[derive(Debug)]
pub struct ServerResponse {
    /// The server that answered.
    pub server: SocketAddr,
    /// The response message.
    pub message: Message,
    /// Round-trip time of the successful exchange (including a TCP retry).
    pub rtt: Duration,
    /// `true` only when every server answered but the caller's `accept`
    /// predicate rejected all answers; `message` is then the last rejected one.
    pub lame: bool,
}

/// Tries `candidates` in the order given by `stats` until one gives a valid
/// response. See [`query_servers_with`]; every valid response is accepted
/// (REFUSED, SERVFAIL etc. are returned to the caller, who decides).
pub async fn query_servers(
    candidates: &[SocketAddr],
    query: &Message,
    timeout: Duration,
    stats: &ServerStats,
) -> Result<ServerResponse, TransportError> {
    query_servers_with(candidates, query, timeout, stats, |_| true).await
}

/// Tries `candidates` in `stats.order` until one gives a response accepted by
/// `accept`.
///
/// Contract: a timeout, network error or malformed/mismatching response moves
/// on to the next server (and is penalised in `stats`). A valid response
/// updates the server's smoothed RTT; if `accept` returns `false` (lame:
/// REFUSED, SERVFAIL, non-authoritative, ...) the next server is tried, and if
/// all servers were lame the last lame response is returned with
/// `lame = true`. If no server produced any valid response, the last error is
/// returned (`NoServers` for an empty list).
pub async fn query_servers_with(
    candidates: &[SocketAddr],
    query: &Message,
    timeout: Duration,
    stats: &ServerStats,
    accept: impl Fn(&Message) -> bool,
) -> Result<ServerResponse, TransportError> {
    query_servers_observed(candidates, query, timeout, stats, accept, |_, _| {}).await
}

/// Like [`query_servers_with`], and reports every attempt to `observe`: the
/// server, then its RTT or the stable code of its failure. A reply with
/// SERVFAIL, REFUSED or another error rcode is a failure here even when
/// `accept` takes it.
///
/// DNS 0x20 fallback: a server whose case-randomized exchange times out
/// (it, or a middlebox on the path, may mangle the qname case) is retried
/// once in the same call with the canonical lowercase qname and
/// case-insensitive matching. If that answers, the server is marked in
/// `stats` and later queries to it go out lowercase directly; the fallback
/// is per server and temporary, see [`ServerStats::record_case_mangling`].
pub async fn query_servers_observed(
    candidates: &[SocketAddr],
    query: &Message,
    timeout: Duration,
    stats: &ServerStats,
    accept: impl Fn(&Message) -> bool,
    observe: impl Fn(SocketAddr, Result<Duration, &'static str>),
) -> Result<ServerResponse, TransportError> {
    let mut last_err = TransportError::NoServers;
    let mut lame: Option<ServerResponse> = None;
    for server in stats.order(candidates) {
        // Servers that never answered a randomized query are asked in
        // canonical lowercase and matched case-insensitively.
        let mut mode = if stats.uses_case_randomization(server) {
            CaseMode::Randomized
        } else {
            CaseMode::Fallback
        };
        loop {
            let wire = mode.query(query);
            let start = Instant::now();
            match exchange_case(server, &wire, timeout, mode.insensitive()).await {
                Ok(message) => {
                    let rtt = start.elapsed();
                    stats.record_success(server, rtt);
                    match mode {
                        // Answered the lowercase probe but not the randomized
                        // query: the server mangles qname case, so later
                        // queries skip the randomized round.
                        CaseMode::Probe => stats.record_case_mangling(server),
                        // Counts toward probing this server with 0x20 again.
                        CaseMode::Fallback => {
                            stats.record_case_fallback_success(server);
                        }
                        // Re-arms the lowercase probe if it was silenced for
                        // this server after an unanswered one.
                        CaseMode::Randomized => {
                            stats.record_case_randomized_success(server);
                        }
                    }
                    observe(server, rcode_failure(&message).map_or(Ok(rtt), Err));
                    let resp = ServerResponse {
                        server,
                        message,
                        rtt,
                        lame: false,
                    };
                    if accept(&resp.message) {
                        return Ok(resp);
                    }
                    tracing::debug!(%server, "lame response, trying next server");
                    lame = Some(ServerResponse { lame: true, ..resp });
                    break;
                }
                Err(e) => {
                    match &e {
                        TransportError::Io(io) => stats.record_io_error(server, io),
                        _ => stats.record_failure(server),
                    }
                    // A case-randomized exchange that went unanswered may
                    // just mean the server mangles the qname case: retry the
                    // same server once in canonical lowercase, matched
                    // case-insensitively, within the same budgeted query.
                    // Probes are one per server until one succeeds (a
                    // silent server is not probed again).
                    if mode == CaseMode::Randomized
                        && matches!(e, TransportError::Timeout)
                        && stats.probes_case_mangling(server)
                    {
                        tracing::debug!(%server, "no reply to 0x20 query, probing lowercase");
                        mode = CaseMode::Probe;
                        continue;
                    }
                    // The lowercase probe went unanswered too: the server
                    // is silent, not case-mangling.
                    if mode == CaseMode::Probe && matches!(e, TransportError::Timeout) {
                        stats.record_case_probe_failed(server);
                    }
                    if let Some(code) = e.code() {
                        observe(server, Err(code));
                    }
                    tracing::debug!(%server, error = %e, "server failed, trying next");
                    last_err = e;
                    break;
                }
            }
        }
    }
    lame.ok_or(last_err)
}

impl TransportError {
    /// Stable code of this failure for upstream health. `None` for a local
    /// fault (the query could not be encoded), which says nothing about the server.
    fn code(&self) -> Option<&'static str> {
        match self {
            Self::Timeout => Some("upstream.timeout"),
            Self::Io(_) => Some("upstream.network"),
            Self::BadResponse(_) => Some("upstream.malformed"),
            Self::Encode(_) | Self::NoServers => None,
        }
    }
}

/// Stable code when a reply's rcode says the server could not answer.
fn rcode_failure(message: &Message) -> Option<&'static str> {
    match message.rcode() {
        Rcode::NOERROR | Rcode::NXDOMAIN => None,
        Rcode::SERVFAIL => Some("upstream.servfail"),
        Rcode::REFUSED => Some("upstream.refused"),
        _ => Some("upstream.rcode"),
    }
}

/// The case-randomized wire form of `name` for one outgoing query (DNS 0x20,
/// draft-vixie-dnsext-dns0x20).
///
/// Every ASCII letter of every label is independently upper- or lowercased;
/// length octets, separators and non-letters are untouched, so the result has
/// the same wire length and compares (case-insensitively) equal to the input.
/// The randomized form exists only on the wire and inside the query message;
/// the canonical lowercase name stays the resolution identity.
fn randomize_case(name: &Name) -> Name {
    let mut wire = name.as_wire().to_vec();
    for byte in &mut wire {
        if byte.is_ascii_alphabetic() {
            *byte = if rand::random::<bool>() {
                byte.to_ascii_uppercase()
            } else {
                byte.to_ascii_lowercase()
            };
        }
    }
    // Only the case bits of label bytes changed, so decoding cannot fail;
    // fall back to the canonical form if it ever does.
    Name::decode(&wire, 0)
        .map(|(n, _)| n)
        .unwrap_or_else(|_| name.clone())
}

/// Whether `resp` is the reply to `query`.
///
/// Besides the id, QR and opcode, the question must match exactly —
/// including the case-randomized qname, which is compared byte-exactly
/// rather than with the case-insensitive [`Name`] equality. A forged reply
/// that guessed only the id (and source port) but not the sent qname case is
/// rejected (DNS 0x20). With `insensitive` (the 0x20 fallback for servers
/// that mangle qname case) the question name is compared with the usual
/// case-insensitive [`Name`] equality; id, QR, opcode, qtype and qclass stay
/// enforced.
fn matches_query_case(query: &Message, resp: &Message, insensitive: bool) -> bool {
    resp.header.qr
        && resp.header.id == query.header.id
        && resp.header.opcode == query.header.opcode
        && resp.questions.len() == query.questions.len()
        && resp.questions.iter().zip(&query.questions).all(|(rq, q)| {
            let name_matches = if insensitive {
                rq.name == q.name
            } else {
                rq.name.as_wire() == q.name.as_wire()
            };
            name_matches && rq.qtype == q.qtype && rq.qclass == q.qclass
        })
}

/// The canonical (all-lowercase) wire form of `query`, with a fresh id, for
/// a DNS 0x20 fallback exchange with a server that mangles qname case.
/// Anti-spoofing entropy is the pre-0x20 baseline: TXID + ephemeral port.
/// Only the case bits of the question names change, so the message still
/// encodes to the same length.
fn lowercase_query(query: &Message) -> Message {
    let mut out = query.clone();
    out.header.id = rand::random::<u16>();
    for q in &mut out.questions {
        q.name = q.name.to_lowercase();
    }
    out
}

/// The qname wire form and response matching of one exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaseMode {
    /// The 0x20 case-randomized query; the response question must match
    /// byte-exactly.
    Randomized,
    /// One canonical-lowercase retry after a randomized exchange went
    /// unanswered; matching is case-insensitive. A success puts the server
    /// into the [`CaseMode::Fallback`] for later queries.
    Probe,
    /// The server is known to mangle qname case (or 0x20 was never answered
    /// recently): queries go out in canonical lowercase, matching is
    /// case-insensitive.
    Fallback,
}

impl CaseMode {
    /// The query to send in this mode.
    fn query(self, query: &Message) -> Message {
        match self {
            Self::Randomized => query.clone(),
            Self::Probe | Self::Fallback => lowercase_query(query),
        }
    }

    /// Whether the response question may differ from the sent one in case.
    fn insensitive(self) -> bool {
        matches!(self, Self::Probe | Self::Fallback)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    fn n(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    /// The same name with the case of every letter flipped; wire-distinct from
    /// any form that contains a letter.
    fn flip_case(name: &Name) -> Name {
        let mut wire = name.as_wire().to_vec();
        for byte in &mut wire {
            if byte.is_ascii_uppercase() {
                *byte = byte.to_ascii_lowercase();
            } else if byte.is_ascii_lowercase() {
                *byte = byte.to_ascii_uppercase();
            }
        }
        Name::decode(&wire, 0).map(|(n, _)| n).unwrap()
    }

    #[test]
    fn randomize_case_touches_letters_only() {
        let name = n("wWw.3xa-Mple9.CoM.");
        for _ in 0..128 {
            let randomized = randomize_case(&name);
            assert_eq!(randomized, name, "same resolution identity");
            assert_eq!(randomized.wire_len(), name.wire_len());
            assert_eq!(
                randomized.to_lowercase().as_wire(),
                name.to_lowercase().as_wire()
            );
            for (got, want) in randomized.as_wire().iter().zip(name.as_wire()) {
                if want.is_ascii_alphabetic() {
                    assert_eq!(got.to_ascii_lowercase(), want.to_ascii_lowercase());
                } else {
                    assert_eq!(got, want, "non-letters are untouched");
                }
            }
        }
    }

    #[test]
    fn randomize_case_actually_randomizes() {
        // Two single-letter labels: each case must be observed for each letter.
        let name = n("a.b.");
        let mut seen = [[false; 2]; 2]; // [label][is_upper]
        for _ in 0..512 {
            let randomized = randomize_case(&name);
            for (letter, b) in randomized
                .as_wire()
                .iter()
                .filter(|b| b.is_ascii_alphabetic())
                .enumerate()
            {
                seen[letter][usize::from(b.is_ascii_uppercase())] = true;
            }
        }
        assert!(seen.iter().flatten().all(|&s| s), "every letter both cases");
    }

    #[test]
    fn randomize_case_handles_root_and_tiny_labels() {
        // The root has no letters: unchanged, still the root.
        assert_eq!(randomize_case(&Name::root()).as_wire(), &[0]);
        // A single one-letter label keeps its structure.
        let single = n("x.");
        for _ in 0..256 {
            let randomized = randomize_case(&single);
            assert_eq!(randomized, single);
            assert_eq!(randomized.label_count(), 1);
            assert_eq!(randomized.wire_len(), 3);
        }
        // A label without letters is passed through byte-exactly.
        let plain = n("123-456.");
        assert_eq!(randomize_case(&plain).as_wire(), plain.as_wire());
    }

    #[test]
    fn randomize_case_survives_message_encoding() {
        let name = n("www.example.com.");
        let mut randomized_seen = false;
        for _ in 0..64 {
            let query = build_query(&name, RecordType::A);
            assert_eq!(query.questions[0].name, name);
            assert_eq!(query.questions[0].qtype, RecordType::A);
            assert!(!query.header.rd);
            let sent = query.questions[0].name.as_wire();
            randomized_seen |= sent != name.as_wire();
            let wire = query.encode().unwrap();
            // The question is the first name of the message, so it is never
            // compressed and must appear verbatim after the 12-byte header.
            assert_eq!(&wire[12..12 + sent.len()], sent);
            let back = Message::decode(&wire).unwrap();
            assert_eq!(back.questions[0].name.as_wire(), sent);
        }
        assert!(randomized_seen, "the wire form must differ sometimes");
    }

    #[test]
    fn matches_query_enforces_wire_case() {
        let name = n("www.example.test.");
        let query = build_query(&name, RecordType::A);
        let exact = Message::response_to(&query);
        assert!(matches_query_case(&query, &exact, false));

        // Same name, wrong case: rejected even though id and port match.
        let mut wrong_case = exact.clone();
        wrong_case.questions[0].name = flip_case(&query.questions[0].name);
        assert_ne!(
            wrong_case.questions[0].name.as_wire(),
            query.questions[0].name.as_wire()
        );
        assert_eq!(wrong_case.questions[0].name, name, "same name, other case");
        assert!(!matches_query_case(&query, &wrong_case, false));

        // The id check still stands.
        let mut wrong_id = exact.clone();
        wrong_id.header.id = wrong_id.header.id.wrapping_add(1);
        assert!(!matches_query_case(&query, &wrong_id, false));
    }

    #[test]
    fn lowercase_query_matches_case_insensitively_but_still_checks_id() {
        let name = n("WwW.ExAmPlE.TeSt.");
        let query = build_query(&name, RecordType::A);
        let lower = lowercase_query(&query);
        // Canonical wire form, fresh id.
        assert_eq!(
            lower.questions[0].name.as_wire(),
            n("www.example.test.").as_wire()
        );
        assert_ne!(lower.header.id, query.header.id);

        // Insensitive matching accepts any case echo of the question name.
        let mut echo = Message::response_to(&lower);
        echo.questions[0].name = flip_case(&lower.questions[0].name);
        assert!(matches_query_case(&lower, &echo, true));
        assert!(
            !matches_query_case(&lower, &echo, false),
            "exact matching is still the 0x20 rule"
        );

        // The id, qtype and qclass checks are unaffected by the mode.
        let mut wrong_id = Message::response_to(&lower);
        wrong_id.header.id = lower.header.id.wrapping_add(1);
        assert!(!matches_query_case(&lower, &wrong_id, true));
        let mut wrong_type = Message::response_to(&lower);
        wrong_type.questions[0].qtype = RecordType::AAAA;
        assert!(!matches_query_case(&lower, &wrong_type, true));
        let mut other_name = Message::response_to(&lower);
        other_name.questions[0].name = n("evil.example.test.");
        assert!(!matches_query_case(&lower, &other_name, true));
    }
}
