//! Differential tests comparing `ot-proto-modbus` against CCCS's `sawp-modbus` oracle (ADR-401, F2).
//!
//! For every valid Modbus/TCP wire frame across public function codes and exception
//! responses, both parsers must agree on `transaction_id`, `protocol_id`, `length`,
//! `unit_id`, `function_code`, and absence of protocol error flags.

use ot_proto_modbus::{Direction as OtDir, parse_frame};
use sawp::parser::{Direction as SawpDir, Parse};
use sawp_modbus::Modbus as SawpModbus;

fn build_mbap(tx: u16, unit: u8, pdu: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(7 + pdu.len());
    buf.extend_from_slice(&tx.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&((1 + pdu.len()) as u16).to_be_bytes());
    buf.push(unit);
    buf.extend_from_slice(pdu);
    buf
}

fn sawp_dir(d: OtDir) -> SawpDir {
    match d {
        OtDir::Request => SawpDir::ToServer,
        OtDir::Response => SawpDir::ToClient,
    }
}

#[test]
fn differential_all_public_fcs_match_sawp_modbus() {
    let corpus: Vec<(OtDir, Vec<u8>)> = vec![
        (
            OtDir::Request,
            build_mbap(1, 1, &[0x01, 0x00, 0x13, 0x00, 0x13]),
        ),
        (
            OtDir::Response,
            build_mbap(1, 1, &[0x01, 0x03, 0xCD, 0x6B, 0x05]),
        ),
        (
            OtDir::Request,
            build_mbap(2, 1, &[0x02, 0x00, 0xC4, 0x00, 0x16]),
        ),
        (
            OtDir::Response,
            build_mbap(2, 1, &[0x02, 0x03, 0xAC, 0xDB, 0x35]),
        ),
        (
            OtDir::Request,
            build_mbap(3, 1, &[0x03, 0x00, 0x6B, 0x00, 0x03]),
        ),
        (
            OtDir::Response,
            build_mbap(3, 1, &[0x03, 0x06, 0x02, 0x2B, 0x00, 0x00, 0x00, 0x64]),
        ),
        (
            OtDir::Request,
            build_mbap(4, 1, &[0x04, 0x00, 0x08, 0x00, 0x01]),
        ),
        (OtDir::Response, build_mbap(4, 1, &[0x04, 0x02, 0x00, 0x0A])),
        (
            OtDir::Request,
            build_mbap(5, 1, &[0x05, 0x00, 0xAC, 0xFF, 0x00]),
        ),
        (
            OtDir::Response,
            build_mbap(5, 1, &[0x05, 0x00, 0xAC, 0x00, 0x00]),
        ),
        (
            OtDir::Request,
            build_mbap(6, 1, &[0x06, 0x00, 0x01, 0x00, 0x03]),
        ),
        (
            OtDir::Response,
            build_mbap(6, 1, &[0x06, 0x00, 0x01, 0x00, 0x03]),
        ),
        (OtDir::Request, build_mbap(7, 1, &[0x07])),
        (OtDir::Response, build_mbap(7, 1, &[0x07, 0x6D])),
        (
            OtDir::Request,
            build_mbap(8, 1, &[0x08, 0x00, 0x01, 0xFF, 0x00]),
        ),
        (OtDir::Request, build_mbap(11, 1, &[0x0B])),
        (
            OtDir::Response,
            build_mbap(11, 1, &[0x0B, 0xFF, 0xFF, 0x01, 0x08]),
        ),
        (OtDir::Request, build_mbap(12, 1, &[0x0C])),
        (
            OtDir::Response,
            build_mbap(
                12,
                1,
                &[0x0C, 0x08, 0x00, 0x00, 0x01, 0x08, 0x01, 0x21, 0x20, 0x00],
            ),
        ),
        (
            OtDir::Request,
            build_mbap(15, 1, &[0x0F, 0x00, 0x13, 0x00, 0x0A, 0x02, 0xCD, 0x01]),
        ),
        (
            OtDir::Response,
            build_mbap(15, 1, &[0x0F, 0x00, 0x13, 0x00, 0x0A]),
        ),
        (
            OtDir::Request,
            build_mbap(
                16,
                1,
                &[0x10, 0x00, 0x01, 0x00, 0x02, 0x04, 0x00, 0x0A, 0x01, 0x02],
            ),
        ),
        (
            OtDir::Response,
            build_mbap(16, 1, &[0x10, 0x00, 0x01, 0x00, 0x02]),
        ),
        (OtDir::Request, build_mbap(17, 1, &[0x11])),
        (
            OtDir::Response,
            build_mbap(17, 1, &[0x11, 0x04, 0x01, 0xFF, 0x4F, 0x54]),
        ),
        (
            OtDir::Request,
            build_mbap(
                20,
                1,
                &[
                    0x14, 0x0E, 0x06, 0x00, 0x04, 0x00, 0x01, 0x00, 0x02, 0x06, 0x00, 0x03, 0x00,
                    0x09, 0x00, 0x02,
                ],
            ),
        ),
        (
            OtDir::Response,
            build_mbap(
                20,
                1,
                &[
                    0x14, 0x0C, 0x05, 0x06, 0x0D, 0xFE, 0x00, 0x20, 0x05, 0x06, 0x33, 0xCD, 0x00,
                    0x40,
                ],
            ),
        ),
        (
            OtDir::Request,
            build_mbap(
                21,
                1,
                &[
                    0x15, 0x0D, 0x06, 0x00, 0x04, 0x00, 0x07, 0x00, 0x03, 0x06, 0xAF, 0x04, 0xBE,
                    0x10, 0x0D,
                ],
            ),
        ),
        (
            OtDir::Request,
            build_mbap(22, 1, &[0x16, 0x00, 0x04, 0x00, 0xF2, 0x00, 0x25]),
        ),
        (
            OtDir::Request,
            build_mbap(
                23,
                1,
                &[
                    0x17, 0x00, 0x03, 0x00, 0x06, 0x00, 0x0E, 0x00, 0x03, 0x06, 0x00, 0xFF, 0x00,
                    0xFF, 0x00, 0xFF,
                ],
            ),
        ),
        (
            OtDir::Response,
            build_mbap(23, 1, &[0x17, 0x04, 0x00, 0xFE, 0x0A, 0xCD]),
        ),
        (OtDir::Request, build_mbap(24, 1, &[0x18, 0x04, 0xDE])),
        (
            OtDir::Response,
            build_mbap(
                24,
                1,
                &[0x18, 0x00, 0x06, 0x00, 0x02, 0x01, 0xB8, 0x12, 0x84],
            ),
        ),
        (OtDir::Request, build_mbap(43, 1, &[0x2B, 0x0E, 0x01, 0x00])),
        (OtDir::Response, build_mbap(99, 1, &[0x83, 0x02])),
    ];

    let sawp_parser = SawpModbus::default();

    for (idx, (dir, wire)) in corpus.iter().enumerate() {
        let ours = parse_frame(wire, *dir).unwrap_or_else(|e| {
            panic!("our parser rejected valid corpus entry #{idx}: {e}");
        });

        let (rem, sawp_msg) = sawp_parser
            .parse(wire, sawp_dir(*dir))
            .unwrap_or_else(|e| panic!("sawp-modbus failed on corpus entry #{idx}: {e:?}"));
        let sawp_msg = sawp_msg.unwrap_or_else(|| {
            panic!("sawp-modbus returned None on corpus entry #{idx}");
        });

        assert!(rem.is_empty(), "sawp-modbus left unparsed bytes on #{idx}");
        assert_eq!(
            ours.mbap.transaction_id, sawp_msg.transaction_id,
            "tx_id mismatch on #{idx}"
        );
        assert_eq!(
            ours.mbap.protocol_id, sawp_msg.protocol_id,
            "proto_id mismatch on #{idx}"
        );
        assert_eq!(
            ours.mbap.length, sawp_msg.length,
            "length mismatch on #{idx}"
        );
        assert_eq!(
            ours.mbap.unit_id, sawp_msg.unit_id,
            "unit_id mismatch on #{idx}"
        );
        assert_eq!(
            ours.pdu.function_code, sawp_msg.function.raw,
            "function_code mismatch on #{idx}"
        );
        assert!(
            sawp_msg.error_flags.is_empty(),
            "sawp-modbus set error_flags {:?} on valid entry #{idx}",
            sawp_msg.error_flags
        );
    }
}

#[test]
fn differential_malformed_frames_flagged_by_both_parsers() {
    let sawp_parser = SawpModbus::default();

    // 1. Invalid protocol_id (0x0007 != 0x0000)
    let bad_proto = [
        0x00, 0x01, 0x00, 0x07, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x01,
    ];
    assert!(parse_frame(&bad_proto, OtDir::Request).is_err());
    let sawp_res = sawp_parser.parse(&bad_proto, SawpDir::ToServer);
    assert!(
        sawp_res.is_err()
            || sawp_res
                .as_ref()
                .ok()
                .and_then(|(_, m)| m.as_ref())
                .is_some_and(|m| !m.error_flags.is_empty()),
        "sawp-modbus must reject or flag invalid protocol_id"
    );

    // 2. Invalid MBAP length = 1 (< 2)
    let bad_len = [0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01];
    assert!(parse_frame(&bad_len, OtDir::Request).is_err());
    let sawp_res2 = sawp_parser.parse(&bad_len, SawpDir::ToServer);
    assert!(
        sawp_res2.is_err()
            || sawp_res2
                .as_ref()
                .ok()
                .and_then(|(_, m)| m.as_ref())
                .is_some_and(|m| !m.error_flags.is_empty()),
        "sawp-modbus must reject or flag invalid MBAP length"
    );
}
