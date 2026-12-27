#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ot_proto_modbus::{Direction, parse_frame, parse_pdu};

#[derive(Debug, Arbitrary)]
struct FuzzInput<'a> {
    is_response: bool,
    raw: &'a [u8],
}

fuzz_target!(|input: FuzzInput<'_>| {
    let dir = if input.is_response {
        Direction::Response
    } else {
        Direction::Request
    };
    let _ = parse_frame(input.raw, dir);
    let _ = parse_pdu(input.raw, dir);
});
