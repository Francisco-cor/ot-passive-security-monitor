#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use ot_proto_modbus::{Direction, ModbusStreamDecoder};

#[derive(Debug, Arbitrary)]
struct StreamFuzzInput<'a> {
    is_response: bool,
    chunks: Vec<&'a [u8]>,
}

fuzz_target!(|input: StreamFuzzInput<'_>| {
    let dir = if input.is_response {
        Direction::Response
    } else {
        Direction::Request
    };
    const CAP: usize = 2048;
    let mut decoder = ModbusStreamDecoder::new(dir, CAP);
    let mut events = Vec::new();
    for chunk in input.chunks.iter().take(64) {
        decoder.push(chunk, &mut events);
        assert!(decoder.buffered_bytes() <= CAP);
    }
    decoder.finish(&mut events);
    assert_eq!(decoder.buffered_bytes(), 0);
});
