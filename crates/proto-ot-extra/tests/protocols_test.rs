use ot_proto_modbus::Operation;
use ot_proto_ot_extra::bacnet::encode_bacnet_confirmed;
use ot_proto_ot_extra::enip::encode_enip_send_rr_cip;
use ot_proto_ot_extra::s7comm::encode_s7_job;
use ot_proto_ot_extra::{
    BacnetApduType, BacnetService, CipService, EnipCommand, S7Function, S7Rosctr, parse_bacnet_ip,
    parse_enip, parse_s7_tpkt,
};
use proptest::prelude::*;

#[test]
fn s7comm_decodes_read_write_program_download_and_plc_stop() {
    // 1. S7 Read Var (0x04)
    let read_wire = encode_s7_job(1, &[0x04, 0x01], &[]);
    let f = parse_s7_tpkt(&read_wire).unwrap();
    assert_eq!(f.rosctr, S7Rosctr::Job);
    assert_eq!(f.function, Some(S7Function::ReadVar));
    assert_eq!(f.function.unwrap().operation(), Operation::Read);

    // 2. S7 Write Var (0x05) -> T0836
    let write_wire = encode_s7_job(2, &[0x05, 0x01], &[0x00, 0x04, 0x00, 0x10]);
    let fw = parse_s7_tpkt(&write_wire).unwrap();
    assert_eq!(fw.function, Some(S7Function::WriteVar));
    assert_eq!(fw.function.unwrap().operation(), Operation::Write);
    assert_eq!(fw.function.unwrap().attack_technique(), Some("T0836"));

    // 3. S7 Request Download (0x1A) -> T0843 Program Download
    let dl_wire = encode_s7_job(3, &[0x1A, 0x00], &[]);
    let fdl = parse_s7_tpkt(&dl_wire).unwrap();
    assert_eq!(fdl.function, Some(S7Function::RequestDownload));
    assert_eq!(fdl.function.unwrap().attack_technique(), Some("T0843"));

    // 4. S7 PLC Stop (0x29) -> T0816 Device Restart/Shutdown
    let stop_wire = encode_s7_job(4, &[0x29, 0x00, 0x00, 0x00, 0x00], &[]);
    let fstop = parse_s7_tpkt(&stop_wire).unwrap();
    assert_eq!(fstop.function, Some(S7Function::PlcStop));
    assert_eq!(fstop.function.unwrap().attack_technique(), Some("T0816"));
}

#[test]
fn ethernet_ip_cip_decodes_read_write_tag_and_reset() {
    // 1. CIP ReadTag (0x4C)
    let read_wire = encode_enip_send_rr_cip(
        0x1122_3344,
        &[0x4C, 0x02, 0x91, 0x04, b'T', b'E', b'M', b'P'],
    );
    let f = parse_enip(&read_wire).unwrap();
    assert_eq!(f.command, EnipCommand::SendRrData);
    assert_eq!(f.session_handle, 0x1122_3344);
    assert_eq!(f.cip_service, Some(CipService::ReadTag));
    assert!(!f.cip_is_response);
    assert_eq!(f.operation(), Operation::Read);

    // 2. CIP WriteTag (0x4D) -> T0836
    let write_wire = encode_enip_send_rr_cip(0x1122_3344, &[0x4D, 0x02, 0x91, 0x02, b'S', b'P']);
    let fw = parse_enip(&write_wire).unwrap();
    assert_eq!(fw.cip_service, Some(CipService::WriteTag));
    assert_eq!(fw.cip_service.unwrap().attack_technique(), Some("T0836"));
    assert_eq!(fw.operation(), Operation::Write);

    // 3. CIP Reset (0x05) -> T0816
    let rst_wire = encode_enip_send_rr_cip(0x1122_3344, &[0x05, 0x02, 0x20, 0x01, 0x24, 0x01]);
    let fr = parse_enip(&rst_wire).unwrap();
    assert_eq!(fr.cip_service, Some(CipService::Reset));
    assert_eq!(fr.cip_service.unwrap().attack_technique(), Some("T0816"));
}

#[test]
fn bacnet_ip_decodes_read_write_property_and_reinitialize_device() {
    // 1. ReadProperty (12)
    let rd = encode_bacnet_confirmed(1, 12, &[0x0C, 0x00, 0x00, 0x00, 0x01]);
    let f = parse_bacnet_ip(&rd).unwrap();
    assert_eq!(f.apdu_type, Some(BacnetApduType::ConfirmedRequest));
    assert_eq!(f.service, Some(BacnetService::ReadProperty));
    assert_eq!(f.service.unwrap().operation(), Operation::Read);

    // 2. WriteProperty (15) -> T0836
    let wr = encode_bacnet_confirmed(2, 15, &[0x0C, 0x00, 0x00, 0x00, 0x01]);
    let fw = parse_bacnet_ip(&wr).unwrap();
    assert_eq!(fw.service, Some(BacnetService::WriteProperty));
    assert_eq!(fw.service.unwrap().attack_technique(), Some("T0836"));

    // 3. ReinitializeDevice (20) -> T0816
    let reinit = encode_bacnet_confirmed(3, 20, &[0x09, 0x00]);
    let fr = parse_bacnet_ip(&reinit).unwrap();
    assert_eq!(fr.service, Some(BacnetService::ReinitializeDevice));
    assert_eq!(fr.service.unwrap().attack_technique(), Some("T0816"));
}

proptest! {
    #[test]
    fn extra_ot_parsers_never_panic_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..=256)) {
        let _ = parse_s7_tpkt(&bytes);
        let _ = parse_enip(&bytes);
        let _ = parse_bacnet_ip(&bytes);
    }
}
