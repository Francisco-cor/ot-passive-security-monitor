use std::net::Ipv4Addr;

use ot_proto_modbus::{AddressRange, Operation};
use ot_proto_ot_extra::bacnet::{
    encode_bacnet_confirmed, encode_bacnet_register_foreign_device, encode_bacnet_write_bdt,
    encode_bacnet_write_property,
};
use ot_proto_ot_extra::enip::encode_enip_send_rr_cip;
use ot_proto_ot_extra::s7comm::encode_s7_job;
use ot_proto_ot_extra::{
    BacnetApduType, BacnetBvlcFunction, BacnetService, CipService, Dnp3AppFunction, Dnp3Error,
    EnipCommand, ModbusRtuError, ProfinetDcpAction, ProfinetDcpError, S7Function, S7Rosctr,
    crc16_dnp, crc16_modbus, encode_dnp3_request, encode_dnp3_response, encode_modbus_rtu,
    encode_profinet_dcp, parse_bacnet_ip, parse_dnp3, parse_enip, parse_modbus_rtu_over_tcp,
    parse_profinet_dcp, parse_s7_tpkt,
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

#[test]
fn bacnet_deep_bbmd_life_safety_priority_relinquish_and_decoy_payload() {
    // 1. BBMD Write-BDT (0x01) -> T0830 (no NPDU)
    let bdt = encode_bacnet_write_bdt(&[([10, 10, 99, 50], 47808, [255, 255, 255, 255])]);
    let f_bdt = parse_bacnet_ip(&bdt).unwrap();
    assert_eq!(
        f_bdt.bvlc_kind,
        BacnetBvlcFunction::WriteBroadcastDistributionTable
    );
    assert!(f_bdt.bvlc_kind.is_bbmd_security_event());
    assert_eq!(f_bdt.bvlc_kind.attack_technique(), Some("T0830"));

    // 2. Register-Foreign-Device (0x05) -> T0846 (no NPDU)
    let rfd = encode_bacnet_register_foreign_device(60);
    let f_rfd = parse_bacnet_ip(&rfd).unwrap();
    assert_eq!(f_rfd.bvlc_kind, BacnetBvlcFunction::RegisterForeignDevice);
    assert!(f_rfd.bvlc_kind.is_bbmd_security_event());

    // 3. 4-byte Read-BDT (0x02) and Read-FDT (0x06) must parse cleanly with 0 alerts
    let read_bdt = [0x81u8, 0x02, 0x00, 0x04];
    let f_rbdt = parse_bacnet_ip(&read_bdt).unwrap();
    assert!(!f_rbdt.bvlc_kind.is_bbmd_security_event());

    // 4. WriteProperty latching Priority 1 Life Safety (chilled-water valve 0.0%) -> CRITICAL override!
    let p1 = encode_bacnet_write_property(
        10,
        0x0040_0001,
        85,
        &[0x44, 0x00, 0x00, 0x00, 0x00],
        Some(1),
    );
    let f_p1 = parse_bacnet_ip(&p1).unwrap();
    assert_eq!(f_p1.write_priority, Some(1));
    assert!(!f_p1.is_relinquish_null);
    assert!(f_p1.is_life_safety_override());

    // 5. WriteProperty Priority 1 NULL Relinquish (`0x3E 0x00 0x3F`) -> NOT an override attack!
    let relinq = encode_bacnet_write_property(11, 0x0040_0001, 85, &[0x00], Some(1));
    let f_rel = parse_bacnet_ip(&relinq).unwrap();
    assert_eq!(f_rel.write_priority, Some(1));
    assert!(f_rel.is_relinquish_null);
    assert!(!f_rel.is_life_safety_override());

    // 6. Regression decoy: propertyValue contains bytes `[0x49, 0x01]` inside a REAL float, written at Priority 16 -> 0 false positive!
    let decoy = encode_bacnet_write_property(
        12,
        0x0040_0001,
        85,
        &[0x44, 0x49, 0x01, 0x00, 0x00],
        Some(16),
    );
    let f_decoy = parse_bacnet_ip(&decoy).unwrap();
    assert_eq!(f_decoy.write_priority, Some(16));
    assert!(!f_decoy.is_life_safety_override());

    // 7. Forwarded-NPDU (0x04) extracts originating IPv4 from BVLC bytes 4..8
    let mut fwd = vec![0x81u8, 0x04, 0x00, 0x10, 10, 10, 99, 77, 0xBA, 0xC0];
    fwd.extend_from_slice(&[0x01, 0x00, 0x10, 0x08, 0x00, 0x00]); // NPDU + Unconfirmed Who-Is
    let f_fwd = parse_bacnet_ip(&fwd).unwrap();
    assert_eq!(
        f_fwd.forwarded_origin_ip,
        Some(Ipv4Addr::new(10, 10, 99, 77))
    );
}

#[test]
fn dnp3_ieee1815_crc_and_security_function_codes() {
    // IEEE 1815 CRC-16/DNP check vector
    assert_eq!(crc16_dnp(b"123456789"), 0xEA82);

    // 1. Benign READ (0x01) -> Read, no attack technique
    let rd = encode_dnp3_request(1, 10, 0x01, &[0x3C, 0x01, 0x06]);
    let f_rd = parse_dnp3(&rd).unwrap();
    assert_eq!(f_rd.src_addr, 1);
    assert_eq!(f_rd.dst_addr, 10);
    assert_eq!(f_rd.app_function, Some(Dnp3AppFunction::Read));
    assert_eq!(f_rd.app_function.unwrap().attack_technique(), None);

    // 2. DIRECT_OPERATE (0x05) -> T0855 Critical
    let dop = encode_dnp3_request(1, 10, 0x05, &[0x0C, 0x01, 0x28, 0x01, 0x00]);
    let f_dop = parse_dnp3(&dop).unwrap();
    assert_eq!(f_dop.app_function, Some(Dnp3AppFunction::DirectOperate));
    assert_eq!(
        f_dop.app_function.unwrap().attack_technique(),
        Some("T0855")
    );
    assert!(f_dop.app_function.unwrap().is_critical_control());

    // 3. COLD_RESTART (0x0D) -> T0816, DISABLE_UNSOLICITED (0x15) -> T0813
    let cold = encode_dnp3_request(1, 10, 0x0D, &[]);
    assert_eq!(
        parse_dnp3(&cold)
            .unwrap()
            .app_function
            .unwrap()
            .attack_technique(),
        Some("T0816")
    );
    let dis = encode_dnp3_request(1, 10, 0x15, &[0x3C, 0x02, 0x06]);
    assert_eq!(
        parse_dnp3(&dis)
            .unwrap()
            .app_function
            .unwrap()
            .attack_technique(),
        Some("T0813")
    );

    // 4. Outstation Response (0x81)
    let resp = encode_dnp3_response(10, 1, &[]);
    let f_resp = parse_dnp3(&resp).unwrap();
    assert_eq!(f_resp.app_function, Some(Dnp3AppFunction::Response));
    assert!(!f_resp.dir_master_to_outstation);

    // 5. Link-layer-only frame (LEN = 5, e.g. REQUEST_LINK_STATUS 0x09) -> parses cleanly with None App FC
    let mut link_only = [0x05u8, 0x64, 0x05, 0xC9, 0x0A, 0x00, 0x01, 0x00, 0, 0];
    let c = crc16_dnp(&link_only[..8]).to_le_bytes();
    link_only[8] = c[0];
    link_only[9] = c[1];
    let f_link = parse_dnp3(&link_only).unwrap();
    assert_eq!(f_link.app_function, None);

    // 6. Corrupt CRC must fail cleanly
    let mut bad = dop.clone();
    bad[9] ^= 0x01;
    assert_eq!(parse_dnp3(&bad), Err(Dnp3Error::InvalidHeaderCrc));
}

#[test]
fn profinet_dcp_l2_blocks_odd_padding_and_control_response_safety() {
    // 1. Benign Hello (0xFEFC) and Control/Response (0x05/0x04) MUST NOT fire attacks!
    let hello = encode_profinet_dcp(0xFEFC, 0x06, 0x00, 1, &[(0x02, 0x02, b"robot01")]);
    let f_hello = parse_profinet_dcp(&hello).unwrap();
    assert_eq!(f_hello.action, ProfinetDcpAction::HelloAnnouncement);
    assert_eq!(f_hello.action.attack_technique(), None);

    let ctrl_resp =
        encode_profinet_dcp(0xFEFD, 0x04, 0x01, 2, &[(0x05, 0x04, &[0x02, 0x02, 0x00])]);
    let f_resp = parse_profinet_dcp(&ctrl_resp).unwrap();
    assert_eq!(f_resp.action, ProfinetDcpAction::ControlResponse);
    assert_eq!(f_resp.action.attack_technique(), None);

    // 2. Identify All (0xFEFE, 0xFF/0xFF) -> T0846
    let ident = encode_profinet_dcp(0xFEFE, 0x05, 0x00, 3, &[(0xFF, 0xFF, &[])]);
    let f_id = parse_profinet_dcp(&ident).unwrap();
    assert_eq!(f_id.action, ProfinetDcpAction::IdentifyAll);
    assert_eq!(f_id.action.attack_technique(), Some("T0846"));

    // 3. Odd-length NameOfStation ("weld001" = 7 bytes + 1 pad byte) followed by ResetToFactory (0x05/0x06) -> T0816 Critical!
    let multi = encode_profinet_dcp(
        0xFEFD,
        0x04,
        0x00,
        4,
        &[
            (0x02, 0x02, b"weld001"),
            (0x05, 0x06, &[0x00, 0x04]), // Reset Communication Parameters
        ],
    );
    let f_rst = parse_profinet_dcp(&multi).unwrap();
    assert_eq!(
        f_rst.action,
        ProfinetDcpAction::ResetToFactory { qualifier: 0x0004 }
    );
    assert_eq!(f_rst.action.attack_technique(), Some("T0816"));
    assert!(f_rst.action.is_critical());

    // 4. Legacy FactoryReset (0x05/0x05) -> T0816
    let legacy_rst = encode_profinet_dcp(0xFEFD, 0x04, 0x00, 5, &[(0x05, 0x05, &[0x00, 0x00])]);
    assert_eq!(
        parse_profinet_dcp(&legacy_rst).unwrap().action,
        ProfinetDcpAction::FactoryReset
    );

    // 5. PROFINET RT cyclic I/O (FrameID 0x8001) fast-path rejected as NotDcpFrameId
    let rt_cyclic = [0x80u8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_eq!(
        parse_profinet_dcp(&rt_cyclic),
        Err(ProfinetDcpError::NotDcpFrameId(0x8001))
    );
}

#[test]
fn modbus_rtu_over_tcp_crc_and_mbap_collision_guard() {
    // Modbus.org CRC-16 check vector
    assert_eq!(crc16_modbus(b"123456789"), 0x4B37);

    // 1. Valid RTU FC 0x03 reading address 0x0000 (bytes[2..4] == 0x0000, classic MBAP collision!)
    let rtu_rd = encode_modbus_rtu(1, &[0x03, 0x00, 0x00, 0x00, 0x0A]);
    assert_eq!(rtu_rd.len(), 8);
    let f = parse_modbus_rtu_over_tcp(&rtu_rd, true).unwrap();
    assert_eq!(f.unit_id, 1);
    assert_eq!(f.function_code, 0x03);
    assert_eq!(f.address_range, Some(AddressRange::new(0, 10)));

    // 2. Valid RTU exception 0x0B (Gateway Target Device Failed to Respond)
    let rtu_exc = encode_modbus_rtu(1, &[0x83, 0x0B]);
    let fe = parse_modbus_rtu_over_tcp(&rtu_exc, false).unwrap();
    assert!(fe.is_exception);
    assert_eq!(fe.exception_code, Some(0x0B));

    // 3. 1-bit flip corrupts CRC-16 -> rejected
    let mut bad = rtu_rd.clone();
    bad[7] ^= 0x01;
    assert_eq!(
        parse_modbus_rtu_over_tcp(&bad, true),
        Err(ModbusRtuError::InvalidCrc)
    );
}

proptest! {
    #[test]
    fn extra_ot_parsers_never_panic_on_arbitrary_bytes(bytes in prop::collection::vec(any::<u8>(), 0..=256)) {
        let _ = parse_s7_tpkt(&bytes);
        let _ = parse_enip(&bytes);
        let _ = parse_bacnet_ip(&bytes);
        let _ = parse_dnp3(&bytes);
        let _ = parse_profinet_dcp(&bytes);
        let _ = parse_modbus_rtu_over_tcp(&bytes, true);
        let _ = parse_modbus_rtu_over_tcp(&bytes, false);
    }
}
