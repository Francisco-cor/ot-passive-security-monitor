//! Deterministic physical process state machine for the emulated industrial plant.
//!
//! Models four coupled industrial subsystems across Cell A:
//! - PLC-1 (Modbus/TCP :502): Hydraulic Press Line (pressure, oil temperature, cycles, interlock)
//! - PLC-2 (Siemens S7comm :102): Paint/Cure Oven (PID temperature loop toward shift setpoint)
//! - PLC-3 (Rockwell EtherNet/IP :44818): Conveyor / Welder line (RPM, motor current)
//! - BMS-1 (BACnet/IP :47808): Plant HVAC Chiller (supply/return temperatures, comms state)

use serde::{Deserialize, Serialize};

/// Zero-dependency deterministic xorshift64* PRNG for reproducible plant simulations.
#[derive(Debug, Clone)]
pub struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    pub const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform f64 in `[0.0, 1.0)`.
    pub fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }

    /// Returns `true` with probability `p` in `[0.0, 1.0]`.
    pub fn chance(&mut self, p: f64) -> bool {
        self.next_f64() < p
    }
}

/// Plant production shift derived from UTC hour of day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Shift {
    /// 06:00..14:00 UTC — peak production
    Morning,
    /// 14:00..22:00 UTC — standard production
    Afternoon,
    /// 22:00..06:00 UTC — low-load / standby
    NightStandby,
}

impl Shift {
    pub const fn from_epoch_secs(ts_secs: i64) -> Self {
        let hour = (ts_secs.rem_euclid(86_400)) / 3_600;
        match hour {
            6..=13 => Self::Morning,
            14..=21 => Self::Afternoon,
            _ => Self::NightStandby,
        }
    }

    pub const fn default_oven_setpoint_c(self) -> f64 {
        match self {
            Self::Morning | Self::Afternoon => 180.0,
            Self::NightStandby => 65.0,
        }
    }

    pub const fn default_conveyor_rpm(self) -> f64 {
        match self {
            Self::Morning => 120.0,
            Self::Afternoon => 105.0,
            Self::NightStandby => 20.0,
        }
    }
}

/// Physical process safety or availability alarm raised by the emulated plant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalAlarm {
    PressOverPressure,
    PressOilOverTemp,
    OvenOverTemp,
    ChillerOutOfSpec,
    Plc1Stopped,
    Plc2Stopped,
    Plc3Stopped,
    BmsCommsDisabled,
}

/// Complete live physical state of the emulated manufacturing cell.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlantState {
    pub sim_time_secs: i64,
    pub shift: Shift,

    // PLC-1: Hydraulic Press (Modbus/TCP)
    pub plc1_running: bool,
    pub press_setpoint_bar: f64,
    pub press_force_bar: f64,
    pub press_oil_temp_c: f64,
    pub press_cycles: u32,
    pub safety_interlock_ok: bool,
    /// Injected artificial PLC response latency in milliseconds (normal ~2 ms, degraded ~350 ms).
    pub plc1_latency_ms: u32,

    // PLC-2: Cure Oven (Siemens S7comm)
    pub plc2_running: bool,
    pub oven_setpoint_c: f64,
    pub oven_temp_c: f64,
    pub plc2_program_version: u16,

    // PLC-3: Conveyor / Welder (Rockwell EtherNet/IP CIP)
    pub plc3_running: bool,
    pub conveyor_setpoint_rpm: f64,
    pub conveyor_rpm: f64,
    pub motor_current_a: f64,

    // BMS-1: Chiller HVAC (BACnet/IP)
    pub bms_comms_enabled: bool,
    pub chiller_setpoint_c: f64,
    pub chiller_supply_temp_c: f64,

    // Supervisory OPC UA Server
    pub opcua_cert_version: u16,
    pub opcua_security_none_active: bool,

    // Active physical alarms
    pub active_alarms: Vec<PhysicalAlarm>,
}

impl PlantState {
    pub fn new(start_secs: i64) -> Self {
        let shift = Shift::from_epoch_secs(start_secs);
        Self {
            sim_time_secs: start_secs,
            shift,
            plc1_running: true,
            press_setpoint_bar: 185.0,
            press_force_bar: 185.0,
            press_oil_temp_c: 48.0,
            press_cycles: 1000,
            safety_interlock_ok: true,
            plc1_latency_ms: 2,
            plc2_running: true,
            oven_setpoint_c: shift.default_oven_setpoint_c(),
            oven_temp_c: shift.default_oven_setpoint_c(),
            plc2_program_version: 1,
            plc3_running: true,
            conveyor_setpoint_rpm: shift.default_conveyor_rpm(),
            conveyor_rpm: shift.default_conveyor_rpm(),
            motor_current_a: 14.5,
            bms_comms_enabled: true,
            chiller_setpoint_c: 7.0,
            chiller_supply_temp_c: 7.2,
            opcua_cert_version: 1,
            opcua_security_none_active: false,
            active_alarms: Vec::new(),
        }
    }

    /// Advance the physical simulation by `dt_secs` seconds.
    pub fn step(&mut self, dt_secs: i64, rng: &mut XorShift64) {
        self.sim_time_secs += dt_secs;
        let new_shift = Shift::from_epoch_secs(self.sim_time_secs);
        if new_shift != self.shift {
            self.shift = new_shift;
            // Normal shift schedule adjusts setpoints gently when PLCs are running and not tampered.
            if self.plc2_running && self.oven_setpoint_c <= 200.0 {
                self.oven_setpoint_c = new_shift.default_oven_setpoint_c();
            }
            if self.plc3_running && self.conveyor_setpoint_rpm <= 150.0 {
                self.conveyor_setpoint_rpm = new_shift.default_conveyor_rpm();
            }
        }

        let dt = (dt_secs.max(1) as f64).min(60.0);
        let noise = (rng.next_f64() - 0.5) * 0.8;

        // 1. Press Line (PLC-1)
        if self.plc1_running && self.safety_interlock_ok {
            let target_p = self.press_setpoint_bar;
            self.press_force_bar +=
                (target_p - self.press_force_bar) * (0.25 * dt).min(1.0) + noise;
            let load_heat = 42.0 + (self.press_force_bar / 185.0) * 8.0;
            self.press_oil_temp_c += (load_heat - self.press_oil_temp_c) * (0.05 * dt).min(1.0);
            if self.shift != Shift::NightStandby {
                self.press_cycles = self.press_cycles.wrapping_add((dt_secs.max(1) as u32) / 2);
            }
        } else {
            self.press_force_bar *= 0.7;
            self.press_oil_temp_c += (25.0 - self.press_oil_temp_c) * (0.05 * dt).min(1.0);
        }

        // 2. Cure Oven PID (PLC-2)
        if self.plc2_running {
            let err = self.oven_setpoint_c - self.oven_temp_c;
            self.oven_temp_c += err * (0.12 * dt).min(1.0) + noise * 0.5;
        } else {
            // Ambient cooling when PLC-2 is stopped
            self.oven_temp_c += (24.0 - self.oven_temp_c) * (0.04 * dt).min(1.0);
        }

        // 3. Conveyor (PLC-3)
        if self.plc3_running {
            self.conveyor_rpm += (self.conveyor_setpoint_rpm - self.conveyor_rpm)
                * (0.3 * dt).min(1.0)
                + noise * 0.3;
            self.motor_current_a = 4.0 + (self.conveyor_rpm / 120.0) * 11.0;
        } else {
            self.conveyor_rpm *= 0.5;
            self.motor_current_a = 0.0;
        }

        // 4. HVAC Chiller (BMS-1)
        if self.bms_comms_enabled {
            self.chiller_supply_temp_c += (self.chiller_setpoint_c - self.chiller_supply_temp_c)
                * (0.15 * dt).min(1.0)
                + noise * 0.1;
        } else {
            // Chiller drifts warmer when BMS comms disabled
            self.chiller_supply_temp_c +=
                (18.0 - self.chiller_supply_temp_c) * (0.05 * dt).min(1.0);
        }

        self.refresh_alarms();
    }

    pub fn refresh_alarms(&mut self) {
        self.active_alarms.clear();
        if !self.plc1_running {
            self.active_alarms.push(PhysicalAlarm::Plc1Stopped);
        }
        if self.press_force_bar > 250.0 {
            self.active_alarms.push(PhysicalAlarm::PressOverPressure);
        }
        if self.press_oil_temp_c > 75.0 {
            self.active_alarms.push(PhysicalAlarm::PressOilOverTemp);
        }
        if !self.plc2_running {
            self.active_alarms.push(PhysicalAlarm::Plc2Stopped);
        }
        if self.oven_temp_c > 220.0 {
            self.active_alarms.push(PhysicalAlarm::OvenOverTemp);
        }
        if !self.plc3_running {
            self.active_alarms.push(PhysicalAlarm::Plc3Stopped);
        }
        if !self.bms_comms_enabled {
            self.active_alarms.push(PhysicalAlarm::BmsCommsDisabled);
        }
        if self.chiller_supply_temp_c > 13.5 {
            self.active_alarms.push(PhysicalAlarm::ChillerOutOfSpec);
        }
    }

    /// Encode PLC-1 holding registers (0..10) as big-endian 16-bit scaled integers (x10).
    pub fn plc1_holding_registers(&self) -> [u16; 10] {
        [
            (self.press_setpoint_bar.max(0.0) * 10.0) as u16, // HR 0: setpoint (bar*10)
            (self.press_force_bar.max(0.0) * 10.0) as u16,    // HR 1: actual force (bar*10)
            (self.press_oil_temp_c.max(0.0) * 10.0) as u16,   // HR 2: oil temp (C*10)
            (self.press_cycles & 0xFFFF) as u16,              // HR 3: cycle low
            ((self.press_cycles >> 16) & 0xFFFF) as u16,      // HR 4: cycle high
            u16::from(self.plc1_running),                     // HR 5: run state
            u16::from(self.safety_interlock_ok),              // HR 6: safety interlock
            (self.oven_temp_c.max(0.0) * 10.0) as u16,        // HR 7: mirrored oven temp
            (self.conveyor_rpm.max(0.0) * 10.0) as u16,       // HR 8: mirrored conveyor rpm
            (self.chiller_supply_temp_c.max(0.0) * 10.0) as u16, // HR 9: mirrored chiller temp
        ]
    }

    /// Apply a Modbus write to a PLC-1 holding register, mutating real physical setpoints!
    pub fn apply_plc1_register_write(&mut self, addr: u16, value: u16) {
        match addr {
            0 | 10 => self.press_setpoint_bar = f64::from(value) / 10.0,
            5 => self.plc1_running = value != 0,
            6 => self.safety_interlock_ok = value != 0,
            // Out-of-baseline thermal/heating controller registers (FrostyGoop-style register tamper)
            400..=405 => self.oven_setpoint_c = f64::from(value) / 10.0,
            _ => {}
        }
        self.refresh_alarms();
    }
}
