// SPDX-License-Identifier: GPL-2.0-only

//! ITU-T OMCI state machine, MIB, control plane, and data-path backend.
//!
//! The `airoha-xpon` kernel driver owns the XGTC, PLOAM, and BEN state machines.
//! Each OMCI request passes through `protocol` decoding, `mib` state updates,
//! and service graph generation. `backend` then applies the complete GEM/T-CONT
//! path table to the kernel, while `control` publishes the same state snapshot.

mod backend;
mod config;
mod control;
mod mib;
mod protocol;
mod provisioning;
mod schema;
mod security;

use std::collections::VecDeque;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use self::backend::DataPathBackend;
use self::control::{start_server, StatusHub};
use self::mib::{Mib, CLASS_CTC_LOID_AUTH};
use self::protocol::{Request, Response, ACTION_REBOOT, ACTION_SET, ACTION_TEST};
use crate::runtime::{interface_carrier_up, parent_interface_name, reregister_pon_interface};
use crate::transport::{line_is_down, PacketSocket, PACKET_OUTGOING};

const RECEIVE_BUFFER_LEN: usize = 2048;
const RESPONSE_CACHE_SIZE: usize = 32;
/* Wait for the OMCI Reboot response to leave the TX queue before bouncing the PON link. */
const OLT_REBOOT_DELAY: Duration = Duration::from_millis(500);
/* Rate-limit OLT-initiated reboots so a misbehaving OLT cannot keep the line down. */
const OLT_REBOOT_MAX: u32 = 3;
const OLT_REBOOT_WINDOW: Duration = Duration::from_secs(10 * 60);

#[derive(Default)]
struct OltRebootGuard {
    window_start: Option<Instant>,
    count: u32,
}

impl OltRebootGuard {
    fn allow(&mut self, now: Instant) -> bool {
        let expired = self
            .window_start
            .is_none_or(|start| now.saturating_duration_since(start) >= OLT_REBOOT_WINDOW);
        if self.count == 0 || expired {
            self.window_start = Some(now);
            self.count = 0;
        }
        if self.count >= OLT_REBOOT_MAX {
            return false;
        }
        self.count += 1;
        true
    }
}

fn execute_olt_reboot(
    omci_interface: &str,
    parent_pon: Option<&str>,
    guard: &mut OltRebootGuard,
    cache: &mut VecDeque<CachedResponse>,
) {
    let Some(pon_iface) = parent_pon else {
        println!("OMCI Reboot from OLT: skipped because parent PON interface is unknown");
        return;
    };
    /* Fail-closed: if carrier already dropped (e.g. OLT deactivated laser), do not touch ponX. */
    if !interface_carrier_up(omci_interface) {
        println!("OMCI Reboot from OLT: skipped because {omci_interface} carrier is already down");
        return;
    }
    if !guard.allow(Instant::now()) {
        println!(
            "OMCI Reboot from OLT not carried out: {} already within {} min",
            OLT_REBOOT_MAX,
            OLT_REBOOT_WINDOW.as_secs() / 60
        );
        return;
    }
    cache.clear();
    match reregister_pon_interface(pon_iface) {
        Ok(true) => println!("OMCI Reboot from OLT: re-registered PON link on {pon_iface}"),
        Ok(false) => println!("OMCI Reboot from OLT: skipped because {pon_iface} is already down"),
        Err(error) => println!("OMCI Reboot from OLT: re-registration failed on {pon_iface}: {error}"),
    }
}

pub use self::config::IdentityConfig;

fn ctc_authentication_status_name(status: u8) -> &'static str {
    // Q/CT 2360-2011 defines the result codes for the CTC LOID Authentication ME.
    match status {
        0 => "not-authenticated",
        1 => "accepted",
        2 => "loid-not-found",
        3 => "password-mismatch",
        4 => "loid-conflict",
        _ => "reserved-status",
    }
}

#[derive(Clone)]
struct CachedResponse {
    // The complete baseline request is the retransmission cache key.
    request: Vec<u8>,
    response: Response,
}

fn cache_lookup(cache: &VecDeque<CachedResponse>, frame: &[u8]) -> Option<Response> {
    cache
        .iter()
        .find(|entry| entry.request == frame)
        .map(|entry| entry.response.clone())
}

fn cache_insert(cache: &mut VecDeque<CachedResponse>, frame: &[u8], response: &Response) {
    if cache.len() == RESPONSE_CACHE_SIZE {
        cache.pop_front();
    }
    cache.push_back(CachedResponse {
        request: frame.to_vec(),
        response: response.clone(),
    });
}

pub fn run_agent(
    interface: &str,
    mut identity: IdentityConfig,
    control_socket: &Path,
) -> io::Result<()> {
    let loid_configured = !identity.loid.is_empty();
    let omcc_version = identity.omcc_version;
    let disable_enhanced_security = identity.disable_enhanced_security;
    let mut backend = DataPathBackend::for_omci_interface(interface, identity.alloc_id_timeout)?;
    if let Some(serial) = backend.active_serial_number()? {
        identity.serial_number = serial.to_vec();
    }
    let mut mib = Mib::from_identity(&identity);
    let socket = PacketSocket::open(interface)?;
    let status = StatusHub::new(interface, loid_configured);
    let initial_provisioning = mib.provisioning_snapshot();
    backend.reconcile(&initial_provisioning);
    status.record_provisioning(
        initial_provisioning,
        mib.data_path_graph(),
        backend.status(),
    );
    let _control_server = start_server(control_socket, status.clone())?;
    let mut receive_buffer = [0u8; RECEIVE_BUFFER_LEN];
    let mut cache = VecDeque::<CachedResponse>::with_capacity(RESPONSE_CACHE_SIZE);
    let parent_pon = parent_interface_name(interface).ok();
    let mut olt_reboot_due: Option<Instant> = None;
    let mut olt_reboot_guard = OltRebootGuard::default();

    println!(
        "OMCI agent started: interface={} control_socket={} loid_configured={} omcc_version=0x{:02x} disable_enhanced_security={}",
        interface,
        control_socket.display(),
        loid_configured,
        omcc_version,
        disable_enhanced_security
    );

    loop {
        if let Some(due) = olt_reboot_due {
            if Instant::now() >= due {
                olt_reboot_due = None;
                execute_olt_reboot(
                    interface,
                    parent_pon.as_deref(),
                    &mut olt_reboot_guard,
                    &mut cache,
                );
                continue;
            }
        }
        let reboot_remaining = olt_reboot_due
            .map(|due| due.saturating_duration_since(Instant::now()));
        let wait_timeout = match (backend.recheck_interval(), reboot_remaining) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(interval) = wait_timeout {
            match socket.wait_readable(interval) {
                Ok(true) => {}
                Ok(false) => {
                    if let Some(due) = olt_reboot_due {
                        if Instant::now() >= due {
                            olt_reboot_due = None;
                            execute_olt_reboot(
                                interface,
                                parent_pon.as_deref(),
                                &mut olt_reboot_guard,
                                &mut cache,
                            );
                        }
                    }
                    if backend.recheck_interval().is_some() {
                        // The kernel may have applied deferred paths since the last OMCI request.
                        let provisioning = mib.provisioning_snapshot();
                        backend.reconcile(&provisioning);
                        status.record_provisioning(
                            provisioning,
                            mib.data_path_graph(),
                            backend.status(),
                        );
                    }
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        let received = match socket.receive(&mut receive_buffer) {
            Ok(frame) => frame,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                status.record_transport_error(&error.to_string());
                if line_is_down(&error) && socket.interface_present() {
                    // Retransmissions never span a line down; the MIB itself is retained.
                    cache.clear();
                    olt_reboot_due = None;
                    continue;
                }
                return Err(error);
            }
        };
        if received.packet_type == PACKET_OUTGOING {
            continue;
        }

        let request = match Request::parse(received.bytes) {
            Ok(request) => request,
            Err(error) => {
                status.record_parse_error(&error.to_string());
                continue;
            }
        };
        status.record_rx(&request);

        // CTC LOID Authentication attribute 4 carries the OLT authentication result.
        if request.action == ACTION_SET
            && request.class_id == CLASS_CTC_LOID_AUTH
            && request.entity_id == 0
            && request.attribute_mask == 0x1000
        {
            let authentication_status = request.content[0];
            let meaning = ctc_authentication_status_name(authentication_status);
            status.record_authentication_status(authentication_status, meaning);
            println!(
                "OMCI CTC LOID authentication result: status={} meaning={} loid_configured={}",
                authentication_status, meaning, loid_configured
            );
        }

        let cached = if request.action == ACTION_TEST || request.action == ACTION_REBOOT {
            None
        } else {
            cache_lookup(&cache, received.bytes)
        };
        let (response, retransmission, test_results, attribute_value_changes, requested_reboot) = match cached {
            Some(response) => (response, true, Vec::new(), Vec::new(), false),
            None => {
                if let Some(serial) = backend.active_serial_number()? {
                    mib.set_onu_serial(serial);
                }
                let response = mib.dispatch(&request);
                if let Some(msk) = mib.take_pending_master_session_key() {
                    let install_result = backend.install_master_session_key(&msk);
                    let installed = install_result.is_ok();
                    mib.complete_master_session_key_install(installed);
                    match install_result {
                        Ok(()) => println!("OMCI enhanced security authentication: accepted"),
                        Err(error) => println!(
                            "OMCI enhanced security authentication: kernel key install failed: {error}"
                        ),
                    }
                }
                let test_results = mib.take_test_results();
                let attribute_value_changes = mib.take_attribute_value_changes();
                let requested_reboot = mib.take_pending_olt_reboot();
                let provisioning = mib.provisioning_snapshot();
                backend.reconcile(&provisioning);
                status.record_provisioning(provisioning, mib.data_path_graph(), backend.status());
                if request.action != ACTION_TEST && request.action != ACTION_REBOOT {
                    cache_insert(&mut cache, received.bytes, &response);
                }
                (response, false, test_results, attribute_value_changes, requested_reboot)
            }
        };

        if let Err(error) = socket.send(response.as_bytes()) {
            status.record_transport_error(&error.to_string());
            if line_is_down(&error) {
                cache.clear();
                olt_reboot_due = None;
                continue;
            }
            return Err(error);
        }
        let result = response.result();
        status.record_tx(&request, result, retransmission);
        if requested_reboot && olt_reboot_due.is_none() {
            olt_reboot_due = Some(Instant::now() + OLT_REBOOT_DELAY);
        }

        for test_result in test_results {
            let notification = Response::test_result(
                test_result.encoding,
                test_result.tci,
                test_result.class_id,
                test_result.entity_id,
                &test_result.body,
            )
            .expect("OMCI TestResult fits the negotiated OMCI PDU");
            if let Err(error) = socket.send(notification.as_bytes()) {
                status.record_transport_error(&error.to_string());
                if line_is_down(&error) {
                    break;
                }
                return Err(error);
            }
        }

        for change in attribute_value_changes {
            let notification = Response::attribute_value_change(
                request.encoding,
                0,
                change.class_id,
                change.entity_id,
                change.attribute_mask,
                &change.value,
            )
            .expect("MIB attribute value change fits the negotiated OMCI PDU");
            if let Err(error) = socket.send(notification.as_bytes()) {
                status.record_transport_error(&error.to_string());
                if line_is_down(&error) {
                    break;
                }
                return Err(error);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn olt_reboot_guard_allows_up_to_limit_and_resets_after_window() {
        let mut guard = OltRebootGuard::default();
        let t0 = Instant::now();
        assert!(guard.allow(t0));
        assert!(guard.allow(t0 + Duration::from_secs(60)));
        assert!(guard.allow(t0 + Duration::from_secs(120)));
        /* Fourth request inside the 10-minute window must be suppressed. */
        assert!(!guard.allow(t0 + Duration::from_secs(180)));
        /* Once the window expires, the counter resets cleanly. */
        assert!(guard.allow(t0 + OLT_REBOOT_WINDOW));
    }
}
