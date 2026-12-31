// SPDX-License-Identifier: GPL-2.0-only

use std::collections::{BTreeMap, BTreeSet};

use super::config::{fixed_width, IdentityConfig};
use super::protocol::{
    attribute_bit, Encoding, Request, Response, ACTION_CREATE, ACTION_DELETE, ACTION_GET,
    ACTION_GET_ALL_ALARMS, ACTION_GET_ALL_ALARMS_NEXT, ACTION_GET_CURRENT_DATA, ACTION_GET_NEXT,
    ACTION_MIB_RESET, ACTION_MIB_UPLOAD, ACTION_MIB_UPLOAD_NEXT, ACTION_REBOOT, ACTION_SET,
    ACTION_SET_TABLE,
    ACTION_SYNCHRONIZE_TIME, ACTION_TEST, RESULT_ATTRIBUTE_FAILED, RESULT_COMMAND_NOT_SUPPORTED,
    RESULT_INSTANCE_EXISTS, RESULT_PARAMETER_ERROR, RESULT_SUCCESS, RESULT_UNKNOWN_INSTANCE,
    RESULT_UNKNOWN_ME,
};
use super::provisioning::{
    DataPathAttribute, DataPathCandidate, DataPathEntity, DataPathGraph, DataPathTableRow,
    ProvisioningSnapshot, DATA_PATH_VLAN_ANY,
};
use super::schema::{self, AttributeAccess, AttributeKind, CreateSource, ManagedEntityOrigin};
use super::security::{self, ChallengeRowMode, EnhancedCrypto};

#[allow(unused_imports)]
pub use super::schema::{
    CLASS_ANI_G, CLASS_CARDHOLDER, CLASS_CIRCUIT_PACK, CLASS_CTC_LOID_AUTH,
    CLASS_CUC_ONU_CAPABILITY, CLASS_ENHANCED_FEC_PM_HISTORY_DATA,
    CLASS_ENHANCED_SECURITY_CONTROL, CLASS_ETHERNET_FRAME_EXTENDED_PM,
    CLASS_ETHERNET_FRAME_EXTENDED_PM_64BIT, CLASS_ETHERNET_FRAME_EXTENDED_PM_64BIT_425,
    CLASS_ETHERNET_PM_HISTORY_DATA_292, CLASS_GEM_PORT_NETWORK_CTP_PM,
    CLASS_MAC_BRIDGE_PM_HISTORY_DATA,
    CLASS_ETHERNET_PM_HISTORY_DATA, CLASS_ETHERNET_PM_HISTORY_DATA_2,
    CLASS_ETHERNET_PM_HISTORY_DATA_3, CLASS_EXTENDED_VLAN_TAGGING, CLASS_FEC_PM_HISTORY_DATA,
    CLASS_GAL_ETHERNET_PROFILE, CLASS_GEM_INTERWORKING_TP, CLASS_GEM_PORT_NETWORK_CTP,
    CLASS_GEM_PORT_PM_HISTORY_DATA, CLASS_IEEE_8021P_MAPPER, CLASS_MAC_BRIDGE_PORT_CONFIG_DATA,
    CLASS_MAC_BRIDGE_PORT_FILTER_PREASSIGN_DATA, CLASS_MAC_BRIDGE_PORT_PM_HISTORY_DATA,
    CLASS_MAC_BRIDGE_SERVICE_PROFILE, CLASS_MULTICAST_GEM_INTERWORKING_TP,
    CLASS_MULTICAST_OPERATIONS_PROFILE, CLASS_MULTICAST_SUBSCRIBER_CONFIG,
    CLASS_MULTICAST_SUBSCRIBER_MONITOR, CLASS_OLT_G, CLASS_OMCI, CLASS_ONU2_G,
    CLASS_ONU_CAPABILITY, CLASS_ONU_DATA, CLASS_ONU_G, CLASS_ONU_POWER_SHEDDING,
    CLASS_PPTP_ETHERNET_UNI, CLASS_PRIORITY_QUEUE,
    CLASS_SOFTWARE_IMAGE, CLASS_TCONT, CLASS_THRESHOLD_DATA_1, CLASS_THRESHOLD_DATA_2,
    CLASS_TRAFFIC_DESCRIPTOR, CLASS_TRAFFIC_SCHEDULER, CLASS_UNI_G, CLASS_VEIP, CLASS_VENDOR_247,
    CLASS_VENDOR_351, CLASS_VENDOR_65330, CLASS_VENDOR_65346, CLASS_VLAN_TAGGING_FILTER,
    CLASS_XGPON_DOWNSTREAM_MGMT_PM, CLASS_XGPON_TC_PM, CLASS_XGPON_UPSTREAM_MGMT_PM,
};

const TCONT_COUNT: u16 = 16;
const TCONT_FIRST_ENTITY: u16 = 0x8000;
const ETHERNET_UNI_COUNT: u16 = 4;
const QUEUES_PER_TCONT: u16 = 8;
const QUEUES_PER_UNI: u16 = 8;
const UPSTREAM_PRIORITY_QUEUE_COUNT: u16 = TCONT_COUNT * QUEUES_PER_TCONT;
const DOWNSTREAM_PRIORITY_QUEUE_COUNT: u16 = ETHERNET_UNI_COUNT * QUEUES_PER_UNI;
const TOTAL_PRIORITY_QUEUE_COUNT: u16 =
    UPSTREAM_PRIORITY_QUEUE_COUNT + DOWNSTREAM_PRIORITY_QUEUE_COUNT;
const TOTAL_GEM_PORT_COUNT: u16 = 256;
const VEIP_ENTITY: u16 = 0x0a01;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttributeValueChange {
    pub class_id: u16,
    pub entity_id: u16,
    pub attribute_mask: u16,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TestResultNotification {
    pub encoding: Encoding,
    pub tci: u16,
    pub class_id: u16,
    pub entity_id: u16,
    pub body: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Attribute {
    value: Vec<u8>,
    writable: bool,
    table_row_len: Option<usize>,
    table_rows: BTreeMap<Vec<u8>, Vec<u8>>,
    upload: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ManagedEntity {
    attributes: BTreeMap<u8, Attribute>,
}

impl ManagedEntity {
    fn read_only(mut self, index: u8, value: Vec<u8>) -> Self {
        self.attributes.insert(
            index,
            Attribute {
                value,
                writable: false,
                table_row_len: None,
                table_rows: BTreeMap::new(),
                upload: true,
            },
        );
        self
    }

    fn read_write(mut self, index: u8, value: Vec<u8>) -> Self {
        self.attributes.insert(
            index,
            Attribute {
                value,
                writable: true,
                table_row_len: None,
                table_rows: BTreeMap::new(),
                upload: true,
            },
        );
        self
    }

    fn table(mut self, index: u8, row_len: usize) -> Self {
        self.attributes.insert(
            index,
            Attribute {
                value: Vec::new(),
                writable: true,
                table_row_len: Some(row_len),
                table_rows: BTreeMap::new(),
                upload: false,
            },
        );
        self
    }

    fn read_only_table(mut self, index: u8, row_len: usize) -> Self {
        self.attributes.insert(
            index,
            Attribute {
                value: Vec::new(),
                writable: false,
                table_row_len: Some(row_len),
                table_rows: BTreeMap::new(),
                upload: false,
            },
        );
        self
    }
}

fn entity_from_definition(class_id: u16, payload: Option<&[u8]>) -> Option<ManagedEntity> {
    let definition = schema::managed_entity(class_id)?;
    let mut entity = ManagedEntity::default();

    for attribute in definition.attributes {
        let table_row_len = match attribute.kind {
            AttributeKind::Scalar { .. } => None,
            AttributeKind::Table { row_length } => Some(row_length),
        };
        let value = match attribute.kind {
            AttributeKind::Table { .. } => Vec::new(),
            AttributeKind::Scalar { length } => {
                let configured = match (payload, attribute.create) {
                    (Some(payload), CreateSource::Required { offset }) => {
                        Some(payload.get(offset..offset + length)?.to_vec())
                    }
                    (Some(payload), CreateSource::Optional { offset }) => {
                        payload.get(offset..offset + length).map(ToOwned::to_owned)
                    }
                    _ => None,
                };
                configured.unwrap_or_else(|| {
                    if attribute.default.is_empty() {
                        vec![0; length]
                    } else {
                        attribute.default.to_vec()
                    }
                })
            }
        };
        entity.attributes.insert(
            attribute.index,
            Attribute {
                value,
                writable: attribute.access == AttributeAccess::ReadWrite,
                table_row_len,
                table_rows: BTreeMap::new(),
                upload: attribute.upload,
            },
        );
    }
    Some(entity)
}

fn priority_queue_entity(related_port: u16, priority: u16) -> ManagedEntity {
    let mut related = Vec::with_capacity(4);
    related.extend_from_slice(&related_port.to_be_bytes());
    related.extend_from_slice(&priority.to_be_bytes());

    ManagedEntity::default()
        .read_only(1, vec![1])
        .read_only(2, 0xffffu16.to_be_bytes().to_vec())
        .read_write(3, 4u16.to_be_bytes().to_vec())
        .read_write(6, related)
        .read_write(7, 0u16.to_be_bytes().to_vec())
        .read_write(8, vec![1])
        .read_write(9, 0u16.to_be_bytes().to_vec())
        .read_write(10, 0u32.to_be_bytes().to_vec())
        .read_write(11, 0xffffu16.to_be_bytes().to_vec())
        .read_write(12, 0u16.to_be_bytes().to_vec())
}

fn mac_bridge_port_filter_preassign_entity() -> ManagedEntity {
    entity_from_definition(CLASS_MAC_BRIDGE_PORT_FILTER_PREASSIGN_DATA, None)
        .expect("filter preassign schema is registered")
}

fn omci_capability_entity(enhanced_security: bool) -> ManagedEntity {
    let mut entity = entity_from_definition(CLASS_OMCI, None).expect("OMCI schema is registered");
    let class_table = entity.attributes.get_mut(&1).expect("OMCI class table");
    /*
     * Class 351 lies in the vendor-specific range 350..399. Huawei OLTs create it without
     * checking this table; advertising it could invite another vendor's layout.
     */
    for definition in schema::MANAGED_ENTITIES.iter().filter(|definition| {
        (enhanced_security || definition.class_id != CLASS_ENHANCED_SECURITY_CONTROL)
            && definition.class_id != CLASS_VENDOR_351
    }) {
        let row = definition.class_id.to_be_bytes().to_vec();
        class_table.table_rows.insert(row.clone(), row);
    }

    let message_table = entity.attributes.get_mut(&2).expect("OMCI message table");
    for action in 0..32u8 {
        if schema::MANAGED_ENTITIES
            .iter()
            .any(|definition| definition.supports_action(action))
        {
            message_table.table_rows.insert(vec![action], vec![action]);
        }
    }
    entity
}

#[derive(Clone, Debug)]
pub struct Mib {
    entities: BTreeMap<(u16, u16), ManagedEntity>,
    autonomous_defaults: BTreeMap<(u16, u16), ManagedEntity>,
    known_classes: BTreeSet<u16>,
    olt_created: BTreeSet<(u16, u16)>,
    dynamic_classes: BTreeSet<u16>,
    table_snapshot: Option<TableSnapshot>,
    upload_snapshot: Vec<UploadRecord>,
    onu_serial: [u8; 8],
    pending_master_session_key: Option<[u8; 16]>,
    pending_olt_reboot: bool,
    attribute_value_changes: Vec<AttributeValueChange>,
    test_results: Vec<TestResultNotification>,
    enhanced_security: bool,
    esc_active_mode: ChallengeRowMode,
    esc_active_crypto: EnhancedCrypto,
}

#[derive(Clone, Debug)]
struct TableSnapshot {
    class_id: u16,
    entity_id: u16,
    attribute_mask: u16,
    bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
struct UploadRecord {
    class_id: u16,
    entity_id: u16,
    attribute_mask: u16,
    values: Vec<u8>,
}

impl Mib {
    pub fn from_identity(identity: &IdentityConfig) -> Self {
        let onu_serial: [u8; 8] = identity
            .onu_g_serial()
            .try_into()
            .expect("onu_g_serial always returns eight bytes");
        let mut mib = Self {
            entities: BTreeMap::new(),
            autonomous_defaults: BTreeMap::new(),
            known_classes: BTreeSet::new(),
            olt_created: BTreeSet::new(),
            dynamic_classes: BTreeSet::new(),
            table_snapshot: None,
            upload_snapshot: Vec::new(),
            onu_serial,
            pending_master_session_key: None,
            pending_olt_reboot: false,
            attribute_value_changes: Vec::new(),
            test_results: Vec::new(),
            enhanced_security: !identity.disable_enhanced_security,
            esc_active_mode: ChallengeRowMode::Itu16,
            esc_active_crypto: EnhancedCrypto::AesCmac128,
        };

        let onu_data = ManagedEntity::default().read_write(1, vec![0]);
        mib.insert(CLASS_ONU_DATA, 0, onu_data);

        // Software image 0 is active; image 1 is the valid standby slot.
        let image_version = fixed_width(&identity.software_version, 14);
        mib.insert(
            CLASS_SOFTWARE_IMAGE,
            0,
            ManagedEntity::default()
                .read_only(1, image_version.clone())
                .read_only(2, vec![1])
                .read_only(3, vec![1])
                .read_only(4, vec![1]),
        );
        mib.insert(
            CLASS_SOFTWARE_IMAGE,
            1,
            ManagedEntity::default()
                .read_only(1, image_version)
                .read_only(2, vec![0])
                .read_only(3, vec![0])
                .read_only(4, vec![1]),
        );

        let onu_g = ManagedEntity::default()
            .read_only(1, fixed_width(&identity.vendor_id, 4))
            .read_only(2, fixed_width(&identity.hardware_version, 14))
            .read_only(3, onu_serial.to_vec())
            // Option 2 advertises priority-controlled scheduling with rate-controlled shaping.
            .read_only(4, vec![0x02])
            .read_only(5, vec![0])
            .read_write(6, vec![0])
            .read_write(7, vec![0])
            .read_only(8, vec![0])
            .read_only(9, vec![0])
            .read_only(10, fixed_width(&identity.loid, 24))
            .read_only(11, fixed_width(&identity.loid_password, 12))
            .read_write(12, vec![0])
            .read_only(13, vec![0]);
        mib.insert(CLASS_ONU_G, 0, onu_g);

        // ONU2-G capabilities mirror the autonomous T-CONT, queue, and GEM capacity below.
        let onu2_g = ManagedEntity::default()
            .read_only(1, fixed_width(&identity.equipment_id, 20))
            .read_only(2, vec![identity.omcc_version])
            .read_only(3, vec![0, 0])
            .read_only(4, vec![1])
            .read_write(5, vec![1])
            .read_only(6, TOTAL_PRIORITY_QUEUE_COUNT.to_be_bytes().to_vec())
            .read_only(7, vec![TCONT_COUNT as u8])
            .read_only(8, vec![1])
            .read_only(9, TOTAL_GEM_PORT_COUNT.to_be_bytes().to_vec())
            .read_only(10, vec![0; 4])
            .read_only(11, vec![0, 0])
            .read_write(12, vec![0])
            // Airoha traffic management options occupy the low six bits.
            .read_only(13, 0x003fu16.to_be_bytes().to_vec())
            .read_write(14, 1u16.to_be_bytes().to_vec());
        mib.insert(CLASS_ONU2_G, 0, onu2_g);

        // Class 11 entity IDs 1 through 4 represent the four Ethernet UNIs.
        for entity_id in 1..=ETHERNET_UNI_COUNT {
            mib.insert(
                CLASS_PPTP_ETHERNET_UNI,
                entity_id,
                ManagedEntity::default()
                    .read_write(1, vec![0x2f])
                    .read_only(2, vec![0x2f])
                    .read_write(3, vec![0])
                    .read_write(4, vec![0])
                    .read_write(5, vec![0])
                    .read_only(6, vec![1])
                    .read_only(7, vec![0])
                    .read_write(8, 0x05eeu16.to_be_bytes().to_vec())
                    .read_write(9, vec![0])
                    .read_write(10, 0u16.to_be_bytes().to_vec())
                    .read_write(11, vec![0])
                    .read_write(12, vec![0])
                    .read_write(13, vec![0])
                    .read_write(14, vec![0])
                    .read_write(15, vec![0]),
            );
        }

        // ONU power shedding is an autonomous singleton with zeroed timers.
        mib.insert(
            CLASS_ONU_POWER_SHEDDING,
            0,
            ManagedEntity::default()
                .read_write(1, 0u16.to_be_bytes().to_vec())
                .read_write(2, 0u16.to_be_bytes().to_vec())
                .read_write(4, 0u16.to_be_bytes().to_vec())
                .read_write(5, 0u16.to_be_bytes().to_vec())
                .read_write(6, 0u16.to_be_bytes().to_vec())
                .read_write(7, 0u16.to_be_bytes().to_vec())
                .read_write(8, 0u16.to_be_bytes().to_vec())
                .read_write(9, 0u16.to_be_bytes().to_vec())
                .read_write(10, 0u16.to_be_bytes().to_vec())
                .read_write(11, 0u16.to_be_bytes().to_vec())
                .read_only(12, vec![0]),
        );

        for (class, operator, version) in [
            (CLASS_CUC_ONU_CAPABILITY, b"CUC\0", 3),
            (CLASS_ONU_CAPABILITY, b"CTC\0", 1),
        ] {
            mib.insert(
                class,
                0,
                ManagedEntity::default()
                    .read_only(1, operator.to_vec())
                    .read_only(2, vec![version])
                    .read_only(3, vec![1])
                    .read_only(4, vec![2]),
            );
        }

        let ctc_auth = ManagedEntity::default()
            .read_only(1, fixed_width(&identity.operator_id, 4))
            .read_only(2, fixed_width(&identity.loid, 24))
            .read_only(3, fixed_width(&identity.loid_password, 12))
            .read_write(4, vec![0]);
        mib.insert(CLASS_CTC_LOID_AUTH, 0, ctc_auth);

        if !identity.disable_enhanced_security {
            /*
             * Class 332 negotiates cryptographic capabilities and key length for each O5 epoch.
             * ITU-T G.988 §9.13.11 initializes Attr 9 (auth state) to 1 and Attr 10 (MSK name)
             * to all-0xff until mutual authentication succeeds.
             */
            mib.insert(
                CLASS_ENHANCED_SECURITY_CONTROL,
                0,
                ManagedEntity::default()
                    .read_write(1, vec![0; 16])
                    .table(2, 17)
                    .read_write(3, vec![0])
                    .read_only(4, vec![EnhancedCrypto::AesCmac128 as u8])
                    .read_only_table(5, 16)
                    .read_only_table(6, 16)
                    .table(7, 17)
                    .read_write(8, vec![0])
                    .read_only(9, vec![1])
                    .read_only(10, vec![0xff; 16])
                    .table(11, 18)
                    .read_only(12, 128u16.to_be_bytes().to_vec()),
            );
        }

        // Airoha OMCI maps the 16 onboard T-CONTs to entity IDs 0x8000..0x800f.
        // XG-PON represents an unassigned Alloc-ID as 0xffff.
        for offset in 0..TCONT_COUNT {
            mib.insert(
                CLASS_TCONT,
                TCONT_FIRST_ENTITY + offset,
                ManagedEntity::default()
                    .read_write(1, 0xffffu16.to_be_bytes().to_vec())
                    .read_only(2, vec![1])
                    .read_write(3, vec![0]),
            );
        }

        // Each T-CONT and Ethernet UNI owns eight priority queues.
        for offset in 0..UPSTREAM_PRIORITY_QUEUE_COUNT {
            let entity_id = TCONT_FIRST_ENTITY + offset;
            let tcont_id = TCONT_FIRST_ENTITY + offset / QUEUES_PER_TCONT;
            let priority = 7 - (offset % QUEUES_PER_TCONT);
            mib.insert(
                CLASS_PRIORITY_QUEUE,
                entity_id,
                priority_queue_entity(tcont_id, priority),
            );
        }
        for offset in 0..DOWNSTREAM_PRIORITY_QUEUE_COUNT {
            let entity_id = offset;
            let uni_id = 1 + offset / QUEUES_PER_UNI;
            let priority = offset % QUEUES_PER_UNI;
            mib.insert(
                CLASS_PRIORITY_QUEUE,
                entity_id,
                priority_queue_entity(0x0100 + uni_id, priority),
            );
        }
        for offset in 0..TCONT_COUNT {
            let entity_id = TCONT_FIRST_ENTITY + offset;
            mib.insert(
                CLASS_TRAFFIC_SCHEDULER,
                entity_id,
                ManagedEntity::default()
                    .read_write(1, entity_id.to_be_bytes().to_vec())
                    .read_only(2, 0u16.to_be_bytes().to_vec())
                    .read_write(3, vec![1])
                    .read_write(4, vec![0]),
            );
        }

        // The ALCL HGU template addresses the integrated circuit pack and virtual UNI directly.
        if identity.alcl_hgu {
            mib.insert(
                CLASS_CIRCUIT_PACK,
                0xffff,
                entity_from_definition(CLASS_CIRCUIT_PACK, None)
                    .expect("Circuit Pack schema is registered"),
            );
        }
        mib.insert(
            CLASS_VEIP,
            if identity.alcl_hgu { 0xff01 } else { VEIP_ENTITY },
            ManagedEntity::default()
                .read_write(1, vec![0])
                .read_only(2, vec![0])
                .read_write(3, vec![0; 25])
                .read_write(4, 0xffffu16.to_be_bytes().to_vec())
                .read_only(5, vec![0, 0]),
        );

        mib.insert(
            CLASS_OLT_G,
            0,
            entity_from_definition(CLASS_OLT_G, None).expect("OLT-G schema is registered"),
        );

        let mut ani_g = entity_from_definition(CLASS_ANI_G, None).expect("ANI-G schema is registered");
        ani_g.attributes.get_mut(&2).expect("ANI-G T-CONT count").value =
            TCONT_COUNT.to_be_bytes().to_vec();
        ani_g.attributes.get_mut(&3).expect("ANI-G GEM block length").value =
            48u16.to_be_bytes().to_vec();
        ani_g.attributes.get_mut(&6).expect("ANI-G SF threshold").value = vec![5];
        ani_g.attributes.get_mut(&7).expect("ANI-G SD threshold").value = vec![9];
        ani_g.attributes.get_mut(&10).expect("ANI-G RX power").value =
            (-9000i16).to_be_bytes().to_vec();
        ani_g.attributes.get_mut(&11).expect("ANI-G lower RX threshold").value = vec![0xff];
        ani_g.attributes.get_mut(&12).expect("ANI-G upper RX threshold").value = vec![0xff];
        ani_g.attributes.get_mut(&13).expect("ANI-G ONU response time").value =
            35000u16.to_be_bytes().to_vec();
        ani_g.attributes.get_mut(&14).expect("ANI-G TX power").value =
            1250i16.to_be_bytes().to_vec();
        ani_g.attributes.get_mut(&15).expect("ANI-G lower TX threshold").value = vec![0x81];
        ani_g.attributes.get_mut(&16).expect("ANI-G upper TX threshold").value = vec![0x81];
        let ani_id = if identity.alcl_hgu {
            ani_g.attributes.get_mut(&1).expect("ANI-G SR indication").value[0] = 1;
            0x8001
        } else {
            1
        };
        mib.insert(CLASS_ANI_G, ani_id, ani_g);

        for entity_id in 1..=ETHERNET_UNI_COUNT {
            mib.insert(
                CLASS_UNI_G,
                entity_id,
                entity_from_definition(CLASS_UNI_G, None).expect("UNI-G schema is registered"),
            );
        }

        mib.insert(
            CLASS_OMCI,
            0,
            omci_capability_entity(!identity.disable_enhanced_security),
        );

        for definition in schema::MANAGED_ENTITIES {
            mib.known_classes.insert(definition.class_id);
            if definition.origin == ManagedEntityOrigin::Olt {
                mib.dynamic_classes.insert(definition.class_id);
            }
        }

        // The MIB Reset template preserves initial attributes of autonomous entities.
        mib.autonomous_defaults = mib.entities.clone();
        mib
    }

    fn insert(&mut self, class_id: u16, entity_id: u16, entity: ManagedEntity) {
        self.known_classes.insert(class_id);
        self.entities.insert((class_id, entity_id), entity);
    }

    pub fn dispatch(&mut self, request: &Request<'_>) -> Response {
        if request.class_id == CLASS_ENHANCED_SECURITY_CONTROL && !self.enhanced_security {
            /* The disabled class is absent from the MIB and the OMCI class table, so it is an unknown ME. */
            return Response::new(request, RESULT_UNKNOWN_ME);
        }
        let Some(definition) = schema::managed_entity(request.class_id) else {
            return Response::new(request, RESULT_UNKNOWN_ME);
        };
        debug_assert!(!definition.name.is_empty());
        if !definition.supports_action(request.action) {
            return Response::new(request, RESULT_COMMAND_NOT_SUPPORTED);
        }

        match request.action {
            ACTION_CREATE => self.handle_create(request),
            ACTION_DELETE => self.handle_delete(request),
            ACTION_GET | ACTION_GET_CURRENT_DATA => self.handle_get(request),
            ACTION_GET_ALL_ALARMS => self.handle_get_all_alarms(request),
            ACTION_GET_ALL_ALARMS_NEXT => self.handle_get_all_alarms_next(request),
            ACTION_GET_NEXT => self.handle_get_next(request),
            ACTION_SET => self.handle_set(request),
            ACTION_SET_TABLE => self.handle_set_table(request),
            ACTION_MIB_UPLOAD => self.handle_mib_upload(request),
            ACTION_MIB_UPLOAD_NEXT => self.handle_mib_upload_next(request),
            ACTION_MIB_RESET => self.handle_mib_reset(request),
            ACTION_TEST => self.handle_test(request),
            ACTION_SYNCHRONIZE_TIME => self.handle_synchronize_time(request),
            ACTION_REBOOT => self.handle_reboot(request),
            _ => Response::new(request, RESULT_COMMAND_NOT_SUPPORTED),
        }
    }

    fn entity_error(&self, request: &Request<'_>) -> Response {
        let result = if self.known_classes.contains(&request.class_id) {
            RESULT_UNKNOWN_INSTANCE
        } else {
            RESULT_UNKNOWN_ME
        };
        Response::new(request, result)
    }

    fn handle_create(&mut self, request: &Request<'_>) -> Response {
        if !self.dynamic_classes.contains(&request.class_id) {
            return if self.known_classes.contains(&request.class_id) {
                Response::new(request, RESULT_COMMAND_NOT_SUPPORTED)
            } else {
                Response::new(request, RESULT_UNKNOWN_ME)
            };
        }
        let Some(entity) = Self::dynamic_entity(request.class_id, request.payload) else {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        };
        if let Some(existing) = self.entities.get(&(request.class_id, request.entity_id)) {
            /* Repeated Create requests recover a lost response; identical content reuses the instance and MIB Data Sync value. */
            let result = if existing == &entity {
                RESULT_SUCCESS
            } else {
                RESULT_INSTANCE_EXISTS
            };
            return Response::new(request, result);
        }
        self.insert(request.class_id, request.entity_id, entity);
        if request.class_id == CLASS_MAC_BRIDGE_PORT_CONFIG_DATA {
            /* Creating Class 47 also creates the same Class 79 entity used by the following filter policy Set. */
            self.insert(
                CLASS_MAC_BRIDGE_PORT_FILTER_PREASSIGN_DATA,
                request.entity_id,
                mac_bridge_port_filter_preassign_entity(),
            );
        }
        self.olt_created
            .insert((request.class_id, request.entity_id));
        self.increment_mib_sync();
        Response::new(request, RESULT_SUCCESS)
    }

    fn handle_delete(&mut self, request: &Request<'_>) -> Response {
        let key = (request.class_id, request.entity_id);
        if !self.entities.contains_key(&key) {
            return self.entity_error(request);
        }
        if !self.olt_created.remove(&key) {
            return Response::new(request, RESULT_COMMAND_NOT_SUPPORTED);
        }
        self.entities.remove(&key);
        if request.class_id == CLASS_MAC_BRIDGE_PORT_CONFIG_DATA {
            self.entities.remove(&(
                CLASS_MAC_BRIDGE_PORT_FILTER_PREASSIGN_DATA,
                request.entity_id,
            ));
        }
        self.increment_mib_sync();
        Response::new(request, RESULT_SUCCESS)
    }

    fn dynamic_entity(class_id: u16, payload: &[u8]) -> Option<ManagedEntity> {
        let definition = schema::managed_entity(class_id)?;
        (definition.origin == ManagedEntityOrigin::Olt)
            .then(|| entity_from_definition(class_id, Some(payload)))?
    }

    fn handle_get_next(&self, request: &Request<'_>) -> Response {
        let Some(snapshot) = self.table_snapshot.as_ref() else {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        };
        if snapshot.class_id != request.class_id
            || snapshot.entity_id != request.entity_id
            || snapshot.attribute_mask != request.attribute_mask
        {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }

        if request.content.len() < 2 {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }
        let sequence = u16::from_be_bytes([request.content[0], request.content[1]]) as usize;
        let capacity = request.get_next_value_capacity();
        let start = sequence * capacity;
        if start >= snapshot.bytes.len() && !snapshot.bytes.is_empty() {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }
        let end = (start + capacity).min(snapshot.bytes.len());
        Response::get_next_success(
            request,
            snapshot.attribute_mask,
            &snapshot.bytes[start..end],
        )
        .expect("table chunk is bounded by baseline capacity")
    }

    fn handle_mib_upload(&mut self, request: &Request<'_>) -> Response {
        if request.class_id != CLASS_ONU_DATA || request.entity_id != 0 {
            return self.entity_error(request);
        }
        self.rebuild_upload_snapshot();
        Response::mib_upload(request, self.upload_snapshot.len() as u16)
    }

    fn handle_get_all_alarms(&self, request: &Request<'_>) -> Response {
        Response::get_all_alarms(request, 0)
    }

    fn handle_get_all_alarms_next(&self, request: &Request<'_>) -> Response {
        Response::get_all_alarms_next_empty(request)
    }

    fn handle_mib_upload_next(&self, request: &Request<'_>) -> Response {
        if request.class_id != CLASS_ONU_DATA || request.entity_id != 0 {
            return self.entity_error(request);
        }
        let sequence = request.attribute_mask as usize;
        let Some(record) = self.upload_snapshot.get(sequence) else {
            return Response::mib_upload_next(request, 0, 0, 0, &[])
                .expect("empty upload record always fits");
        };
        Response::mib_upload_next(
            request,
            record.class_id,
            record.entity_id,
            record.attribute_mask,
            &record.values,
        )
        .expect("upload records are split to baseline capacity")
    }

    fn rebuild_upload_snapshot(&mut self) {
        let mut records = Vec::new();
        for (&(class_id, entity_id), entity) in &self.entities {
            // CTC requires LOID authentication attributes to be read with GET, not MIB Upload.
            if class_id == CLASS_CTC_LOID_AUTH {
                continue;
            }
            let mut mask = 0u16;
            let mut values = Vec::new();
            for (&index, attribute) in &entity.attributes {
                // MIB Upload carries persistent scalar state; PM counters and tables use GET.
                if !attribute.upload || attribute.table_row_len.is_some() {
                    continue;
                }
                let bit = attribute_bit(index).expect("stored attribute index is valid");
                if !values.is_empty() && values.len() + attribute.value.len() > 26 {
                    records.push(UploadRecord {
                        class_id,
                        entity_id,
                        attribute_mask: mask,
                        values,
                    });
                    mask = 0;
                    values = Vec::new();
                }
                if attribute.value.len() <= 26 {
                    mask |= bit;
                    values.extend_from_slice(&attribute.value);
                }
            }
            if mask != 0 {
                records.push(UploadRecord {
                    class_id,
                    entity_id,
                    attribute_mask: mask,
                    values,
                });
            }
        }
        self.upload_snapshot = records;
    }

    fn handle_get(&mut self, request: &Request<'_>) -> Response {
        let Some(entity) = self.entities.get(&(request.class_id, request.entity_id)) else {
            return self.entity_error(request);
        };
        if request.attribute_mask == 0 {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }

        let mut returned_mask = 0u16;
        let mut values = Vec::new();
        let mut table = None;
        for index in 1..=16 {
            let bit = attribute_bit(index).expect("1..=16 always has an attribute bit");
            if request.attribute_mask & bit == 0 {
                continue;
            }
            let Some(attribute) = entity.attributes.get(&index) else {
                return Response::new(request, RESULT_ATTRIBUTE_FAILED);
            };
            if attribute.table_row_len.is_some() {
                if table.is_some() || values.len() + 4 > request.get_value_capacity() {
                    return Response::new(request, RESULT_PARAMETER_ERROR);
                }
                let bytes = attribute
                    .table_rows
                    .values()
                    .flat_map(|row| row.iter().copied())
                    .collect::<Vec<_>>();
                values.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                table = Some(TableSnapshot {
                    class_id: request.class_id,
                    entity_id: request.entity_id,
                    attribute_mask: bit,
                    bytes,
                });
                returned_mask |= bit;
                continue;
            }
            if values.len() + attribute.value.len() > request.get_value_capacity() {
                return Response::new(request, RESULT_PARAMETER_ERROR);
            }
            returned_mask |= bit;
            values.extend_from_slice(&attribute.value);
        }

        self.table_snapshot = table;
        Response::get_success(request, returned_mask, &values)
            .expect("capacity was checked before response construction")
    }

    fn handle_set(&mut self, request: &Request<'_>) -> Response {
        let class_known = self.known_classes.contains(&request.class_id);
        let Some(entity) = self
            .entities
            .get_mut(&(request.class_id, request.entity_id))
        else {
            return Response::new(
                request,
                if class_known {
                    RESULT_UNKNOWN_INSTANCE
                } else {
                    RESULT_UNKNOWN_ME
                },
            );
        };
        if request.attribute_mask == 0 {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }

        // Validate every attribute and length before applying the Set atomically.
        let mut cursor = 0usize;
        let mut updates = Vec::<(u8, Vec<u8>, bool)>::new();
        for index in 1..=16 {
            let bit = attribute_bit(index).expect("1..=16 always has an attribute bit");
            if request.attribute_mask & bit == 0 {
                continue;
            }
            let Some(attribute) = entity.attributes.get(&index) else {
                return Response::new(request, RESULT_ATTRIBUTE_FAILED);
            };
            if !attribute.writable {
                return Response::new(request, RESULT_ATTRIBUTE_FAILED);
            }
            let length = attribute.table_row_len.unwrap_or(attribute.value.len());
            let end = cursor + length;
            if end > request.content.len() {
                return Response::new(request, RESULT_PARAMETER_ERROR);
            }
            updates.push((
                index,
                request.content[cursor..end].to_vec(),
                attribute.table_row_len.is_some(),
            ));
            cursor = end;
        }

        if request.class_id == CLASS_ENHANCED_SECURITY_CONTROL && request.entity_id == 0 {
            if self.apply_enhanced_security_updates(&updates).is_err() {
                return Response::new(request, RESULT_ATTRIBUTE_FAILED);
            }
            self.increment_mib_sync();
            return Response::set_success(request);
        }

        for (index, value, is_table) in updates {
            let attribute = entity
                .attributes
                .get_mut(&index)
                .expect("attribute was validated above");
            if is_table {
                let key = value[..8].to_vec();
                if value[8..].iter().all(|byte| *byte == 0xff) {
                    attribute.table_rows.remove(&key);
                } else {
                    attribute.table_rows.insert(key, value);
                }
            } else {
                attribute.value = value;
            }
        }
        self.increment_mib_sync();
        Response::set_success(request)
    }

    fn apply_enhanced_security_updates(
        &mut self,
        updates: &[(u8, Vec<u8>, bool)],
    ) -> Result<(), ()> {
        let mut run_step1 = false;
        let mut run_step2 = false;
        let entity = self
            .entities
            .get_mut(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .ok_or(())?;

        for (index, value, is_table) in updates {
            match (*index, *is_table) {
                (2 | 7, true) => {
                    /*
                     * Class 332 challenge rows use the first byte as their key, and
                     * row zero clears the table. Rewriting a key replaces its row.
                     */
                    let attribute = entity.attributes.get_mut(index).ok_or(())?;
                    if value[0] == 0 {
                        attribute.table_rows.clear();
                    } else {
                        attribute.table_rows.insert(vec![value[0]], value.clone());
                    }
                    let status_index = if *index == 2 { 3 } else { 8 };
                    entity.attributes.get_mut(&status_index).ok_or(())?.value[0] = 0;
                }
                (1, false) => {
                    entity.attributes.get_mut(index).ok_or(())?.value = value.clone();
                    entity.attributes.get_mut(&3).ok_or(())?.value[0] = 0;
                }
                (11, true) => {
                    /*
                     * Broadcast key rows are keyed by the row identifier (key index
                     * and fragment number). Row control bits 2..1 select set row,
                     * clear row, or clear table.
                     */
                    let attribute = entity.attributes.get_mut(index).ok_or(())?;
                    match value[0] & 0x03 {
                        0 => {
                            attribute.table_rows.insert(vec![value[1]], value.clone());
                        }
                        1 => {
                            attribute.table_rows.remove(&[value[1]][..]);
                        }
                        2 => attribute.table_rows.clear(),
                        _ => return Err(()),
                    }
                }
                (3 | 8, false) if value[0] <= 1 => {
                    let attribute = entity.attributes.get_mut(index).ok_or(())?;
                    attribute.value[0] = value[0];
                    run_step1 |= *index == 3 && value[0] == 1;
                    run_step2 |= *index == 8 && value[0] == 1;
                }
                _ => return Err(()),
            }
        }

        if run_step1 {
            self.enhanced_security_step1()?;
        }
        if run_step2 {
            self.enhanced_security_step2()?;
        }
        Ok(())
    }

    fn olt_vendor_id(&self) -> String {
        self.entities
            .get(&(CLASS_OLT_G, 0))
            .and_then(|entity| entity.attributes.get(&1))
            .map(|attribute| omci_text(&attribute.value))
            .unwrap_or_default()
    }

    fn enhanced_security_raw_rows(&self, attribute_index: u8) -> Result<Vec<Vec<u8>>, ()> {
        let attribute = self
            .entities
            .get(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .and_then(|entity| entity.attributes.get(&attribute_index))
            .ok_or(())?;
        if attribute.table_rows.is_empty() {
            return Err(());
        }
        Ok(attribute.table_rows.values().cloned().collect())
    }

    fn enhanced_security_step1(&mut self) -> Result<(), ()> {
        let Ok(olt_rows) = self.enhanced_security_raw_rows(2) else {
            self.set_enhanced_authentication_state(5);
            return Ok(());
        };
        if olt_rows.iter().any(|row| row.len() != 17) {
            self.set_enhanced_authentication_state(5);
            return Ok(());
        }

        let attr1 = self
            .entities
            .get(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .and_then(|entity| entity.attributes.get(&1))
            .map(|attribute| attribute.value.clone())
            .unwrap_or_default();
        let olt_vendor = self.olt_vendor_id();
        let (mode, crypto) = security::select_crypto_and_mode(&attr1, &olt_vendor);

        let mut onu_challenges = Vec::with_capacity(olt_rows.len());
        for row in &olt_rows {
            let olt_challenge: [u8; 16] = row[1..17].try_into().map_err(|_| ())?;
            let mut random = [0u8; 16];
            security::fill_random(&mut random).map_err(|_| ())?;
            onu_challenges.push(security::onu_random_challenge(&olt_challenge, &random));
        }

        let olt_slices: Vec<&[u8]> = olt_rows
            .iter()
            .map(|row| match mode {
                ChallengeRowMode::Itu16 => &row[1..17],
                ChallengeRowMode::Zte17 => &row[0..17],
            })
            .collect();
        let psk = security::psk_from_serial(&self.onu_serial);
        let authentication_result = security::authentication_result(
            &psk,
            crypto,
            &olt_slices,
            &onu_challenges,
            &[0; 8],
            true,
        )
        .ok_or(())?;

        let entity = self
            .entities
            .get_mut(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .ok_or(())?;
        let onu_table = entity.attributes.get_mut(&5).ok_or(())?;
        onu_table.table_rows.clear();
        for (index, challenge) in onu_challenges.iter().enumerate() {
            onu_table
                .table_rows
                .insert(vec![(index + 1) as u8], challenge.to_vec());
        }
        let result_table = entity.attributes.get_mut(&6).ok_or(())?;
        result_table.table_rows.clear();
        for (index, chunk) in authentication_result.chunks_exact(16).enumerate() {
            result_table
                .table_rows
                .insert(vec![(index + 1) as u8], chunk.to_vec());
        }
        if let Some(olt_result_table) = entity.attributes.get_mut(&7) {
            olt_result_table.table_rows.clear();
        }
        if let Some(selected_crypto) = entity.attributes.get_mut(&4) {
            selected_crypto.value = vec![crypto as u8];
        }
        if let Some(state) = entity.attributes.get_mut(&9) {
            state.value = vec![2];
        }

        self.esc_active_mode = mode;
        self.esc_active_crypto = crypto;

        self.queue_table_avc(5, onu_challenges.len() * 16);
        self.queue_table_avc(6, authentication_result.len());
        self.queue_avc(9, vec![2]);
        println!(
            "OMCI ME 332 Step 1 ready: rows={} crypto={:?} mode={:?} olt={}",
            onu_challenges.len(),
            crypto,
            mode,
            if olt_vendor.is_empty() {
                "unknown"
            } else {
                &olt_vendor
            }
        );
        Ok(())
    }

    fn enhanced_security_step2(&mut self) -> Result<(), ()> {
        let Ok(olt_rows) = self.enhanced_security_raw_rows(2) else {
            self.set_enhanced_authentication_state(4);
            return Ok(());
        };
        let Ok(onu_rows) = self.enhanced_security_raw_rows(5) else {
            self.set_enhanced_authentication_state(4);
            return Ok(());
        };
        let Ok(olt_res_rows) = self.enhanced_security_raw_rows(7) else {
            self.set_enhanced_authentication_state(4);
            return Ok(());
        };

        if olt_rows.iter().any(|row| row.len() != 17) {
            self.set_enhanced_authentication_state(4);
            return Ok(());
        }
        let mut onu_challenges = Vec::with_capacity(onu_rows.len());
        for row in &onu_rows {
            let Ok(bytes) = <[u8; 16]>::try_from(row.as_slice()) else {
                self.set_enhanced_authentication_state(4);
                return Ok(());
            };
            onu_challenges.push(bytes);
        }
        for (index, row) in olt_res_rows.iter().enumerate() {
            if row.len() != 17 || row[0] != (index + 1) as u8 {
                self.set_enhanced_authentication_state(4);
                return Ok(());
            }
        }

        let mut rx_mac = Vec::with_capacity(32);
        let mut candidates = Vec::<(ChallengeRowMode, EnhancedCrypto, usize)>::new();
        if olt_res_rows.len() >= 2 {
            rx_mac.extend_from_slice(&olt_res_rows[0][1..17]);
            rx_mac.extend_from_slice(&olt_res_rows[1][1..17]);
            candidates.push((ChallengeRowMode::Itu16, EnhancedCrypto::HmacSha256, 32));
            candidates.push((ChallengeRowMode::Zte17, EnhancedCrypto::HmacSha256, 32));
        } else {
            rx_mac.extend_from_slice(&olt_res_rows[0][1..17]);
            let pri_cmac = if self.esc_active_mode == ChallengeRowMode::Zte17 {
                ChallengeRowMode::Zte17
            } else {
                ChallengeRowMode::Itu16
            };
            let alt_cmac = if pri_cmac == ChallengeRowMode::Zte17 {
                ChallengeRowMode::Itu16
            } else {
                ChallengeRowMode::Zte17
            };
            if self.esc_active_crypto == EnhancedCrypto::HmacSha256 {
                candidates.push((ChallengeRowMode::Itu16, EnhancedCrypto::HmacSha256, 16));
                candidates.push((pri_cmac, EnhancedCrypto::AesCmac128, 16));
                candidates.push((alt_cmac, EnhancedCrypto::AesCmac128, 16));
            } else {
                candidates.push((pri_cmac, EnhancedCrypto::AesCmac128, 16));
                candidates.push((alt_cmac, EnhancedCrypto::AesCmac128, 16));
                candidates.push((ChallengeRowMode::Itu16, EnhancedCrypto::HmacSha256, 16));
            }
        }

        let psks = [
            ("sn||sn", security::psk_from_serial(&self.onu_serial)),
            ("zero", [0u8; 16]),
            ("legacy", security::LEGACY_FIXED_PSK),
        ];

        let mut matched = None;
        'search: for (psk_label, psk) in psks {
            for &(mode, crypto, cmp_len) in &candidates {
                let olt_slices: Vec<&[u8]> = olt_rows
                    .iter()
                    .map(|row| match mode {
                        ChallengeRowMode::Itu16 => &row[1..17],
                        ChallengeRowMode::Zte17 => &row[0..17],
                    })
                    .collect();
                if let Some(expected) = security::authentication_result(
                    &psk,
                    crypto,
                    &olt_slices,
                    &onu_challenges,
                    &self.onu_serial,
                    false,
                ) {
                    if expected.len() >= cmp_len && rx_mac[..cmp_len] == expected[..cmp_len] {
                        matched = Some((psk_label, psk, mode, crypto));
                        break 'search;
                    }
                }
            }
        }

        let Some((psk_label, matched_psk, matched_mode, matched_crypto)) = matched else {
            println!("OMCI ME 332 Step 2 mutual authentication mismatch (state=4)");
            self.set_enhanced_authentication_state(4);
            return Ok(());
        };

        let olt_slices: Vec<&[u8]> = olt_rows
            .iter()
            .map(|row| match matched_mode {
                ChallengeRowMode::Itu16 => &row[1..17],
                ChallengeRowMode::Zte17 => &row[0..17],
            })
            .collect();
        let name = security::master_session_key_name(
            &matched_psk,
            matched_crypto,
            &olt_slices,
            &onu_challenges,
        )
        .ok_or(())?;
        let msk = security::master_session_key(
            &matched_psk,
            matched_crypto,
            &olt_slices,
            &onu_challenges,
        )
        .ok_or(())?;

        let entity = self
            .entities
            .get_mut(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .ok_or(())?;
        if let Some(selected_crypto) = entity.attributes.get_mut(&4) {
            selected_crypto.value = vec![matched_crypto as u8];
        }
        entity.attributes.get_mut(&10).ok_or(())?.value = name.to_vec();
        self.esc_active_mode = matched_mode;
        self.esc_active_crypto = matched_crypto;
        println!(
            "OMCI ME 332 Step 2 verified: crypto={:?} mode={:?} psk={}",
            matched_crypto, matched_mode, psk_label
        );
        /* Attr 10 (MSK name) and Attr 9 (state 3) AVCs are published after kernel OIK install. */
        self.pending_master_session_key = Some(msk);
        Ok(())
    }

    fn queue_table_avc(&mut self, attribute_index: u8, byte_length: usize) {
        self.queue_avc(attribute_index, (byte_length as u32).to_be_bytes().to_vec());
    }

    fn queue_avc(&mut self, attribute_index: u8, value: Vec<u8>) {
        self.attribute_value_changes.push(AttributeValueChange {
            class_id: CLASS_ENHANCED_SECURITY_CONTROL,
            entity_id: 0,
            attribute_mask: attribute_bit(attribute_index)
                .expect("Class 332 attribute index is valid"),
            value,
        });
    }

    fn set_enhanced_authentication_state(&mut self, state: u8) {
        if let Some(attribute) = self
            .entities
            .get_mut(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
            .and_then(|entity| entity.attributes.get_mut(&9))
        {
            attribute.value[0] = state;
        }
        self.queue_avc(9, vec![state]);
    }

    pub fn take_pending_master_session_key(&mut self) -> Option<[u8; 16]> {
        self.pending_master_session_key.take()
    }

    pub fn take_pending_olt_reboot(&mut self) -> bool {
        std::mem::take(&mut self.pending_olt_reboot)
    }

    pub fn set_onu_serial(&mut self, serial: [u8; 8]) {
        self.onu_serial = serial;
        /* ONU-G attribute 3 and Class 332 use the same active PLOAM serial number. */
        for entities in [&mut self.entities, &mut self.autonomous_defaults] {
            if let Some(attribute) = entities
                .get_mut(&(CLASS_ONU_G, 0))
                .and_then(|entity| entity.attributes.get_mut(&3))
            {
                attribute.value = serial.to_vec();
            }
        }
    }

    pub fn complete_master_session_key_install(&mut self, installed: bool) {
        if installed {
            if let Some(msk_name) = self
                .entities
                .get(&(CLASS_ENHANCED_SECURITY_CONTROL, 0))
                .and_then(|entity| entity.attributes.get(&10))
                .map(|attribute| attribute.value.clone())
            {
                self.queue_avc(10, msk_name);
            }
            self.set_enhanced_authentication_state(3);
        } else {
            self.set_enhanced_authentication_state(4);
        }
    }

    pub fn take_attribute_value_changes(&mut self) -> Vec<AttributeValueChange> {
        std::mem::take(&mut self.attribute_value_changes)
    }

    pub fn take_test_results(&mut self) -> Vec<TestResultNotification> {
        std::mem::take(&mut self.test_results)
    }

    fn handle_test(&mut self, request: &Request<'_>) -> Response {
        let test_type = request.payload.first().copied().unwrap_or(0x07);
        match request.class_id {
            CLASS_ANI_G => {
                let entity = self
                    .entities
                    .get(&(CLASS_ANI_G, request.entity_id))
                    .or_else(|| {
                        self.entities
                            .iter()
                            .find_map(|(&(class_id, _), e)| (class_id == CLASS_ANI_G).then_some(e))
                    });
                let Some(anig) = entity else {
                    return self.entity_error(request);
                };
                if test_type == 0x07 {
                    let rx_dbm_002 = anig
                        .attributes
                        .get(&10)
                        .and_then(|attr| be_u16(&attr.value))
                        .map(|v| v as i16)
                        .unwrap_or(-9000);
                    let tx_dbm_002 = anig
                        .attributes
                        .get(&14)
                        .and_then(|attr| be_u16(&attr.value))
                        .map(|v| v as i16)
                        .unwrap_or(1250);
                    /* Convert dBm (0.002 dB) to dBuW (+30 dB = +15000 steps) per ITU-T G.988 §9.2.1. */
                    let rx_dbu_002 = rx_dbm_002.saturating_add(15000) as u16;
                    let tx_dbu_002 = tx_dbm_002.saturating_add(15000) as u16;
                    let vcc_20mv: u16 = 165; // 3.30 V
                    let bias_2ua: u16 = 7500; // 15.0 mA
                    let temp_256: u16 = 11520; // 45.0 degC

                    let mut body = Vec::with_capacity(15);
                    body.push(0x01);
                    body.extend_from_slice(&vcc_20mv.to_be_bytes());
                    body.push(0x03);
                    body.extend_from_slice(&rx_dbu_002.to_be_bytes());
                    body.push(0x05);
                    body.extend_from_slice(&tx_dbu_002.to_be_bytes());
                    body.push(0x09);
                    body.extend_from_slice(&bias_2ua.to_be_bytes());
                    body.push(0x0c);
                    body.extend_from_slice(&temp_256.to_be_bytes());

                    self.test_results.push(TestResultNotification {
                        encoding: request.encoding,
                        tci: request.tci,
                        class_id: request.class_id,
                        entity_id: request.entity_id,
                        body,
                    });
                }
                Response::new(request, RESULT_SUCCESS)
            }
            CLASS_ONU_G => {
                if !self.entities.contains_key(&(CLASS_ONU_G, request.entity_id)) {
                    return self.entity_error(request);
                }
                if test_type == 0x07 {
                    self.test_results.push(TestResultNotification {
                        encoding: request.encoding,
                        tci: request.tci,
                        class_id: request.class_id,
                        entity_id: request.entity_id,
                        body: vec![0x55],
                    });
                }
                Response::new(request, RESULT_SUCCESS)
            }
            _ => Response::new(request, RESULT_COMMAND_NOT_SUPPORTED),
        }
    }

    fn handle_set_table(&mut self, request: &Request<'_>) -> Response {
        let class_known = self.known_classes.contains(&request.class_id);
        let Some(entity) = self
            .entities
            .get_mut(&(request.class_id, request.entity_id))
        else {
            return Response::new(
                request,
                if class_known {
                    RESULT_UNKNOWN_INSTANCE
                } else {
                    RESULT_UNKNOWN_ME
                },
            );
        };
        if request.attribute_mask.count_ones() != 1 {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }

        let index = request.attribute_mask.leading_zeros() as u8 + 1;
        let Some(attribute) = entity.attributes.get_mut(&index) else {
            return Response::new(request, RESULT_ATTRIBUTE_FAILED);
        };
        let Some(row_len) = attribute.table_row_len else {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        };
        if !attribute.writable
            || row_len < 8
            || request.content.is_empty()
            || request.content.len() % row_len != 0
        {
            return Response::new(request, RESULT_PARAMETER_ERROR);
        }

        // Set-table applies rows in wire order using each table's add/delete control field.
        for row in request.content.chunks_exact(row_len) {
            let key = row[..8].to_vec();
            if row[8..].iter().all(|byte| *byte == 0xff) {
                attribute.table_rows.remove(&key);
            } else {
                attribute.table_rows.insert(key, row.to_vec());
            }
        }
        self.increment_mib_sync();
        Response::set_success(request)
    }

    fn handle_mib_reset(&mut self, request: &Request<'_>) -> Response {
        if request.class_id != CLASS_ONU_DATA || request.entity_id != 0 {
            return self.entity_error(request);
        }
        let loid_authentication = self.entities.get(&(CLASS_CTC_LOID_AUTH, 0)).cloned();
        self.entities = self.autonomous_defaults.clone();
        // The CTC LOID Authentication ME survives MIB Reset with every attribute unchanged.
        if let Some(entity) = loid_authentication {
            self.entities.insert((CLASS_CTC_LOID_AUTH, 0), entity);
        }
        self.olt_created.clear();
        self.table_snapshot = None;
        self.upload_snapshot.clear();
        self.pending_master_session_key = None;
        self.pending_olt_reboot = false;
        self.attribute_value_changes.clear();
        self.test_results.clear();
        self.esc_active_mode = ChallengeRowMode::Itu16;
        self.esc_active_crypto = EnhancedCrypto::AesCmac128;
        Response::new(request, 0)
    }

    fn handle_synchronize_time(&self, request: &Request<'_>) -> Response {
        if request.class_id != CLASS_ONU_G || request.entity_id != 0 {
            return self.entity_error(request);
        }
        Response::synchronize_time_success(request)
    }

    fn handle_reboot(&mut self, request: &Request<'_>) -> Response {
        if request.class_id != CLASS_ONU_G || request.entity_id != 0 {
            return self.entity_error(request);
        }
        self.pending_olt_reboot = true;
        Response::new(request, RESULT_SUCCESS)
    }

    fn increment_mib_sync(&mut self) {
        if let Some(sync) = self
            .entities
            .get_mut(&(CLASS_ONU_DATA, 0))
            .and_then(|entity| entity.attributes.get_mut(&1))
        {
            // G.988 MIB Data Sync cycles through 1..255; zero represents reset state.
            sync.value[0] = if sync.value[0] == 255 {
                1
            } else {
                sync.value[0] + 1
            };
        }
    }

    pub fn provisioning_snapshot(&self) -> ProvisioningSnapshot {
        let mut snapshot = ProvisioningSnapshot::default();
        let mut tcont_alloc = BTreeMap::<u16, u16>::new();
        let mut gem_id_by_entity = BTreeMap::<u16, u16>::new();
        let mut unicast_by_entity = BTreeMap::<u16, DataPathCandidate>::new();
        let mut multicast_by_iwtp = BTreeMap::<u16, DataPathCandidate>::new();
        let mut mapper_paths = BTreeMap::<(u16, u16), DataPathCandidate>::new();
        let mut bridge_paths = BTreeMap::<u16, Vec<DataPathCandidate>>::new();

        if let Some(olt) = self.entities.get(&(CLASS_OLT_G, 0)) {
            snapshot.olt_vendor_id = olt
                .attributes
                .get(&1)
                .map(|attribute| omci_text(&attribute.value))
                .unwrap_or_default();
            snapshot.olt_equipment_id = olt
                .attributes
                .get(&2)
                .map(|attribute| omci_text(&attribute.value))
                .unwrap_or_default();
            snapshot.olt_version = olt
                .attributes
                .get(&3)
                .map(|attribute| omci_text(&attribute.value))
                .unwrap_or_default();
        }

        if let Some(security) = self.entities.get(&(CLASS_ENHANCED_SECURITY_CONTROL, 0)) {
            snapshot.enhanced_security = true;
            /* Row identifier bits 7..6 carry the key index; bits 3..0 the fragment number. */
            snapshot.broadcast_key_indexes = security
                .attributes
                .get(&11)
                .map(|table| table.table_rows.keys().map(|row| row[0] >> 6).collect())
                .unwrap_or_default();
        }

        for (&(class_id, entity_id), entity) in &self.entities {
            if class_id != CLASS_TCONT {
                continue;
            }
            let Some(alloc) = entity
                .attributes
                .get(&1)
                .and_then(|attr| be_u16(&attr.value))
            else {
                continue;
            };
            if alloc != 0xffff {
                tcont_alloc.insert(entity_id, alloc);
            }
        }
        snapshot.configured_tconts = tcont_alloc.len();

        /* The GEM CTP entity ID is the pointer stored by 802.1p mapper and GEM IWTP entities. */
        for (&(class_id, entity_id), entity) in &self.entities {
            if class_id != CLASS_GEM_PORT_NETWORK_CTP {
                continue;
            }
            let gem_id = entity
                .attributes
                .get(&1)
                .and_then(|attr| be_u16(&attr.value));
            let tcont = entity
                .attributes
                .get(&2)
                .and_then(|attr| be_u16(&attr.value));
            let direction = entity
                .attributes
                .get(&3)
                .and_then(|attr| attr.value.first())
                .copied();
            if let Some(gem_id) = gem_id {
                gem_id_by_entity.insert(entity_id, gem_id);
            }
            if let (Some(gem_id), Some(tcont), Some(3)) = (gem_id, tcont, direction) {
                if let Some(&alloc_id) = tcont_alloc.get(&tcont) {
                    unicast_by_entity.insert(
                        entity_id,
                        DataPathCandidate {
                            alloc_id,
                            gem_id,
                            vlan_id: DATA_PATH_VLAN_ANY,
                            pbit_mask: 0,
                            multicast: false,
                        },
                    );
                }
            }
        }

        /*
         * Class 281 attribute 1 points to a GEM Port Network CTP. That GEM uses
         * multicast type and the downstream channel, deriving membership directly
         * from the CTP.
         */
        for (&(class_id, iwtp_id), iwtp) in &self.entities {
            if class_id != CLASS_MULTICAST_GEM_INTERWORKING_TP {
                continue;
            }
            let Some(ctp_entity) = iwtp.attributes.get(&1).and_then(|attr| be_u16(&attr.value))
            else {
                continue;
            };
            let Some(&gem_id) = gem_id_by_entity.get(&ctp_entity) else {
                continue;
            };
            multicast_by_iwtp.insert(
                iwtp_id,
                DataPathCandidate {
                    alloc_id: u16::MAX,
                    gem_id,
                    vlan_id: DATA_PATH_VLAN_ANY,
                    pbit_mask: u8::MAX,
                    multicast: true,
                },
            );
        }

        /*
         * 802.1p mapper attributes 2..9 point to GEM IWTPs for P-bits 0..7.
         * A direct GEM CTP entity ID is also a valid mapping form.
         */
        for (&(class_id, mapper_id), mapper) in &self.entities {
            if class_id != CLASS_IEEE_8021P_MAPPER {
                continue;
            }
            for pbit in 0..8u8 {
                let Some(pointer) = mapper
                    .attributes
                    .get(&(pbit + 2))
                    .and_then(|attr| be_u16(&attr.value))
                else {
                    continue;
                };
                if pointer == 0xffff {
                    continue;
                }
                let ctp_entity = self
                    .entities
                    .get(&(CLASS_GEM_INTERWORKING_TP, pointer))
                    .and_then(|entity| entity.attributes.get(&1))
                    .and_then(|attr| be_u16(&attr.value))
                    .unwrap_or(pointer);
                if let Some(path) = unicast_by_entity.get(&ctp_entity) {
                    let mapped = mapper_paths
                        .entry((mapper_id, path.gem_id))
                        .or_insert_with(|| path.clone());
                    mapped.pbit_mask |= 1 << pbit;
                }
            }
        }

        /*
         * MAC bridge TP type 3 resolves through an 802.1p mapper, type 5 through
         * GEM IWTP, and type 6 through Multicast GEM IWTP. Each path ends at a GEM CTP.
         */
        for (&(class_id, entity_id), bridge) in &self.entities {
            if class_id != CLASS_MAC_BRIDGE_PORT_CONFIG_DATA {
                continue;
            }
            let tp_type = bridge
                .attributes
                .get(&3)
                .and_then(|attr| attr.value.first())
                .copied();
            let pointer = bridge
                .attributes
                .get(&4)
                .and_then(|attr| be_u16(&attr.value));
            let Some(pointer) = pointer else {
                continue;
            };

            let paths = match tp_type {
                Some(3) => mapper_paths
                    .iter()
                    .filter(|((mapper_id, _), _)| *mapper_id == pointer)
                    .map(|(_, path)| path.clone())
                    .collect::<Vec<_>>(),
                Some(5) => self
                    .entities
                    .get(&(CLASS_GEM_INTERWORKING_TP, pointer))
                    .and_then(|entity| entity.attributes.get(&1))
                    .and_then(|attr| be_u16(&attr.value))
                    .and_then(|ctp_entity| unicast_by_entity.get(&ctp_entity))
                    .cloned()
                    .into_iter()
                    .collect::<Vec<_>>(),
                Some(6) => multicast_by_iwtp
                    .get(&pointer)
                    .cloned()
                    .into_iter()
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            };
            if !paths.is_empty() {
                bridge_paths.insert(entity_id, paths);
            }
        }

        /* A VLAN filter and the same-entity ANI bridge port select the GEM path together. */
        for (entity_id, paths) in bridge_paths {
            let Some(filter) = self.entities.get(&(CLASS_VLAN_TAGGING_FILTER, entity_id)) else {
                snapshot.data_paths.extend(paths);
                continue;
            };
            let operation = filter
                .attributes
                .get(&2)
                .and_then(|attr| attr.value.first())
                .copied()
                .unwrap_or(0);
            let count = filter
                .attributes
                .get(&3)
                .and_then(|attr| attr.value.first())
                .copied()
                .unwrap_or(0)
                .min(12) as usize;
            let Some(list) = filter.attributes.get(&1) else {
                snapshot.data_paths.extend(paths);
                continue;
            };
            let before = snapshot.data_paths.len();
            for entry in list.value.chunks_exact(2).take(count) {
                let tci = u16::from_be_bytes([entry[0], entry[1]]);
                match operation {
                    0x03 | 0x04 | 0x0f | 0x10 | 0x16 => {
                        let vlan_id = tci & 0x0fff;
                        if !(1..=4094).contains(&vlan_id) {
                            continue;
                        }
                        for path in &paths {
                            let mut path = path.clone();
                            path.vlan_id = vlan_id;
                            if path.pbit_mask == 0 {
                                path.pbit_mask = u8::MAX;
                            }
                            snapshot.data_paths.push(path);
                        }
                    }
                    0x07 | 0x08 | 0x11 | 0x12 => {
                        let pbit = ((tci >> 13) & 7) as u8;
                        for path in &paths {
                            if path.pbit_mask == 0 || path.pbit_mask & (1 << pbit) != 0 {
                                let mut path = path.clone();
                                path.pbit_mask = 1 << pbit;
                                snapshot.data_paths.push(path);
                            }
                        }
                    }
                    _ => {}
                }
            }
            if snapshot.data_paths.len() == before {
                snapshot.data_paths.extend(paths);
            }
        }

        if !snapshot.data_paths.iter().any(|path| !path.multicast) {
            snapshot.data_paths.extend(mapper_paths.into_values());
        }
        /*
         * Class 281 activates its downstream GEM at creation time. Existing bridge
         * paths preserve concrete VIDs; DATA_PATH_VLAN_ANY represents GEM-wide delivery.
         */
        for path in multicast_by_iwtp.into_values() {
            if !snapshot
                .data_paths
                .iter()
                .any(|current| current.multicast && current.gem_id == path.gem_id)
            {
                snapshot.data_paths.push(path);
            }
        }

        for (&(class_id, _), entity) in &self.entities {
            match class_id {
                CLASS_GEM_PORT_NETWORK_CTP => {
                    snapshot.gem_ports += 1;
                }
                CLASS_GEM_INTERWORKING_TP | CLASS_MULTICAST_GEM_INTERWORKING_TP => {
                    snapshot.gem_interworking_tps += 1;
                }
                CLASS_EXTENDED_VLAN_TAGGING => {
                    if let Some(table) = entity.attributes.get(&6) {
                        snapshot.vlan_rules += table.table_rows.len();
                        for row in table.table_rows.values() {
                            collect_extended_vlan_ids(row, &mut snapshot.vlan_ids);
                        }
                    }
                }
                CLASS_VLAN_TAGGING_FILTER => {
                    let count = entity
                        .attributes
                        .get(&3)
                        .and_then(|attr| attr.value.first())
                        .copied()
                        .unwrap_or(0)
                        .min(12) as usize;
                    snapshot.vlan_rules += count;
                }
                _ => {}
            }
        }
        snapshot.data_paths.sort_by_key(|path| {
            (
                path.multicast,
                path.vlan_id,
                path.alloc_id,
                path.gem_id,
                path.pbit_mask,
            )
        });
        snapshot.data_paths.dedup();
        /*
         * A VLAN Tagging Filter gains its role from the associated MAC bridge port.
         * The resolved GEM or Class 281 reference classifies unicast and multicast VLANs.
         */
        for path in &snapshot.data_paths {
            if !(1..=4094).contains(&path.vlan_id) {
                continue;
            }
            if path.multicast {
                snapshot.multicast_vlan_ids.insert(path.vlan_id);
            } else {
                snapshot.vlan_ids.insert(path.vlan_id);
            }
        }

        /*
         * Class 309 becomes active for a UNI through a Class 310 reference. ACL rows
         * describe downstream GEM, VLAN, and group ranges; upstream TCI and tag control
         * describe Report/Leave tagging on the unicast GEM.
         */
        for (&(class_id, _), subscriber) in &self.entities {
            if class_id != CLASS_MULTICAST_SUBSCRIBER_CONFIG {
                continue;
            }
            let Some(profile_id) = subscriber
                .attributes
                .get(&2)
                .and_then(|attr| be_u16(&attr.value))
            else {
                continue;
            };
            let Some(profile) = self
                .entities
                .get(&(CLASS_MULTICAST_OPERATIONS_PROFILE, profile_id))
            else {
                continue;
            };
            for index in [7u8, 8] {
                let Some(table) = profile.attributes.get(&index) else {
                    continue;
                };
                for row in table.table_rows.values() {
                    collect_multicast_acl_vlan_id(row, &mut snapshot.multicast_vlan_ids);
                }
            }
            let Some(tag_control) = profile
                .attributes
                .get(&5)
                .and_then(|attr| attr.value.first())
                .copied()
            else {
                continue;
            };
            if tag_control > 3 {
                continue;
            }
            snapshot.igmp_upstream_tag_controls.insert(tag_control);
            if tag_control == 0 {
                continue;
            }
            let Some(tci) = profile
                .attributes
                .get(&4)
                .and_then(|attr| be_u16(&attr.value))
            else {
                continue;
            };
            let vlan_id = tci & 0x0fff;
            if (1..=4094).contains(&vlan_id) {
                snapshot.igmp_upstream_vlan_ids.insert(vlan_id);
            }
        }
        snapshot
    }

    /// Export OMCI entities that determine GEM classification in MIB wire byte order.
    pub fn data_path_graph(&self) -> DataPathGraph {
        const GRAPH_CLASSES: [u16; 10] = [
            CLASS_MAC_BRIDGE_PORT_CONFIG_DATA,
            CLASS_VLAN_TAGGING_FILTER,
            CLASS_IEEE_8021P_MAPPER,
            CLASS_EXTENDED_VLAN_TAGGING,
            CLASS_GEM_INTERWORKING_TP,
            CLASS_MULTICAST_GEM_INTERWORKING_TP,
            CLASS_MULTICAST_OPERATIONS_PROFILE,
            CLASS_MULTICAST_SUBSCRIBER_CONFIG,
            CLASS_GEM_PORT_NETWORK_CTP,
            CLASS_TRAFFIC_DESCRIPTOR,
        ];

        let mut graph = DataPathGraph {
            candidates: self.provisioning_snapshot().data_paths,
            entities: Vec::new(),
        };
        for (&(class_id, entity_id), entity) in &self.entities {
            if !GRAPH_CLASSES.contains(&class_id) {
                continue;
            }
            let mut attributes = Vec::with_capacity(entity.attributes.len());
            for (&index, attribute) in &entity.attributes {
                let table_rows = attribute
                    .table_rows
                    .iter()
                    .map(|(key, value)| DataPathTableRow {
                        key: key.clone(),
                        value: value.clone(),
                    })
                    .collect();
                attributes.push(DataPathAttribute {
                    index,
                    value: attribute.value.clone(),
                    table_rows,
                });
            }
            graph.entities.push(DataPathEntity {
                class_id,
                entity_id,
                attributes,
            });
        }
        graph
    }
}

fn be_u16(value: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([*value.first()?, *value.get(1)?]))
}

fn omci_text(value: &[u8]) -> String {
    let end = value
        .iter()
        .position(|byte| *byte == 0 || *byte == 0xff)
        .unwrap_or(value.len());
    String::from_utf8_lossy(&value[..end]).trim_end().to_owned()
}

fn collect_extended_vlan_ids(row: &[u8], output: &mut BTreeSet<u16>) {
    if row.len() != 16 {
        return;
    }
    for offset in [0usize, 4, 8, 12] {
        let word = u32::from_be_bytes([
            row[offset],
            row[offset + 1],
            row[offset + 2],
            row[offset + 3],
        ]);
        let vid = ((word >> 3) & 0x1fff) as u16;
        // Filter fields place VID in bits 27..15; treatment fields use bits 15..3.
        // Values 4096 and 4097 encode copy and don't-care operations.
        let vid = if offset < 8 {
            ((word >> 15) & 0x1fff) as u16
        } else {
            vid
        };
        if (1..=4094).contains(&vid) {
            output.insert(vid);
        }
    }
}

fn collect_multicast_acl_vlan_id(row: &[u8], output: &mut BTreeSet<u16>) {
    if row.len() != 24 {
        return;
    }
    /*
     * G.988 Class 309 static and dynamic ACL rows carry the two-byte VLAN TCI
     * at offset 4. The low 12 bits contain VID, with 0 and 4095 as reserved values.
     */
    let vlan_id = u16::from_be_bytes([row[4], row[5]]) & 0x0fff;
    if (1..=4094).contains(&vlan_id) {
        output.insert(vlan_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_mib() -> Mib {
        Mib {
            entities: BTreeMap::new(),
            autonomous_defaults: BTreeMap::new(),
            known_classes: BTreeSet::new(),
            olt_created: BTreeSet::new(),
            dynamic_classes: BTreeSet::new(),
            table_snapshot: None,
            upload_snapshot: Vec::new(),
            onu_serial: [0; 8],
            pending_master_session_key: None,
            pending_olt_reboot: false,
            attribute_value_changes: Vec::new(),
            test_results: Vec::new(),
            enhanced_security: true,
            esc_active_mode: ChallengeRowMode::Itu16,
            esc_active_crypto: EnhancedCrypto::AesCmac128,
        }
    }

    #[test]
    fn create_schema_preserves_wire_offsets_and_access() {
        let payload = (0u8..32).collect::<Vec<_>>();
        let bridge = Mib::dynamic_entity(CLASS_MAC_BRIDGE_SERVICE_PROFILE, &payload).unwrap();
        assert_eq!(bridge.attributes[&4].value, payload[3..5]);
        assert!(bridge.attributes[&4].writable);

        let gem = Mib::dynamic_entity(CLASS_GEM_PORT_NETWORK_CTP, &payload).unwrap();
        assert_eq!(gem.attributes[&9].value, payload[11..13]);
        assert!(!gem.attributes[&8].writable);

        let descriptor = Mib::dynamic_entity(CLASS_TRAFFIC_DESCRIPTOR, &payload).unwrap();
        assert_eq!(descriptor.attributes[&8].value, payload[19..20]);
        assert!(!descriptor.attributes[&8].writable);
    }

    #[test]
    fn create_schema_requires_its_complete_payload() {
        for definition in schema::MANAGED_ENTITIES
            .iter()
            .filter(|definition| definition.origin == ManagedEntityOrigin::Olt)
        {
            let Some(length) = definition
                .attributes
                .iter()
                .filter_map(|attribute| match (attribute.create, attribute.kind) {
                    (CreateSource::Required { offset }, AttributeKind::Scalar { length }) => {
                        Some(offset + length)
                    }
                    _ => None,
                })
                .max()
            else {
                /* Create may legitimately carry no required fields. */
                assert!(Mib::dynamic_entity(definition.class_id, &[]).is_some());
                continue;
            };
            assert!(Mib::dynamic_entity(definition.class_id, &vec![0; length]).is_some());
            assert!(Mib::dynamic_entity(definition.class_id, &vec![0; length - 1]).is_none());
        }
    }

    #[test]
    fn pm_schema_keeps_threshold_state_and_runtime_counters_separate() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let payload = 0x1234u16.to_be_bytes();
        let create = Request {
            encoding: super::super::protocol::Encoding::Baseline,
            tci: 1,
            message_type: 0x44,
            action: ACTION_CREATE,
            class_id: CLASS_ETHERNET_PM_HISTORY_DATA,
            entity_id: 1,
            attribute_mask: 0,
            payload: &payload,
            content: &payload,
        };

        assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));
        let entity = &mib.entities[&(CLASS_ETHERNET_PM_HISTORY_DATA, 1)];
        assert_eq!(entity.attributes[&2].value, payload);
        assert_eq!(entity.attributes[&3].value, vec![0; 4]);
        assert!(!entity.attributes[&3].writable);
        assert!(!entity.attributes[&3].upload);
    }

    #[test]
    fn duplicate_create_is_idempotent_when_the_instance_matches() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let payload = 0x1234u16.to_be_bytes();
        let create = Request {
            encoding: super::super::protocol::Encoding::Baseline,
            tci: 1,
            message_type: 0x44,
            action: ACTION_CREATE,
            class_id: CLASS_ETHERNET_PM_HISTORY_DATA,
            entity_id: 1,
            attribute_mask: 0,
            payload: &payload,
            content: &payload,
        };

        assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));
        assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));

        let changed_payload = 0x5678u16.to_be_bytes();
        let changed = Request {
            payload: &changed_payload,
            content: &changed_payload,
            ..create
        };
        assert_eq!(
            mib.dispatch(&changed).result(),
            Some(RESULT_INSTANCE_EXISTS)
        );
        assert_eq!(
            mib.entities[&(CLASS_ETHERNET_PM_HISTORY_DATA, 1)].attributes[&2].value,
            payload
        );
    }

    #[test]
    fn compatibility_profile_disables_enhanced_security() {
        let identity = IdentityConfig {
            omcc_version: 0x86,
            disable_enhanced_security: true,
            ..IdentityConfig::default()
        };
        let mut mib = Mib::from_identity(&identity);

        assert_eq!(
            mib.entities[&(CLASS_ONU2_G, 0)].attributes[&2].value,
            [0x86]
        );
        assert!(!mib
            .entities
            .contains_key(&(CLASS_ENHANCED_SECURITY_CONTROL, 0)));
        assert!(!mib.entities[&(CLASS_OMCI, 0)].attributes[&1]
            .table_rows
            .contains_key(&CLASS_ENHANCED_SECURITY_CONTROL.to_be_bytes().to_vec()));

        let content = [1u8];
        let set = Request {
            encoding: super::super::protocol::Encoding::Baseline,
            tci: 1,
            message_type: 0x48,
            action: ACTION_SET,
            class_id: CLASS_ENHANCED_SECURITY_CONTROL,
            entity_id: 0,
            attribute_mask: 0x8000,
            payload: &content,
            content: &content,
        };
        assert_eq!(mib.dispatch(&set).result(), Some(RESULT_UNKNOWN_ME));
    }

    #[test]
    fn huawei_pm_creates_are_accepted() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        /* Payloads captured from a Huawei XGS-PON OLT: PPTP 1 downstream control block and threshold data 4. */
        let mut control_block = [0u8; 32];
        control_block[..12].copy_from_slice(&[0, 0x0b, 0, 0x0b, 0, 0x01, 0, 0, 0, 0, 0, 0x02]);
        let mut threshold = [0u8; 32];
        threshold[1] = 0x04;

        let class_rows = &mib.entities[&(CLASS_OMCI, 0)].attributes[&1].table_rows;
        assert!(
            class_rows.contains_key(&CLASS_MAC_BRIDGE_PORT_PM_HISTORY_DATA.to_be_bytes().to_vec())
        );
        assert!(class_rows.contains_key(&CLASS_ETHERNET_FRAME_EXTENDED_PM.to_be_bytes().to_vec()));
        assert!(!class_rows.contains_key(&CLASS_VENDOR_351.to_be_bytes().to_vec()));

        for (class_id, payload) in [
            (CLASS_ETHERNET_FRAME_EXTENDED_PM, &control_block),
            (CLASS_MAC_BRIDGE_PORT_PM_HISTORY_DATA, &threshold),
            (CLASS_VENDOR_351, &threshold),
        ] {
            let create = Request {
                encoding: super::super::protocol::Encoding::Baseline,
                tci: 1,
                message_type: 0x44,
                action: ACTION_CREATE,
                class_id,
                entity_id: 2,
                attribute_mask: 0,
                payload,
                content: payload,
            };
            assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));
            let get = Request {
                message_type: 0x49,
                action: ACTION_GET,
                attribute_mask: 0xc000,
                ..create
            };
            assert_eq!(mib.dispatch(&get).result(), Some(RESULT_SUCCESS));
            let delete = Request {
                message_type: 0x46,
                action: ACTION_DELETE,
                ..create
            };
            assert_eq!(mib.dispatch(&delete).result(), Some(RESULT_SUCCESS));
        }

        let entity = entity_from_definition(CLASS_ETHERNET_FRAME_EXTENDED_PM, Some(&control_block))
            .expect("extended PM schema is registered");
        assert_eq!(entity.attributes[&2].value, control_block[..16]);
        assert!(!entity.attributes[&16].upload);
    }

    #[test]
    fn enhanced_security_accepts_broadcast_key_rows() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let set = |mib: &mut Mib, row: &[u8]| {
            mib.dispatch(&Request {
                encoding: super::super::protocol::Encoding::Baseline,
                tci: 1,
                message_type: 0x48,
                action: ACTION_SET,
                class_id: CLASS_ENHANCED_SECURITY_CONTROL,
                entity_id: 0,
                attribute_mask: 0x0020,
                payload: row,
                content: row,
            })
            .result()
        };
        let rows = |mib: &Mib| {
            mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)].attributes[&11]
                .table_rows
                .len()
        };

        /* Key indexes 1 and 2, fragment 0, as distributed by a Huawei XGS-PON OLT. */
        let mut key1 = vec![0x00, 0x40];
        key1.extend_from_slice(&[0x50; 16]);
        let mut key2 = vec![0x00, 0x80];
        key2.extend_from_slice(&[0xf5; 16]);
        assert_eq!(set(&mut mib, &key1), Some(RESULT_SUCCESS));
        assert_eq!(set(&mut mib, &key2), Some(RESULT_SUCCESS));
        assert_eq!(rows(&mib), 2);
        let snapshot = mib.provisioning_snapshot();
        assert!(snapshot.enhanced_security);
        assert_eq!(
            snapshot
                .broadcast_key_indexes
                .into_iter()
                .collect::<Vec<_>>(),
            [1, 2]
        );

        let mut clear_row = vec![0x01, 0x40];
        clear_row.extend_from_slice(&[0; 16]);
        assert_eq!(set(&mut mib, &clear_row), Some(RESULT_SUCCESS));
        assert_eq!(rows(&mib), 1);

        let mut clear_table = vec![0x02, 0x00];
        clear_table.extend_from_slice(&[0; 16]);
        assert_eq!(set(&mut mib, &clear_table), Some(RESULT_SUCCESS));
        assert_eq!(rows(&mib), 0);

        let mut reserved = vec![0x03, 0x40];
        reserved.extend_from_slice(&[0; 16]);
        assert_eq!(set(&mut mib, &reserved), Some(RESULT_ATTRIBUTE_FAILED));
    }

    #[test]
    fn omci_capability_table_tracks_the_registered_schema() {
        let mib = Mib::from_identity(&IdentityConfig::default());
        let entity = &mib.entities[&(CLASS_OMCI, 0)];
        let class_rows = &entity.attributes[&1].table_rows;
        let message_rows = &entity.attributes[&2].table_rows;

        for class_id in [
            CLASS_ETHERNET_PM_HISTORY_DATA,
            CLASS_GEM_PORT_PM_HISTORY_DATA,
            CLASS_FEC_PM_HISTORY_DATA,
            CLASS_THRESHOLD_DATA_1,
            CLASS_THRESHOLD_DATA_2,
        ] {
            assert!(class_rows.contains_key(&class_id.to_be_bytes().to_vec()));
        }
        assert!(message_rows.contains_key(&vec![ACTION_GET_CURRENT_DATA]));
    }

    #[test]
    fn multicast_iwtp_uses_downstream_gem_and_bridge_vlan() {
        let mut mib = empty_mib();

        /* The Class 281 reference assigns multicast type to its downstream GEM. */
        mib.insert(
            CLASS_GEM_PORT_NETWORK_CTP,
            0x120,
            ManagedEntity::default()
                .read_write(1, 4000u16.to_be_bytes().to_vec())
                .read_write(2, 0xffffu16.to_be_bytes().to_vec())
                .read_write(3, vec![2]),
        );
        mib.insert(
            CLASS_MULTICAST_GEM_INTERWORKING_TP,
            0x220,
            ManagedEntity::default().read_write(1, 0x120u16.to_be_bytes().to_vec()),
        );
        mib.insert(
            CLASS_MAC_BRIDGE_PORT_CONFIG_DATA,
            0x320,
            ManagedEntity::default()
                .read_write(3, vec![6])
                .read_write(4, 0x220u16.to_be_bytes().to_vec()),
        );
        let mut vlan_list = vec![0; 24];
        vlan_list[..2].copy_from_slice(&85u16.to_be_bytes());
        mib.insert(
            CLASS_VLAN_TAGGING_FILTER,
            0x320,
            ManagedEntity::default()
                .read_write(1, vlan_list)
                .read_write(2, vec![0x03])
                .read_write(3, vec![1]),
        );

        assert_eq!(
            mib.provisioning_snapshot().data_paths,
            vec![DataPathCandidate {
                alloc_id: u16::MAX,
                gem_id: 4000,
                vlan_id: 85,
                pbit_mask: u8::MAX,
                multicast: true,
            }]
        );
        let snapshot = mib.provisioning_snapshot();
        assert!(snapshot.vlan_ids.is_empty());
        assert_eq!(snapshot.multicast_vlan_ids, BTreeSet::from([85]));
    }

    #[test]
    fn subscriber_profile_reports_igmp_upstream_vlan() {
        let mut mib = empty_mib();
        let mut profile_payload = vec![0; 26];

        /* Class 309 attribute 4 starts at offset 3 and attribute 5 follows it. */
        profile_payload[3..5].copy_from_slice(&85u16.to_be_bytes());
        profile_payload[5] = 1; // add TCI
        mib.insert(
            CLASS_MULTICAST_OPERATIONS_PROFILE,
            0x400,
            Mib::dynamic_entity(CLASS_MULTICAST_OPERATIONS_PROFILE, &profile_payload)
                .expect("valid multicast profile"),
        );

        let mut subscriber_payload = vec![0; 10];
        subscriber_payload[1..3].copy_from_slice(&0x400u16.to_be_bytes());
        mib.insert(
            CLASS_MULTICAST_SUBSCRIBER_CONFIG,
            0x100,
            Mib::dynamic_entity(CLASS_MULTICAST_SUBSCRIBER_CONFIG, &subscriber_payload)
                .expect("valid subscriber config"),
        );

        let snapshot = mib.provisioning_snapshot();
        assert_eq!(snapshot.igmp_upstream_vlan_ids, BTreeSet::from([85]));
        assert_eq!(snapshot.igmp_upstream_tag_controls, BTreeSet::from([1]));
    }

    #[test]
    fn subscriber_profile_reports_multicast_acl_vlan() {
        let mut mib = empty_mib();
        let profile_payload = vec![0; 26];
        let mut profile = Mib::dynamic_entity(CLASS_MULTICAST_OPERATIONS_PROFILE, &profile_payload)
            .expect("valid multicast profile");
        let mut acl = vec![0; 24];

        /* Class 309 attribute 7 carries GEM 0xfffe, VLAN 80, and the multicast address range. */
        acl[0..2].copy_from_slice(&0x5388u16.to_be_bytes());
        acl[2..4].copy_from_slice(&0xfffeu16.to_be_bytes());
        acl[4..6].copy_from_slice(&80u16.to_be_bytes());
        acl[10..14].copy_from_slice(&[224, 0, 1, 0]);
        acl[14..18].copy_from_slice(&[239, 255, 255, 255]);
        profile
            .attributes
            .get_mut(&7)
            .expect("static ACL table")
            .table_rows
            .insert(acl[..8].to_vec(), acl);
        mib.insert(CLASS_MULTICAST_OPERATIONS_PROFILE, 5, profile);

        let mut subscriber_payload = vec![0; 10];
        subscriber_payload[1..3].copy_from_slice(&5u16.to_be_bytes());
        mib.insert(
            CLASS_MULTICAST_SUBSCRIBER_CONFIG,
            5,
            Mib::dynamic_entity(CLASS_MULTICAST_SUBSCRIBER_CONFIG, &subscriber_payload)
                .expect("valid subscriber config"),
        );

        assert_eq!(
            mib.provisioning_snapshot().multicast_vlan_ids,
            BTreeSet::from([80])
        );
    }

    #[test]
    fn bridge_port_create_provides_filter_preassign_instance() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let bridge_port_payload = [0u8; 14];
        let create = Request {
            encoding: super::super::protocol::Encoding::Extended,
            tci: 1,
            message_type: 0x44,
            action: ACTION_CREATE,
            class_id: CLASS_MAC_BRIDGE_PORT_CONFIG_DATA,
            entity_id: 1,
            attribute_mask: 0,
            payload: &bridge_port_payload,
            content: &bridge_port_payload,
        };

        assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));
        let filter = (CLASS_MAC_BRIDGE_PORT_FILTER_PREASSIGN_DATA, 1);
        assert!(mib.entities.contains_key(&filter));

        let value = [1u8];
        let set = Request {
            encoding: super::super::protocol::Encoding::Extended,
            tci: 2,
            message_type: 0x48,
            action: ACTION_SET,
            class_id: filter.0,
            entity_id: filter.1,
            attribute_mask: 0x8000,
            payload: &value,
            content: &value,
        };

        assert_eq!(mib.dispatch(&set).result(), Some(RESULT_SUCCESS));
        assert_eq!(mib.entities[&filter].attributes[&1].value, value);
    }

    #[test]
    fn olt_can_create_vendor_65346_instances() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        for entity_id in 1..=4 {
            let create = Request {
                encoding: super::super::protocol::Encoding::Baseline,
                tci: 1,
                message_type: 0x44,
                action: ACTION_CREATE,
                class_id: CLASS_VENDOR_65346,
                entity_id,
                attribute_mask: 0x0003,
                payload: &[],
                content: &[],
            };
            assert_eq!(
                mib.dispatch(&create).result(),
                Some(RESULT_SUCCESS),
                "entity {entity_id}"
            );
        }
    }

    #[test]
    fn olt_can_create_and_configure_vendor_65330() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let create = Request {
            encoding: super::super::protocol::Encoding::Baseline,
            tci: 1,
            message_type: 0x44,
            action: ACTION_CREATE,
            class_id: CLASS_VENDOR_65330,
            entity_id: 0,
            attribute_mask: 0,
            payload: &[],
            content: &[],
        };
        assert_eq!(mib.dispatch(&create).result(), Some(RESULT_SUCCESS));

        let values = [1u8, 1, 1, 1];
        let set = Request {
            message_type: 0x48,
            action: ACTION_SET,
            attribute_mask: 0xf000,
            payload: &values,
            content: &values,
            ..create
        };
        assert_eq!(mib.dispatch(&set).result(), Some(RESULT_SUCCESS));

        let entity = &mib.entities[&(CLASS_VENDOR_65330, 0)];
        for index in 1..=4 {
            assert_eq!(entity.attributes[&index].value, vec![1]);
        }
    }

    #[test]
    fn alcl_hgu_provisioning_uses_integrated_port_ids() {
        let mut mib = Mib::from_identity(&IdentityConfig {
            alcl_hgu: true,
            ..IdentityConfig::default()
        });
        assert_eq!(mib.entities[&(CLASS_ANI_G, 0x8001)].attributes[&1].value, [1]);
        for (class_id, entity_id, attribute_mask, length) in [
            (CLASS_ANI_G, 0x8001, 0x0130, 3),
            (CLASS_VEIP, 0xff01, 0x8000, 1),
            (CLASS_CIRCUIT_PACK, 0xffff, 0x0444, 6),
        ] {
            let payload = [0; 6];
            let set = Request {
                encoding: super::super::protocol::Encoding::Baseline,
                tci: 1,
                message_type: 0x48,
                action: ACTION_SET,
                class_id,
                entity_id,
                attribute_mask,
                payload: &payload[..length],
                content: &payload[..length],
            };
            assert_eq!(mib.dispatch(&set).result(), Some(RESULT_SUCCESS));
        }
    }

    #[test]
    fn default_mib_exposes_ani_g_with_matching_tcont_capacity() {
        let mib = Mib::from_identity(&IdentityConfig::default());
        let ani_g = &mib.entities[&(CLASS_ANI_G, 1)];
        assert_eq!(ani_g.attributes[&2].value, TCONT_COUNT.to_be_bytes());
        assert_eq!(ani_g.attributes[&3].value, 48u16.to_be_bytes());
    }

    #[test]
    fn vendor_onu_capability_answers_get_for_operator_and_type() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());

        for (class_id, operator, spec_version, onu_type) in [
            (CLASS_CUC_ONU_CAPABILITY, b"CUC\0".as_slice(), 3, 1),
            (CLASS_ONU_CAPABILITY, b"CTC\0".as_slice(), 1, 1),
        ] {
            let get = Request {
                encoding: super::super::protocol::Encoding::Baseline,
                tci: 1,
                message_type: 0x49,
                action: ACTION_GET,
                class_id,
                entity_id: 0,
                attribute_mask: 0xa000,
                payload: &[],
                content: &[],
            };
            assert_eq!(
                mib.dispatch(&get).result(),
                Some(RESULT_SUCCESS),
                "class {class_id:#x} must answer the OLT GET"
            );

            let entity = &mib.entities[&(class_id, 0)];
            assert_eq!(entity.attributes[&1].value, operator);
            assert_eq!(entity.attributes[&2].value, vec![spec_version]);
            assert_eq!(entity.attributes[&3].value, vec![onu_type]);
            assert_eq!(entity.attributes[&4].value, vec![2]);
        }
    }

    #[test]
    fn me332_huawei_mutual_auth_step1_and_step2_with_sn_psk() {
        let mut identity = IdentityConfig::default();
        identity.serial_number = b"TEST11223344".to_vec();
        let mut mib = Mib::from_identity(&identity);

        /* Verify G.988 initial values: Attr 9 = 1, Attr 10 = [0xff; 16]. */
        let esc = &mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)];
        assert_eq!(esc.attributes[&9].value, vec![1]);
        assert_eq!(esc.attributes[&10].value, vec![0xff; 16]);

        /* Set OLT-G vendor = HWTC. */
        let olt_vendor = b"HWTC";
        let set_olt = Request {
            encoding: super::super::protocol::Encoding::Extended,
            tci: 1,
            message_type: 0x48,
            action: ACTION_SET,
            class_id: CLASS_OLT_G,
            entity_id: 0,
            attribute_mask: 0x8000,
            payload: olt_vendor,
            content: olt_vendor,
        };
        assert_eq!(mib.dispatch(&set_olt).result(), Some(RESULT_SUCCESS));

        /* Combined Extended Set: Attr 1 (AES-CMAC-128 cap=0x01) + Attr 2 (row 1) + Attr 3 (=1). */
        let mut step1_content = Vec::new();
        let mut attr1 = [0u8; 16];
        attr1[15] = 0x01;
        step1_content.extend_from_slice(&attr1);
        let mut olt_chal_row = [0u8; 17];
        olt_chal_row[0] = 1;
        olt_chal_row[1..17].copy_from_slice(&[0x3a; 16]);
        step1_content.extend_from_slice(&olt_chal_row);
        step1_content.push(1);

        let set_s1 = Request {
            encoding: super::super::protocol::Encoding::Extended,
            tci: 2,
            message_type: 0x48,
            action: ACTION_SET,
            class_id: CLASS_ENHANCED_SECURITY_CONTROL,
            entity_id: 0,
            attribute_mask: 0xe000, // Attr 1 | Attr 2 | Attr 3
            payload: &step1_content,
            content: &step1_content,
        };
        assert_eq!(mib.dispatch(&set_s1).result(), Some(RESULT_SUCCESS));

        /* Step 1 must set Attr 4 = 1, Attr 9 = 2, and emit 3 AVCs: Attr 5, Attr 6, Attr 9. */
        let avcs = mib.take_attribute_value_changes();
        let esc = &mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)];
        assert_eq!(esc.attributes[&4].value, vec![1]);
        assert_eq!(esc.attributes[&9].value, vec![2]);
        assert_eq!(avcs.len(), 3);
        assert_eq!(avcs[0].attribute_mask, attribute_bit(5).unwrap());
        assert_eq!(avcs[0].value, 16u32.to_be_bytes());
        assert_eq!(avcs[1].attribute_mask, attribute_bit(6).unwrap());
        assert_eq!(avcs[1].value, 16u32.to_be_bytes());
        assert_eq!(avcs[2].attribute_mask, attribute_bit(9).unwrap());
        assert_eq!(avcs[2].value, vec![2]);

        /* Verify ONU challenge bytes are non-zero and ONU auth result uses SN||SN PSK. */
        let onu_chal: [u8; 16] = esc.attributes[&5].table_rows[&vec![1]]
            .as_slice()
            .try_into()
            .unwrap();
        assert!(onu_chal.iter().all(|&b| b != 0));
        let serial = [0x54, 0x45, 0x53, 0x54, 0x11, 0x22, 0x33, 0x44];
        let psk = security::psk_from_serial(&serial);
        let exp_onu_res = security::authentication_result(
            &psk,
            EnhancedCrypto::AesCmac128,
            &[&olt_chal_row[1..17]],
            &[onu_chal],
            &[0; 8],
            true,
        )
        .unwrap();
        assert_eq!(esc.attributes[&6].table_rows[&vec![1]], exp_onu_res);

        /* Step 2: OLT computes OLT auth result with SN||SN PSK and sends combined Attr 7 + Attr 8 = 1. */
        let olt_res = security::authentication_result(
            &psk,
            EnhancedCrypto::AesCmac128,
            &[&olt_chal_row[1..17]],
            &[onu_chal],
            &serial,
            false,
        )
        .unwrap();
        let mut step2_content = Vec::with_capacity(18);
        step2_content.push(1);
        step2_content.extend_from_slice(&olt_res);
        step2_content.push(1);
        let set_s2 = Request {
            encoding: super::super::protocol::Encoding::Extended,
            tci: 3,
            message_type: 0x48,
            action: ACTION_SET,
            class_id: CLASS_ENHANCED_SECURITY_CONTROL,
            entity_id: 0,
            attribute_mask: 0x0300, // Attr 7 | Attr 8
            payload: &step2_content,
            content: &step2_content,
        };
        assert_eq!(mib.dispatch(&set_s2).result(), Some(RESULT_SUCCESS));

        let msk = mib.take_pending_master_session_key().expect("MSK derived");
        let exp_msk = security::master_session_key(
            &psk,
            EnhancedCrypto::AesCmac128,
            &[&olt_chal_row[1..17]],
            &[onu_chal],
        )
        .unwrap();
        let exp_name = security::master_session_key_name(
            &psk,
            EnhancedCrypto::AesCmac128,
            &[&olt_chal_row[1..17]],
            &[onu_chal],
        )
        .unwrap();
        assert_eq!(msk, exp_msk);

        /* Complete MSK install -> queues Attr 10 (16B msk_name) AVC then Attr 9 (= 3) AVC. */
        mib.complete_master_session_key_install(true);
        let avcs2 = mib.take_attribute_value_changes();
        assert_eq!(avcs2.len(), 2);
        assert_eq!(avcs2[0].attribute_mask, attribute_bit(10).unwrap());
        assert_eq!(avcs2[0].value, exp_name);
        assert_eq!(avcs2[1].attribute_mask, attribute_bit(9).unwrap());
        assert_eq!(avcs2[1].value, vec![3]);
    }

    #[test]
    fn me332_hmac_sha256_and_zero_psk_fallback_work() {
        let mut identity = IdentityConfig::default();
        identity.serial_number = b"TEST11223344".to_vec();
        let mut mib = Mib::from_identity(&identity);

        /* Set OLT-G vendor = HWTC and Attr 1 cap = 0x02 (HMAC-SHA-256). */
        let set_olt = Request {
            encoding: super::super::protocol::Encoding::Extended,
            tci: 1,
            message_type: 0x48,
            action: ACTION_SET,
            class_id: CLASS_OLT_G,
            entity_id: 0,
            attribute_mask: 0x8000,
            payload: b"HWTC",
            content: b"HWTC",
        };
        assert_eq!(mib.dispatch(&set_olt).result(), Some(RESULT_SUCCESS));

        let mut step1_content = Vec::new();
        let mut attr1 = [0u8; 16];
        attr1[15] = 0x02;
        step1_content.extend_from_slice(&attr1);
        let mut olt_chal_row = [0u8; 17];
        olt_chal_row[0] = 1;
        olt_chal_row[1..17].copy_from_slice(&[0x55; 16]);
        step1_content.extend_from_slice(&olt_chal_row);
        step1_content.push(1);
        let set_s1 = Request {
            encoding: super::super::protocol::Encoding::Extended,
            tci: 2,
            message_type: 0x48,
            action: ACTION_SET,
            class_id: CLASS_ENHANCED_SECURITY_CONTROL,
            entity_id: 0,
            attribute_mask: 0xe000,
            payload: &step1_content,
            content: &step1_content,
        };
        assert_eq!(mib.dispatch(&set_s1).result(), Some(RESULT_SUCCESS));

        let avcs = mib.take_attribute_value_changes();
        let esc = &mib.entities[&(CLASS_ENHANCED_SECURITY_CONTROL, 0)];
        assert_eq!(esc.attributes[&4].value, vec![2]);
        assert_eq!(esc.attributes[&6].table_rows.len(), 2);
        assert_eq!(avcs[1].value, 32u32.to_be_bytes());

        /* Step 2 using all-zero PSK fallback with 32-byte HMAC-SHA-256 OLT result. */
        let onu_chal: [u8; 16] = esc.attributes[&5].table_rows[&vec![1]]
            .as_slice()
            .try_into()
            .unwrap();
        let serial = [0x54, 0x45, 0x53, 0x54, 0x11, 0x22, 0x33, 0x44];
        let zero_psk = [0u8; 16];
        let olt_res = security::authentication_result(
            &zero_psk,
            EnhancedCrypto::HmacSha256,
            &[&olt_chal_row[1..17]],
            &[onu_chal],
            &serial,
            false,
        )
        .unwrap();
        assert_eq!(olt_res.len(), 32);

        let mut row1 = vec![1u8];
        row1.extend_from_slice(&olt_res[0..16]);
        let mut row2 = vec![2u8];
        row2.extend_from_slice(&olt_res[16..32]);
        for (tci, row) in [(3, &row1), (4, &row2)] {
            let set_row = Request {
                encoding: super::super::protocol::Encoding::Extended,
                tci,
                message_type: 0x48,
                action: ACTION_SET,
                class_id: CLASS_ENHANCED_SECURITY_CONTROL,
                entity_id: 0,
                attribute_mask: attribute_bit(7).unwrap(),
                payload: row,
                content: row,
            };
            assert_eq!(mib.dispatch(&set_row).result(), Some(RESULT_SUCCESS));
        }
        let set_s2 = Request {
            encoding: super::super::protocol::Encoding::Extended,
            tci: 5,
            message_type: 0x48,
            action: ACTION_SET,
            class_id: CLASS_ENHANCED_SECURITY_CONTROL,
            entity_id: 0,
            attribute_mask: attribute_bit(8).unwrap(),
            payload: &[1],
            content: &[1],
        };
        assert_eq!(mib.dispatch(&set_s2).result(), Some(RESULT_SUCCESS));
        assert!(mib.take_pending_master_session_key().is_some());
    }


    #[test]
    fn ani_g_and_onu_g_answer_optical_and_self_test() {
        for alcl_hgu in [false, true] {
            let identity = IdentityConfig {
                alcl_hgu,
                ..IdentityConfig::default()
            };
            let entity_id = if alcl_hgu { 0x8001 } else { 1 };
            let mut mib = Mib::from_identity(&identity);
            let test_req = Request {
                encoding: Encoding::Extended,
                tci: 0x917c,
                message_type: 0x52,
                action: ACTION_TEST,
                class_id: CLASS_ANI_G,
                entity_id,
                attribute_mask: 0,
                payload: &[0x07],
                content: &[],
            };
            assert_eq!(mib.dispatch(&test_req).result(), Some(RESULT_SUCCESS));
            let results = mib.take_test_results();
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].tci, 0x917c);
            assert_eq!(results[0].class_id, CLASS_ANI_G);
            assert_eq!(results[0].entity_id, entity_id);
            assert_eq!(
                results[0].body,
                vec![
                    0x01, 0x00, 0xa5, // 3.30 V
                    0x03, 0x17, 0x70, // -18.0 dBm (+12.0 dBuW)
                    0x05, 0x3f, 0x7a, // +2.5 dBm (+32.5 dBuW)
                    0x09, 0x1d, 0x4c, // 15.0 mA
                    0x0c, 0x2d, 0x00, // 45.0 degC
                ]
            );
        }

        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let onu_test = Request {
            encoding: Encoding::Baseline,
            tci: 0x0042,
            message_type: 0x52,
            action: ACTION_TEST,
            class_id: CLASS_ONU_G,
            entity_id: 0,
            attribute_mask: 0,
            payload: &[0x07],
            content: &[],
        };
        assert_eq!(mib.dispatch(&onu_test).result(), Some(RESULT_SUCCESS));
        let results = mib.take_test_results();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].body, vec![0x55]);
    }

    #[test]
    fn huawei_short_extended_create_and_g988_pm_mes_succeed() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());

        /* Extended OMCI Create ME 280 carrying 8-byte CIR+PIR and omitting trailing optional fields. */
        let td_payload = [0x00, 0x00, 0x00, 0x00, 0x0b, 0xeb, 0xc2, 0x00];
        let create_td = Request {
            encoding: Encoding::Extended,
            tci: 0xb430,
            message_type: 0x44,
            action: ACTION_CREATE,
            class_id: CLASS_TRAFFIC_DESCRIPTOR,
            entity_id: 1,
            attribute_mask: 0,
            payload: &td_payload,
            content: &td_payload,
        };
        assert_eq!(mib.dispatch(&create_td).result(), Some(RESULT_SUCCESS));
        let entity = &mib.entities[&(CLASS_TRAFFIC_DESCRIPTOR, 1)];
        assert_eq!(entity.attributes[&1].value, &td_payload[0..4]);
        assert_eq!(entity.attributes[&2].value, &td_payload[4..8]);
        assert_eq!(entity.attributes[&3].value, &[0, 0, 0, 0]);

        let thr = [0x00, 0x13];
        for class_id in [
            CLASS_MAC_BRIDGE_PM_HISTORY_DATA,
            CLASS_ETHERNET_PM_HISTORY_DATA_292,
            CLASS_GEM_PORT_NETWORK_CTP_PM,
            CLASS_XGPON_TC_PM,
            CLASS_XGPON_DOWNSTREAM_MGMT_PM,
            CLASS_XGPON_UPSTREAM_MGMT_PM,
            CLASS_ENHANCED_FEC_PM_HISTORY_DATA,
        ] {
            let req = Request {
                encoding: Encoding::Extended,
                tci: 0xb43c,
                message_type: 0x44,
                action: ACTION_CREATE,
                class_id,
                entity_id: 1,
                attribute_mask: 0,
                payload: &thr,
                content: &thr,
            };
            assert_eq!(
                mib.dispatch(&req).result(),
                Some(RESULT_SUCCESS),
                "class {class_id} create must succeed"
            );
        }

        let ctrl = [0x00, 0x00, 0x00, 0x0b, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        for class_id in [
            CLASS_ETHERNET_FRAME_EXTENDED_PM_64BIT_425,
            CLASS_ETHERNET_FRAME_EXTENDED_PM_64BIT,
        ] {
            let req = Request {
                encoding: Encoding::Extended,
                tci: 0xb459,
                message_type: 0x44,
                action: ACTION_CREATE,
                class_id,
                entity_id: 1,
                attribute_mask: 0,
                payload: &ctrl,
                content: &ctrl,
            };
            assert_eq!(mib.dispatch(&req).result(), Some(RESULT_SUCCESS));
        }
    }

    #[test]
    fn onu_g_reboot_queues_pon_reregister_and_rejects_other_me() {
        let mut mib = Mib::from_identity(&IdentityConfig::default());
        let reboot = Request {
            encoding: super::super::protocol::Encoding::Baseline,
            tci: 0x1234,
            message_type: 0x40 | ACTION_REBOOT,
            action: ACTION_REBOOT,
            class_id: CLASS_ONU_G,
            entity_id: 0,
            attribute_mask: 0,
            payload: &[],
            content: &[],
        };
        assert_eq!(mib.dispatch(&reboot).result(), Some(RESULT_SUCCESS));
        assert!(mib.take_pending_olt_reboot());
        assert!(!mib.take_pending_olt_reboot());

        let wrong_instance = Request {
            entity_id: 1,
            ..reboot
        };
        assert_eq!(
            mib.dispatch(&wrong_instance).result(),
            Some(RESULT_UNKNOWN_INSTANCE)
        );
        assert!(!mib.take_pending_olt_reboot());
    }
}
