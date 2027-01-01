//! The ids the controller itself uses. Everything else comes from `mtsm-model`.

pub mod descriptor {
    pub const ID: u32 = 0x001d;
    pub const DEVICE_TYPE_LIST: u32 = 0;
    pub const SERVER_LIST: u32 = 1;
    pub const CLIENT_LIST: u32 = 2;
    pub const PARTS_LIST: u32 = 3;
}

pub mod basic {
    pub const ID: u32 = 0x0028;
    pub const DATA_MODEL_REVISION: u32 = 0;
    pub const VENDOR_NAME: u32 = 1;
    pub const VENDOR_ID: u32 = 2;
    pub const PRODUCT_NAME: u32 = 3;
    pub const PRODUCT_ID: u32 = 4;
    pub const NODE_LABEL: u32 = 5;
    pub const HARDWARE_VERSION_STRING: u32 = 8;
    pub const SOFTWARE_VERSION: u32 = 9;
    pub const SOFTWARE_VERSION_STRING: u32 = 10;
    pub const SERIAL_NUMBER: u32 = 15;
    pub const UNIQUE_ID: u32 = 18;
    pub const SPECIFICATION_VERSION: u32 = 21;
    pub const EVENT_START_UP: u32 = 0;
    pub const EVENT_SHUT_DOWN: u32 = 1;
    pub const EVENT_LEAVE: u32 = 2;
}

pub mod general_commissioning {
    pub const ID: u32 = 0x0030;
    pub const BASIC_COMMISSIONING_INFO: u32 = 1;
    pub const LOCATION_CAPABILITY: u32 = 3;
    pub const SUPPORTS_CONCURRENT_CONNECTION: u32 = 4;
    pub const ARM_FAIL_SAFE: u32 = 0;
    pub const SET_REGULATORY_CONFIG: u32 = 2;
    pub const COMMISSIONING_COMPLETE: u32 = 4;
}

pub mod network_commissioning {
    pub const ID: u32 = 0x0031;
    pub const NETWORKS: u32 = 1;
    pub const SCAN_MAX_TIME: u32 = 2;
    pub const CONNECT_MAX_TIME: u32 = 3;
    pub const FEATURE_WIFI: u64 = 0x01;
    pub const FEATURE_THREAD: u64 = 0x02;
    pub const FEATURE_ETHERNET: u64 = 0x04;
    pub const ADD_OR_UPDATE_WIFI: u32 = 2;
    pub const ADD_OR_UPDATE_THREAD: u32 = 3;
    pub const CONNECT_NETWORK: u32 = 6;
}

pub mod operational_credentials {
    pub const ID: u32 = 0x003e;
    pub const NOCS: u32 = 0;
    pub const FABRICS: u32 = 1;
    pub const SUPPORTED_FABRICS: u32 = 2;
    pub const COMMISSIONED_FABRICS: u32 = 3;
    pub const CURRENT_FABRIC_INDEX: u32 = 5;
    pub const ATTESTATION_REQUEST: u32 = 0;
    pub const CERTIFICATE_CHAIN_REQUEST: u32 = 2;
    pub const CSR_REQUEST: u32 = 4;
    pub const ADD_NOC: u32 = 6;
    pub const UPDATE_FABRIC_LABEL: u32 = 9;
    pub const REMOVE_FABRIC: u32 = 10;
    pub const ADD_TRUSTED_ROOT_CERTIFICATE: u32 = 11;
}

pub mod admin_commissioning {
    pub const ID: u32 = 0x003c;
    pub const OPEN_COMMISSIONING_WINDOW: u32 = 0;
    pub const OPEN_BASIC_COMMISSIONING_WINDOW: u32 = 1;
    pub const REVOKE_COMMISSIONING: u32 = 2;
}

pub mod icd_management {
    pub const ID: u32 = 0x0046;
    pub const IDLE_MODE_DURATION: u32 = 0;
}

pub mod power_source {
    pub const ID: u32 = 0x002f;
    pub const FEATURE_WIRED: u64 = 0x01;
    pub const FEATURE_BATTERY: u64 = 0x02;
}

pub mod thread_diagnostics {
    pub const ID: u32 = 0x0035;
    pub const ROUTING_ROLE: u32 = 1;
    pub const SLEEPY_END_DEVICE: u64 = 2;
}

pub mod global {
    pub const GENERATED_COMMAND_LIST: u32 = 0xfff8;
    pub const ACCEPTED_COMMAND_LIST: u32 = 0xfff9;
    pub const EVENT_LIST: u32 = 0xfffa;
    pub const ATTRIBUTE_LIST: u32 = 0xfffb;
    pub const FEATURE_MAP: u32 = 0xfffc;
    pub const CLUSTER_REVISION: u32 = 0xfffd;
}

/// Device type ids the controller looks at.
pub mod device_type {
    pub const ROOT_NODE: u64 = 0x0016;
    pub const AGGREGATOR: u64 = 0x000e;
    pub const BRIDGED_NODE: u64 = 0x0013;
}
