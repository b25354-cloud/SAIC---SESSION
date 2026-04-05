//! audit_applet — on-chain AI reasoning logs with Weilliptic runtime wrapper.
// ── Allocator symbols required by Weilliptic host ──────────────
#![no_std]
extern crate alloc;
use alloc::{string::String, vec, vec::Vec};

static mut _ARENA: [u8; 4 * 1024 * 1024] = [0u8; 4 * 1024 * 1024];
static mut _OFFSET: usize = 0;

unsafe fn _bump(size: usize) -> u32 {
    let align  = 8usize;
    let offset = (_OFFSET + align - 1) & !(align - 1);
    if offset + size > 4 * 1024 * 1024 { return 0; }
    _OFFSET = offset + size;
    _ARENA.as_ptr().add(offset) as u32
}

#[no_mangle]
pub unsafe extern "C" fn __new(size: u32) -> u32 { _bump(size as usize) }

#[no_mangle]
pub unsafe extern "C" fn __free(_ptr: u32) {}

#[no_mangle]
pub unsafe extern "C" fn __applet_alloc(size: u32) -> u32 { _bump(size as usize) }

use acp_shared::{
    audit_log_key, deserialize, log_hash, serialize, sha256,
    AcpError, Address, AppletEvent, AuditLogEntry, Hash, WadkRuntime,
    wadk_runtime::{
        encode_error, encode_method_kind_data, encode_ok,
        HostRuntime, MethodDesc, KIND_MUTATE, KIND_QUERY,
        read_input, write_output,
    },
};
use borsh::{BorshDeserialize, BorshSerialize};

// ═══════════════════════════════════════════════════════════════════
// ── EXISTING BUSINESS LOGIC (unchanged) ────────────────────────────
// ═══════════════════════════════════════════════════════════════════

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct RecordStepParams {
    pub session_id:       Hash,
    pub step_index:       u64,
    pub prompt_hash:      Hash,
    pub response_hash:    Hash,
    pub predicted_tool:   String,
    pub executed_tool:    String,
    pub output_hash:      Hash,
    pub termination_flag: bool,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct GetLogEntryParams {
    pub log_id: Hash,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct AgentLoopTick {
    pub state_hash:      Hash,
    pub prompt_hash:     Hash,
    pub response_hash:   Hash,
    pub predicted_tool:  String,
    pub validated:       bool,
    pub executed_tool:   String,
    pub output_hash:     Hash,
    pub next_state_hash: Hash,
    pub terminated:      bool,
}

impl AgentLoopTick {
    pub fn tick_hash(&self) -> Hash {
        let mut data = Vec::new();
        data.extend_from_slice(&self.state_hash);
        data.extend_from_slice(&self.prompt_hash);
        data.extend_from_slice(&self.response_hash);
        data.extend_from_slice(self.executed_tool.as_bytes());
        data.extend_from_slice(&self.output_hash);
        sha256(&data)
    }

    pub fn to_record_params(&self, session_id: Hash, step_index: u64) -> RecordStepParams {
        RecordStepParams {
            session_id,
            step_index,
            prompt_hash:      self.prompt_hash,
            response_hash:    self.response_hash,
            predicted_tool:   self.predicted_tool.clone(),
            executed_tool:    self.executed_tool.clone(),
            output_hash:      self.output_hash,
            termination_flag: self.terminated,
        }
    }
}

pub struct AuditApplet;

impl AuditApplet {
    pub fn record_step<R: WadkRuntime>(
        rt: &mut R,
        params: RecordStepParams,
    ) -> Result<Hash, AcpError> {
        let ctx = rt.context().clone();

        let computed_log_hash = log_hash(
            &params.prompt_hash,
            &params.response_hash,
            &params.executed_tool,
            &params.output_hash,
        );

        let mut seed = Vec::new();
        seed.extend_from_slice(&params.session_id);
        seed.extend_from_slice(&params.step_index.to_le_bytes());
        seed.extend_from_slice(&computed_log_hash);
        let log_id = sha256(&seed);

        if rt.storage_get(&audit_log_key(&log_id)).is_some() {
            return Ok(log_id);
        }

        let entry = AuditLogEntry {
            log_id,
            session_id:       params.session_id,
            agent_address:    ctx.caller,
            step_index:       params.step_index,
            prompt_hash:      params.prompt_hash,
            response_hash:    params.response_hash,
            predicted_tool:   params.predicted_tool,
            executed_tool:    params.executed_tool,
            output_hash:      params.output_hash,
            termination_flag: params.termination_flag,
            log_hash:         computed_log_hash,
            recorded_at:      ctx.timestamp,
        };

        rt.storage_set(&audit_log_key(&log_id), &serialize(&entry)?);
        rt.emit_event(AppletEvent {
            topic: "audit_step_recorded".into(),
            data:  serialize(&entry)?,
        });
        Ok(log_id)
    }

    pub fn get_log_entry<R: WadkRuntime>(
        rt: &R,
        params: GetLogEntryParams,
    ) -> Result<AuditLogEntry, AcpError> {
        let bytes = rt
            .storage_get(&audit_log_key(&params.log_id))
            .ok_or(AcpError::NotFound)?;
        deserialize(&bytes)
    }
}

// ═══════════════════════════════════════════════════════════════════
// ── WEILLIPTIC RUNTIME WRAPPER ─────────────────────────────────────
// ═══════════════════════════════════════════════════════════════════

static METHODS: &[MethodDesc] = &[
    MethodDesc { kind: KIND_MUTATE, name: "record_step"    },
    MethodDesc { kind: KIND_QUERY,  name: "get_log_entry"  },
];

#[no_mangle]
pub unsafe extern "C" fn init() {}

#[no_mangle]
pub unsafe extern "C" fn method_kind_data() -> u64 {
    write_output(&encode_method_kind_data(METHODS))
}

#[no_mangle]
pub unsafe extern "C" fn record_step(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: RecordStepParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let mut rt = HostRuntime::from_host();
    let encoded = match AuditApplet::record_step(&mut rt, params) {
        Ok(hash) => encode_ok(&hash),
        Err(e)   => encode_error(e),
    };
    write_output(&encoded)
}

#[no_mangle]
pub unsafe extern "C" fn get_log_entry(ptr: u32, len: u32) -> u64 {
    let input = read_input(ptr, len);
    let params: GetLogEntryParams = match deserialize(input) {
        Ok(p)  => p,
        Err(e) => return write_output(&encode_error(e)),
    };
    let rt = HostRuntime::from_host();
    let encoded = match AuditApplet::get_log_entry(&rt, params) {
        Ok(entry) => match serialize(&entry) {
            Ok(b)  => encode_ok(&b),
            Err(e) => encode_error(e),
        },
        Err(e) => encode_error(e),
    };
    write_output(&encoded)
}