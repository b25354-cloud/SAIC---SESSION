//! acp_shared — canonical types, storage key helpers, score formula,
//! and the WADK runtime shim used by every ACP applet.

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};

// ─────────────────────────────────────────────
// Primitive blockchain types
// ─────────────────────────────────────────────

pub type Address = [u8; 32];
pub type Hash    = [u8; 32];

// ─────────────────────────────────────────────
// Deterministic SHA-256 helpers
// ─────────────────────────────────────────────

pub fn sha256(data: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256_cat(a: &[u8], b: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

pub fn log_hash(
    prompt_hash:   &Hash,
    response_hash: &Hash,
    tool:          &str,
    output_hash:   &Hash,
) -> Hash {
    let mut h = Sha256::new();
    h.update(prompt_hash);
    h.update(response_hash);
    h.update(tool.as_bytes());
    h.update(output_hash);
    h.finalize().into()
}

// ─────────────────────────────────────────────
// Escrow state machine
// ─────────────────────────────────────────────

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
#[borsh(use_discriminant = true)]
pub enum EscrowStatus {
    Initiated = 0,
    Locked    = 1,
    Shipped   = 2,
    Verified  = 3,
    Released  = 4,
    Disputed  = 5,
    Resolved  = 6,
}

// ─────────────────────────────────────────────
// Commerce types
// ─────────────────────────────────────────────

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct Listing {
    pub listing_id:  Hash,
    pub seller:      Address,
    pub title:       String,
    pub description: String,
    pub price_wusd:  u64,
    pub created_at:  u64,
    pub active:      bool,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct Offer {
    pub offer_id:      Hash,
    pub listing_id:    Hash,
    pub buyer:         Address,
    pub offered_price: u64,
    pub message:       String,
    pub created_at:    u64,
    pub accepted:      bool,
}

// ─────────────────────────────────────────────
// Escrow record
// ─────────────────────────────────────────────

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct EscrowRecord {
    pub escrow_id:      Hash,
    pub listing_id:     Hash,
    pub offer_id:       Hash,
    pub buyer:          Address,
    pub seller:         Address,
    pub amount_wusd:    u64,
    pub status:         EscrowStatus,
    pub created_at:     u64,
    pub updated_at:     u64,
    pub shipment_proof: Option<Hash>,
    pub delivery_proof: Option<Hash>,
}

// ─────────────────────────────────────────────
// Arbitration types
// ─────────────────────────────────────────────

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
#[borsh(use_discriminant = true)]
pub enum DisputeStatus {
    Open     = 0,
    Assigned = 1,
    Resolved = 2,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
#[borsh(use_discriminant = true)]
pub enum DisputeOutcome {
    Pending     = 0,
    FavorBuyer  = 1,
    FavorSeller = 2,
    Split       = 3,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct DisputeCase {
    pub dispute_id:   Hash,
    pub escrow_id:    Hash,
    pub claimant:     Address,
    pub respondent:   Address,
    pub status:       DisputeStatus,
    pub outcome:      DisputeOutcome,
    pub arbitrator:   Option<Address>,
    pub summary_hash: Option<Hash>,
    pub opened_at:    u64,
    pub resolved_at:  Option<u64>,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct Evidence {
    pub dispute_id:    Hash,
    pub submitter:     Address,
    pub evidence_hash: Hash,
    pub submitted_at:  u64,
}

// ─────────────────────────────────────────────
// Reputation types
// ─────────────────────────────────────────────

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct ReputationRecord {
    pub address:            Address,
    pub score_milliunits:   i64,
    pub transactions_total: u64,
    pub disputes_filed:     u64,
    pub last_updated:       u64,
}

/// R = α·D − β·T − γ·F  (fixed-point milliunits, no floats)
pub fn compute_reputation_delta(
    delivery_score: i64,
    time_penalty:   i64,
    disputes_filed: i64,
) -> i64 {
    let alpha: i64 = 500;
    let beta:  i64 = 100;
    let gamma: i64 = 200;
    alpha * delivery_score - beta * time_penalty - gamma * disputes_filed
}

// ─────────────────────────────────────────────
// NFT types
// ─────────────────────────────────────────────

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct TransactionNft {
    pub nft_id:           Hash,
    pub buyer:            Address,
    pub seller:           Address,
    pub listing_id:       Hash,
    pub transaction_hash: Hash,
    pub delivery_proof:   Hash,
    pub minted_at:        u64,
}

// ─────────────────────────────────────────────
// Audit log types
// ─────────────────────────────────────────────

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct AuditLogEntry {
    pub log_id:           Hash,
    pub session_id:       Hash,
    pub agent_address:    Address,
    pub step_index:       u64,
    pub prompt_hash:      Hash,
    pub response_hash:    Hash,
    pub predicted_tool:   String,
    pub executed_tool:    String,
    pub output_hash:      Hash,
    pub termination_flag: bool,
    pub log_hash:         Hash,
    pub recorded_at:      u64,
}

// ─────────────────────────────────────────────
// Storage key helpers
// ─────────────────────────────────────────────

pub fn listing_key(id: &Hash) -> Vec<u8> {
    let mut k = b"listing:".to_vec(); k.extend_from_slice(id); k
}
pub fn offer_key(id: &Hash) -> Vec<u8> {
    let mut k = b"offer:".to_vec(); k.extend_from_slice(id); k
}
pub fn escrow_key(id: &Hash) -> Vec<u8> {
    let mut k = b"escrow:".to_vec(); k.extend_from_slice(id); k
}
pub fn dispute_key(id: &Hash) -> Vec<u8> {
    let mut k = b"dispute:".to_vec(); k.extend_from_slice(id); k
}
pub fn evidence_key(dispute_id: &Hash, submitter: &Address) -> Vec<u8> {
    let mut k = b"evidence:".to_vec();
    k.extend_from_slice(dispute_id);
    k.extend_from_slice(submitter);
    k
}
pub fn reputation_key(address: &Address) -> Vec<u8> {
    let mut k = b"reputation:".to_vec(); k.extend_from_slice(address); k
}
pub fn nft_key(id: &Hash) -> Vec<u8> {
    let mut k = b"nft:".to_vec(); k.extend_from_slice(id); k
}
pub fn audit_log_key(id: &Hash) -> Vec<u8> {
    let mut k = b"auditlog:".to_vec(); k.extend_from_slice(id); k
}

// ─────────────────────────────────────────────
// WADK Runtime abstraction
// ─────────────────────────────────────────────

#[derive(Clone, Debug)]
pub struct CallContext {
    pub caller:       Address,
    pub self_address: Address,
    pub timestamp:    u64,
    pub block_height: u64,
}

#[derive(Clone, Debug)]
pub struct AppletEvent {
    pub topic: String,
    pub data:  Vec<u8>,
}

pub trait WadkRuntime {
    fn context(&self)    -> &CallContext;
    fn storage_get(&self, key: &[u8]) -> Option<Vec<u8>>;
    fn storage_set(&mut self, key: &[u8], value: &[u8]);
    fn storage_delete(&mut self, key: &[u8]);
    fn emit_event(&mut self, event: AppletEvent);
    fn token_transfer_from(
        &mut self, from: &Address, to: &Address, amount: u64,
    ) -> Result<(), AcpError>;
    fn token_transfer(
        &mut self, from: &Address, to: &Address, amount: u64,
    ) -> Result<(), AcpError>;
    fn call_applet(
        &mut self, target: &Address, function: &str, params: &[u8],
    ) -> Result<Vec<u8>, AcpError>;
}

// ─────────────────────────────────────────────
// Error type
// ─────────────────────────────────────────────

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum AcpError {
    NotFound,
    AlreadyExists,
    Unauthorized,
    InvalidTransition,
    InsufficientFunds,
    Frozen,
    InvalidInput,
    CrossAppletCallFailed,
    SerializationError,
}

// ─────────────────────────────────────────────
// Serialization helpers
// ─────────────────────────────────────────────

pub fn serialize<T: BorshSerialize>(value: &T) -> Result<Vec<u8>, AcpError> {
    borsh::to_vec(value).map_err(|_| AcpError::SerializationError)
}

pub fn deserialize<T: BorshDeserialize>(bytes: &[u8]) -> Result<T, AcpError> {
    T::try_from_slice(bytes).map_err(|_| AcpError::SerializationError)
}

// ─────────────────────────────────────────────
// Weilliptic WASM runtime bridge
// ─────────────────────────────────────────────
//
// This module provides everything needed to satisfy the four mandatory
// platform exports (__new, __free, init, method_kind_data) and the
// per-method dispatch exports, without touching business logic.

pub mod wadk_runtime {
    use super::*;

    // ── Method kind constants ──────────────────────────────────────
    //
    // The platform expects a packed descriptor buffer from method_kind_data().
    // Layout (all little-endian):
    //
    //   [u32 count]  ( [u8 kind] [u32 name_len] [u8* name] ) × count
    //
    // kind = 0 → mutate  (reads and writes state, costs gas)
    // kind = 1 → query   (read-only, cheaper gas tier)

    pub const KIND_MUTATE: u8 = 0;
    pub const KIND_QUERY:  u8 = 1;

    /// One method descriptor entry.
    pub struct MethodDesc {
        pub kind: u8,
        pub name: &'static str,
    }

    /// Encode a slice of MethodDesc into the wire format expected by
    /// method_kind_data().  The returned Vec is written into WASM
    /// linear memory and a fat pointer is returned to the host.
    #[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
    pub struct MethodEntry {
        pub name: String,
        pub kind: u8,
    }

    #[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
    pub struct MethodRegistry {
        pub methods: Vec<MethodEntry>,
    }


    // OLD name kept as an alias so no call sites break
pub fn encode_method_kind_data(methods: &[MethodDesc]) -> Vec<u8> {
    let mut buf = Vec::new();
    // 4-byte little-endian count
    let count = methods.len() as u32;
    buf.extend_from_slice(&count.to_le_bytes());
    for m in methods {
        // 1-byte kind
        buf.push(m.kind);
        // 4-byte little-endian name length
        let name_bytes = m.name.as_bytes();
        let name_len = name_bytes.len() as u32;
        buf.extend_from_slice(&name_len.to_le_bytes());
        // name bytes
        buf.extend_from_slice(name_bytes);
    }
    buf
}

    // ── Linear-memory allocator ────────────────────────────────────
    //
    // __new and __free are the two allocator symbols the Weilliptic
    // host uses to hand byte buffers to/from WASM:
    //
    //   __new(size: u32) -> u32   allocate `size` bytes, return ptr
    //   __free(ptr: u32)          free a previously allocated buffer
    //
    // We use a trivially simple bump allocator backed by a static
    // arena.  In production the platform toolchain may substitute its
    // own allocator; this implementation satisfies the ABI contract.

    // 4 MB scratch arena — sufficient for all ACP payloads.
    const ARENA_SIZE: usize = 4 * 1024 * 1024;

    // Safety: WASM is single-threaded; no data races possible.
    static mut ARENA: [u8; ARENA_SIZE] = [0u8; ARENA_SIZE];
    static mut ARENA_OFFSET: usize = 0;

    /// Allocate `size` bytes from the static arena.
    /// Returns a raw pointer (as u32) into WASM linear memory.
    ///
    /// # Safety
    /// Called only from WASM single-threaded context.
    /*
    #[no_mangle]
    pub unsafe extern "C" fn __new(size: u32) -> u32 {
        let size = size as usize;
        // Align to 8 bytes for safe Borsh reads.
        let align  = 8usize;
        let offset = (ARENA_OFFSET + align - 1) & !(align - 1);
        if offset + size > ARENA_SIZE {
            // Out of arena — signal with null pointer; host will abort.
            return 0;
        }
        ARENA_OFFSET = offset + size;
        ARENA.as_ptr().add(offset) as u32
    }

    /// Free a previously allocated buffer.
    /// Our bump allocator does not reclaim individual slots; the host
    /// resets the applet instance after each call, so this is a no-op.
    ///
    /// # Safety
    /// Called only from WASM single-threaded context.
    #[no_mangle]
    pub unsafe extern "C" fn __free(_ptr: u32) {
        // Intentional no-op for bump allocator.
        // The host recycles the full WASM linear memory between calls.
    }
*/
    // ── Host import declarations ───────────────────────────────────
    //
    // The Weilliptic host injects these functions into the WASM import
    // namespace "env".  We declare them here so every applet can link
    // against them without repeating the extern block.

    #[cfg(target_arch = "wasm32")]
    extern "C" {
        /// Read storage value for `key_ptr/key_len`.
        /// Writes bytes into `out_ptr`; returns byte count, or u32::MAX
        /// if the key is absent.
        pub fn env_storage_get(
            key_ptr: u32, key_len: u32,
            out_ptr: u32, out_len: u32,
        ) -> u32;

        /// Write `val_len` bytes at `val_ptr` under the key at `key_ptr`.
        pub fn env_storage_set(
            key_ptr: u32, key_len: u32,
            val_ptr: u32, val_len: u32,
        );

        /// Delete the storage entry for `key_ptr/key_len`.
        pub fn env_storage_delete(key_ptr: u32, key_len: u32);

        /// Emit an event with topic string and data bytes.
        pub fn env_emit_event(
            topic_ptr: u32, topic_len: u32,
            data_ptr:  u32, data_len:  u32,
        );

        /// Transfer WUSD using transfer_from semantics.
        /// Returns 0 on success, non-zero on failure.
        pub fn env_token_transfer_from(
            from_ptr: u32, to_ptr: u32, amount: u64,
        ) -> u32;

        /// Transfer WUSD.
        /// Returns 0 on success, non-zero on failure.
        pub fn env_token_transfer(
            from_ptr: u32, to_ptr: u32, amount: u64,
        ) -> u32;

        /// Invoke a function on another applet.
        /// Writes response bytes into `out_ptr`; returns response byte count.
        pub fn env_call_applet(
            target_ptr:   u32, target_len:   u32,
            fn_ptr:       u32, fn_len:       u32,
            params_ptr:   u32, params_len:   u32,
            out_ptr:      u32, out_len:      u32,
        ) -> u32;

        /// Read the call context (caller, self, timestamp, block_height)
        /// as a Borsh-encoded CallContext into `out_ptr`.
        pub fn env_get_context(out_ptr: u32, out_len: u32) -> u32;
        pub fn __applet_alloc(size: u32) -> u32;
    }

    // ── HostRuntime — WadkRuntime backed by real host imports ─────

    /// Concrete WadkRuntime implementation used in WASM deployments.
    /// Each exported entrypoint instantiates one of these, calls the
    /// corresponding CommerceApplet (or other applet) method, then
    /// drops it.
    pub struct HostRuntime {
        ctx: CallContext,
    }

    // Buffer size for host ↔ WASM data exchange.
    const IO_BUF_SIZE: usize = 512 * 1024; // 512 KB

    impl HostRuntime {
        /// Build a HostRuntime by reading the current call context
        /// from the host.
        ///
        /// # Safety
        /// Must be called from within an exported WASM entrypoint.
        #[cfg(target_arch = "wasm32")]
        pub unsafe fn from_host() -> Self {
            // Allocate a scratch buffer for context bytes.
            let buf_ptr = __applet_alloc(IO_BUF_SIZE as u32);
            let len = env_get_context(buf_ptr, IO_BUF_SIZE as u32);
            let slice = core::slice::from_raw_parts(buf_ptr as *const u8, len as usize);
            let ctx: CallContext =
                CallContext::try_from_slice(slice).expect("invalid context");
            HostRuntime { ctx }
        }

        /// Stub used when compiling for the host (tests / native build).
        #[cfg(not(target_arch = "wasm32"))]
        pub fn from_host() -> Self {
            HostRuntime {
                ctx: CallContext {
                    caller:       [0u8; 32],
                    self_address: [0u8; 32],
                    timestamp:    0,
                    block_height: 0,
                },
            }
        }

        /// Write `bytes` into WASM linear memory and return (ptr, len).
        ///
        /// # Safety
        /// `bytes` must outlive the returned pointer within the call frame.
        #[cfg(target_arch = "wasm32")]
        unsafe fn write_bytes(bytes: &[u8]) -> u32 {
            let ptr = __applet_alloc(bytes.len() as u32);
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                ptr as *mut u8,
                bytes.len(),
            );
            ptr
        }
    }

    // Make CallContext Borsh-deserializable from host output.
    impl BorshDeserialize for CallContext {
        fn deserialize_reader<R: borsh::io::Read>(
            reader: &mut R,
        ) -> borsh::io::Result<Self> {
            let caller       = <[u8; 32]>::deserialize_reader(reader)?;
            let self_address = <[u8; 32]>::deserialize_reader(reader)?;
            let timestamp    = u64::deserialize_reader(reader)?;
            let block_height = u64::deserialize_reader(reader)?;
            Ok(CallContext { caller, self_address, timestamp, block_height })
        }
    }

    impl BorshSerialize for CallContext {
        fn serialize<W: borsh::io::Write>(&self, writer: &mut W) -> borsh::io::Result<()> {
            self.caller.serialize(writer)?;
            self.self_address.serialize(writer)?;
            self.timestamp.serialize(writer)?;
            self.block_height.serialize(writer)?;
            Ok(())
        }
    }

    impl WadkRuntime for HostRuntime {
        fn context(&self) -> &CallContext {
            &self.ctx
        }

        #[cfg(target_arch = "wasm32")]
        fn storage_get(&self, key: &[u8]) -> Option<Vec<u8>> {
            unsafe {
                let key_ptr = Self::write_bytes(key);
                let out_ptr = __applet_alloc(IO_BUF_SIZE as u32);
                let len = env_storage_get(
                    key_ptr, key.len() as u32,
                    out_ptr, IO_BUF_SIZE as u32,
                );
                if len == u32::MAX {
                    None
                } else {
                    let slice = core::slice::from_raw_parts(
                        out_ptr as *const u8, len as usize,
                    );
                    Some(slice.to_vec())
                }
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        fn storage_get(&self, _key: &[u8]) -> Option<Vec<u8>> { None }

        #[cfg(target_arch = "wasm32")]
        fn storage_set(&mut self, key: &[u8], value: &[u8]) {
            unsafe {
                let key_ptr = Self::write_bytes(key);
                let val_ptr = Self::write_bytes(value);
                env_storage_set(
                    key_ptr, key.len() as u32,
                    val_ptr, value.len() as u32,
                );
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        fn storage_set(&mut self, _key: &[u8], _value: &[u8]) {}

        #[cfg(target_arch = "wasm32")]
        fn storage_delete(&mut self, key: &[u8]) {
            unsafe {
                let key_ptr = Self::write_bytes(key);
                env_storage_delete(key_ptr, key.len() as u32);
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        fn storage_delete(&mut self, _key: &[u8]) {}

        #[cfg(target_arch = "wasm32")]
        fn emit_event(&mut self, event: AppletEvent) {
            unsafe {
                let topic_ptr = Self::write_bytes(event.topic.as_bytes());
                let data_ptr  = Self::write_bytes(&event.data);
                env_emit_event(
                    topic_ptr, event.topic.len() as u32,
                    data_ptr,  event.data.len()   as u32,
                );
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        fn emit_event(&mut self, _event: AppletEvent) {}

        #[cfg(target_arch = "wasm32")]
        fn token_transfer_from(
            &mut self,
            from:   &Address,
            to:     &Address,
            amount: u64,
        ) -> Result<(), AcpError> {
            unsafe {
                let from_ptr = Self::write_bytes(from);
                let to_ptr   = Self::write_bytes(to);
                match env_token_transfer_from(from_ptr, to_ptr, amount) {
                    0 => Ok(()),
                    _ => Err(AcpError::InsufficientFunds),
                }
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        fn token_transfer_from(
            &mut self, _from: &Address, _to: &Address, _amount: u64,
        ) -> Result<(), AcpError> { Ok(()) }

        #[cfg(target_arch = "wasm32")]
        fn token_transfer(
            &mut self,
            from:   &Address,
            to:     &Address,
            amount: u64,
        ) -> Result<(), AcpError> {
            unsafe {
                let from_ptr = Self::write_bytes(from);
                let to_ptr   = Self::write_bytes(to);
                match env_token_transfer(from_ptr, to_ptr, amount) {
                    0 => Ok(()),
                    _ => Err(AcpError::InsufficientFunds),
                }
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        fn token_transfer(
            &mut self, _from: &Address, _to: &Address, _amount: u64,
        ) -> Result<(), AcpError> { Ok(()) }

        #[cfg(target_arch = "wasm32")]
        fn call_applet(
            &mut self,
            target:   &Address,
            function: &str,
            params:   &[u8],
        ) -> Result<Vec<u8>, AcpError> {
            unsafe {
                let tgt_ptr  = Self::write_bytes(target);
                let fn_ptr   = Self::write_bytes(function.as_bytes());
                let prm_ptr  = Self::write_bytes(params);
                let out_ptr = __applet_alloc(IO_BUF_SIZE as u32);
                let len = env_call_applet(
                    tgt_ptr,  target.len()   as u32,
                    fn_ptr,   function.len()  as u32,
                    prm_ptr,  params.len()    as u32,
                    out_ptr,  IO_BUF_SIZE     as u32,
                );
                if len == u32::MAX {
                    Err(AcpError::CrossAppletCallFailed)
                } else {
                    let slice = core::slice::from_raw_parts(
                        out_ptr as *const u8, len as usize,
                    );
                    Ok(slice.to_vec())
                }
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        fn call_applet(
            &mut self, _target: &Address, _fn: &str, _params: &[u8],
        ) -> Result<Vec<u8>, AcpError> { Ok(vec![0u8; 32]) }
    }

    // ── Dispatch helpers ───────────────────────────────────────────
    //
    // These two functions are called at the top and bottom of every
    // exported entrypoint to convert between the host's fat-pointer
    // convention and Rust slices.

    /// Read a host-supplied input buffer.
    ///
    /// The host writes Borsh-encoded params into WASM memory before
    /// calling an entrypoint.  The entrypoint receives (ptr, len) as
    /// i32 arguments (matching the WASM i32 value type).
    ///
    /// # Safety
    /// `ptr` must point to at least `len` valid bytes in linear memory.
    pub unsafe fn read_input(ptr: u32, len: u32) -> &'static [u8] {
        core::slice::from_raw_parts(ptr as *const u8, len as usize)
    }

    /// Write an output buffer into WASM linear memory.
    ///
    /// Returns the (ptr, len) pair encoded as a single u64 so that
    /// the host can recover both values from the i64 return value of
    /// an exported function.
    ///
    /// Encoding:  high 32 bits = ptr,  low 32 bits = len.
    ///
    /// # Safety
    /// Uses the bump allocator; valid for the lifetime of the call.
    pub unsafe fn write_output(data: &[u8]) -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        let ptr = __applet_alloc(data.len() as u32);
        core::ptr::copy_nonoverlapping(data.as_ptr(), ptr as *mut u8, data.len());
        ((ptr as u64) << 32) | (data.len() as u64)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        // Native stub — leak the buffer and return its pointer for testing
        let mut boxed = data.to_vec().into_boxed_slice();
        let ptr = boxed.as_mut_ptr();
        let len = boxed.len();
        std::mem::forget(boxed);
        ((ptr as u64) << 32) | (len as u64)
    }
}

    /// Encode an AcpError as a Borsh byte vec so it can be returned
    /// through write_output on the error path.
    pub fn encode_error(e: AcpError) -> Vec<u8> {
        // Error envelope: [0xFF] ++ borsh(AcpError)
        // The host distinguishes success from error by the leading byte.
        let mut buf = vec![0xFF_u8];
        buf.extend_from_slice(&borsh::to_vec(&e).unwrap_or_default());
        buf
    }

    /// Encode a successful result payload.
    /// Success envelope: [0x00] ++ payload
    pub fn encode_ok(payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(1 + payload.len());
        buf.push(0x00_u8);
        buf.extend_from_slice(payload);
        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wadk_runtime::{encode_method_kind_data, MethodDesc, KIND_MUTATE, KIND_QUERY};

    static TEST_METHODS: &[MethodDesc] = &[
        MethodDesc { kind: KIND_MUTATE, name: "create_listing" },
        MethodDesc { kind: KIND_MUTATE, name: "update_price"   },
        MethodDesc { kind: KIND_MUTATE, name: "deactivate"     },
        MethodDesc { kind: KIND_MUTATE, name: "submit_offer"   },
        MethodDesc { kind: KIND_MUTATE, name: "accept_offer"   },
        MethodDesc { kind: KIND_MUTATE, name: "reject_offer"   },
        MethodDesc { kind: KIND_QUERY,  name: "get_listing"    },
        MethodDesc { kind: KIND_QUERY,  name: "get_offer"      },
    ];

    #[test]
    fn print_method_kind_data_bytes() {
        let buf = encode_method_kind_data(TEST_METHODS);
        println!("len = {}", buf.len());
        println!("hex = {}", buf.iter().map(|b| format!("{:02x}", b)).collect::<String>());
        // First 4 bytes should be count = 8 in little-endian: 08 00 00 00
        assert_eq!(&buf[0..4], &[8, 0, 0, 0], "count prefix wrong");
        // 5th byte should be kind of first method = 0 (MUTATE)
        assert_eq!(buf[4], 0, "first method kind wrong");
        // bytes 5-8 should be name length of "create_listing" = 14
        assert_eq!(&buf[5..9], &[14, 0, 0, 0], "first name len wrong");
        // bytes 9-22 should be "create_listing"
        assert_eq!(&buf[9..23], b"create_listing", "first name wrong");
    }
}