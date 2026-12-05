//! Harness for `execute_from_buffer` (docs/EXEC-FROM-BUFFER.md): action
//! buffer instructions, the upload as a wallet would send it, and v0
//! transactions with address lookup tables for the final transaction.
//!
//! As in `lib.rs`, encodings are recomputed from the spec, not imported.

use litesvm::types::{FailedTransactionMetadata, TransactionMetadata};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::{v0, AddressLookupTableAccount, Message, VersionedMessage};
use solana_signer::Signer;
use solana_transaction::versioned::VersionedTransaction;
use solana_transaction::Transaction;

use crate::*;

/// ComputeBudget `SetComputeUnitPrice(micro_lamports)`.
pub fn cu_price(micro_lamports: u64) -> Instruction {
    let mut data = vec![3u8];
    data.extend_from_slice(&micro_lamports.to_le_bytes());
    Instruction { program_id: COMPUTE_BUDGET_ID, accounts: vec![], data }
}

/// The two ComputeBudget instructions every wallet transaction carries
/// (wallet `buildExecuteBundle`: limit + price), so the chunk sizes measured
/// here are the ones a real client can use.
pub fn budget(units: u32) -> Vec<Instruction> {
    vec![cu_limit(units), cu_price(1)]
}

/// Serialized size of a legacy transaction.
pub fn legacy_size(tx: &Transaction) -> usize {
    bincode::serialize(tx).unwrap().len()
}

/// Serialized size of a versioned transaction.
pub fn versioned_size(tx: &VersionedTransaction) -> usize {
    bincode::serialize(tx).unwrap().len()
}

/// Upload statistics of one action buffer.
#[derive(Debug, Clone, Copy)]
pub struct ActionUpload {
    pub buffer: Address,
    /// Transactions sent (the first one also opens the buffer).
    pub txs: usize,
    /// Payload bytes in the first (open + write) transaction.
    pub first_chunk: usize,
    /// Payload bytes per later write transaction.
    pub chunk: usize,
    /// Largest serialized transaction of the upload.
    pub max_tx_size: usize,
}

impl Env {
    /// `open_action_buffer(payload_len u32)`: `[writer (S, W), state, action_buffer (W), system_program]`.
    pub fn ix_open_action_buffer(state: &Address, writer: &Address, payload_len: u32) -> Instruction {
        let mut data = ix_discriminator("open_action_buffer").to_vec();
        data.extend_from_slice(&payload_len.to_le_bytes());
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(*writer, true),
                AccountMeta::new_readonly(*state, false),
                AccountMeta::new(action_buffer_pda(state, writer).0, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM_ID, false),
            ],
            data,
        }
    }

    /// `write_action_buffer(offset u32, chunk Vec<u8>)`: `[writer (S), action_buffer (W)]`.
    pub fn ix_write_action_buffer(writer: &Address, buffer: &Address, offset: u32, chunk: &[u8]) -> Instruction {
        let mut data = ix_discriminator("write_action_buffer").to_vec();
        data.extend_from_slice(&offset.to_le_bytes());
        data.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        data.extend_from_slice(chunk);
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new_readonly(*writer, true), AccountMeta::new(*buffer, false)],
            data,
        }
    }

    /// `close_action_buffer`: `[writer (S, W), action_buffer (W)]`.
    pub fn ix_close_action_buffer(writer: &Address, buffer: &Address) -> Instruction {
        Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(*writer, true), AccountMeta::new(*buffer, false)],
            data: ix_discriminator("close_action_buffer").to_vec(),
        }
    }

    /// `execute_from_buffer(deadline)`: `[state (W), authority, sig_buffer, action_buffer, executor (S)]`,
    /// then `remaining_accounts` exactly as for `execute`.
    pub fn ix_execute_from_buffer(
        state: &Address,
        sig_buffer: &Address,
        action_buffer: &Address,
        executor: &Address,
        deadline: i64,
        ixs: &[CpiInstruction],
    ) -> Instruction {
        let mut data = ix_discriminator("execute_from_buffer").to_vec();
        data.extend_from_slice(&deadline.to_le_bytes());
        let authority = authority_pda(state).0;
        let mut accounts = vec![
            AccountMeta::new(*state, false),
            AccountMeta::new_readonly(authority, false),
            AccountMeta::new_readonly(*sig_buffer, false),
            AccountMeta::new_readonly(*action_buffer, false),
            AccountMeta::new_readonly(*executor, true),
        ];
        for ix in ixs {
            accounts.push(AccountMeta::new_readonly(Address::from(ix.program_id), false));
            for m in &ix.accounts {
                let key = Address::from(m.pubkey);
                accounts.push(AccountMeta { pubkey: key, is_signer: m.is_signer && key != authority, is_writable: m.is_writable });
            }
        }
        Instruction { program_id: PROGRAM_ID, accounts, data }
    }

    /// Largest chunk `n` for which `make(n)` (a transaction signed by `who`) fits in a packet.
    fn max_chunk(&self, who: &Keypair, make: &dyn Fn(usize) -> Vec<Instruction>) -> usize {
        let (mut lo, mut hi) = (0usize, PACKET_DATA_SIZE);
        while lo < hi {
            let mid = (lo + hi + 1) / 2;
            if legacy_size(&self.build_tx_as(who, &make(mid))) <= PACKET_DATA_SIZE {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        lo
    }

    /// Opens `writer`'s action buffer for `payload` and uploads it the way a
    /// wallet would: every transaction carries SetComputeUnitLimit +
    /// SetComputeUnitPrice, the first one opens the buffer and writes the
    /// first chunk, the rest are full-size writes. `writer` pays. Each
    /// transaction is asserted to fit in 1,232 bytes.
    pub fn upload_action(&mut self, state: &Address, writer: &Keypair, payload: &[u8]) -> ActionUpload {
        let w = writer.pubkey();
        let (buffer, _) = action_buffer_pda(state, &w);
        let len = payload.len() as u32;
        let first_chunk = self.max_chunk(writer, &|n| {
            let mut v = budget(40_000);
            v.push(Self::ix_open_action_buffer(state, &w, len));
            v.push(Self::ix_write_action_buffer(&w, &buffer, 0, &vec![0u8; n]));
            v
        });
        let chunk = self.max_chunk(writer, &|n| {
            let mut v = budget(10_000);
            v.push(Self::ix_write_action_buffer(&w, &buffer, u32::MAX, &vec![0u8; n]));
            v
        });
        let mut txs = 0;
        let mut max_tx_size = 0;
        let mut off = 0usize;
        while off < payload.len() || txs == 0 {
            let mut ixs;
            let end;
            if txs == 0 {
                end = payload.len().min(first_chunk);
                ixs = budget(40_000);
                ixs.push(Self::ix_open_action_buffer(state, &w, len));
            } else {
                end = payload.len().min(off + chunk);
                ixs = budget(10_000);
            }
            ixs.push(Self::ix_write_action_buffer(&w, &buffer, off as u32, &payload[off..end]));
            self.svm.expire_blockhash();
            let tx = self.build_tx_as(writer, &ixs);
            let size = legacy_size(&tx);
            assert!(size <= PACKET_DATA_SIZE, "action upload tx is {size} bytes > {PACKET_DATA_SIZE}");
            max_tx_size = max_tx_size.max(size);
            ok(self.svm.send_transaction(tx));
            txs += 1;
            off = end;
        }
        ActionUpload { buffer, txs, first_chunk, chunk, max_tx_size }
    }

    /// Installs an address lookup table holding `addresses` (active, never
    /// deactivated, extended at slot 0) and returns it for message compilation.
    /// The clock must be past slot 0 for the addresses to be usable.
    pub fn add_lookup_table(&mut self, addresses: &[Address]) -> AddressLookupTableAccount {
        let key = Address::new_unique();
        // bincode(ProgramState::LookupTable(LookupTableMeta)) padded to 56 bytes, then the addresses.
        let mut data = Vec::with_capacity(56 + 32 * addresses.len());
        data.extend_from_slice(&1u32.to_le_bytes()); // ProgramState::LookupTable
        data.extend_from_slice(&u64::MAX.to_le_bytes()); // deactivation_slot: active
        data.extend_from_slice(&0u64.to_le_bytes()); // last_extended_slot
        data.push(0); // last_extended_slot_start_index
        data.push(1); // authority: Some
        data.extend_from_slice(self.payer.pubkey().as_ref());
        data.extend_from_slice(&[0u8; 2]); // _padding
        assert_eq!(data.len(), 56);
        for a in addresses {
            data.extend_from_slice(a.as_ref());
        }
        let lamports = self.svm.minimum_balance_for_rent_exemption(data.len());
        self.svm
            .set_account(key, Account { lamports, data, owner: ALT_PROGRAM_ID, executable: false, rent_epoch: 0 })
            .unwrap();
        AddressLookupTableAccount { key, addresses: addresses.to_vec() }
    }

    /// Builds a v0 transaction (payer = `fee_payer`, signed by `signers`, which must include it).
    pub fn build_v0(
        &self,
        fee_payer: &Keypair,
        ixs: &[Instruction],
        signers: &[&Keypair],
        tables: &[AddressLookupTableAccount],
    ) -> VersionedTransaction {
        let msg = v0::Message::try_compile(&fee_payer.pubkey(), ixs, tables, self.svm.latest_blockhash()).expect("compile v0");
        VersionedTransaction::try_new(VersionedMessage::V0(msg), signers).expect("sign v0")
    }

    /// Sends a v0 transaction; returns the result and its serialized size.
    pub fn send_v0(
        &mut self,
        fee_payer: &Keypair,
        ixs: &[Instruction],
        signers: &[&Keypair],
        tables: &[AddressLookupTableAccount],
    ) -> (Result<TransactionMetadata, FailedTransactionMetadata>, usize) {
        self.svm.expire_blockhash();
        let tx = self.build_v0(fee_payer, ixs, signers, tables);
        let size = versioned_size(&tx);
        (self.svm.send_transaction(tx), size)
    }

    /// Serialized size of the same instructions as a legacy transaction (may exceed the packet limit).
    pub fn legacy_size_of(&self, fee_payer: &Keypair, ixs: &[Instruction]) -> usize {
        let msg = Message::new(ixs, Some(&fee_payer.pubkey()));
        let tx = Transaction::new_unsigned(msg);
        // Unsigned: placeholder signatures already have their final 64-byte size.
        legacy_size(&tx)
    }
}
