import { invoke } from "@tauri-apps/api/core";

export type WalletStatus =
  | { stage: "new" }
  | { stage: "pending"; did: string }
  | { stage: "enrolled"; did: string };

export interface RecoveryDetails {
  did: string;
  phrase: string;
}

export function walletStatus(): Promise<WalletStatus> {
  return invoke<WalletStatus>("wallet_status");
}

export function prepareWallet(): Promise<RecoveryDetails> {
  return invoke<RecoveryDetails>("prepare_wallet");
}

export function enrollWallet(): Promise<WalletStatus> {
  return invoke<WalletStatus>("enroll_wallet");
}
