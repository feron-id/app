import React from "react";
import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import "open-props/style";
import "./style.css";
import { Credentials } from "./credentials";
import { enrollWallet, prepareWallet, walletStatus } from "./wallet";
import type { RecoveryDetails, WalletStatus } from "./wallet";

function Wallet() {
  const [wallet, setWallet] = useState<WalletStatus | null>(null);
  const [recovery, setRecovery] = useState<RecoveryDetails | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    refresh();
  }, []);

  async function refresh() {
    setBusy(true);
    setError("");
    try {
      setWallet(await walletStatus());
    } catch (failure) {
      setError(String(failure));
    } finally {
      setBusy(false);
    }
  }

  async function createWallet() {
    setBusy(true);
    setError("");
    try {
      setRecovery(await prepareWallet());
    } catch (failure) {
      setError(String(failure));
    } finally {
      setBusy(false);
    }
  }

  async function enroll() {
    setBusy(true);
    setError("");
    try {
      setWallet(await enrollWallet());
      setRecovery(null);
    } catch (failure) {
      setError(String(failure));
      try {
        const status = await walletStatus();
        if (status.stage !== "new") {
          setWallet(status);
          setRecovery(null);
        }
      } catch {
        // Keep the current view and the original enrollment error.
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <main>
      {recovery ? (
        <section aria-labelledby="recovery-heading">
          <h1 id="recovery-heading">Save your recovery details</h1>
          <p>Keep your DID and recovery phrase together. Keep the phrase private. You’ll need both to recover your wallet.</p>
          <div className="identity">
            <span>Your DID</span>
            <code>{recovery.did}</code>
          </div>
          <ol className="words" aria-label="Recovery phrase">
            {recovery.phrase.split(" ").map((word, index) => (
              <li key={index}>{word}</li>
            ))}
          </ol>
          <label className="confirmation">
            <input type="checkbox" checked={saved} onChange={(event) => setSaved(event.target.checked)} />
            I saved my DID and recovery phrase.
          </label>
          <button disabled={busy || !saved} onClick={enroll}>Register and enroll</button>
        </section>
      ) : wallet?.stage === "enrolled" ? (
        <section className="wallet-home" aria-label="Your wallet">
          <WalletIdentity did={wallet.did} onCopyError={setError} />
          <Credentials />
        </section>
      ) : wallet?.stage === "pending" ? (
        <section aria-labelledby="pending-heading">
          <h1 id="pending-heading">Finish setting up</h1>
          <p>Resume registering your DID and enrolling this device.</p>
          <div className="identity">
            <span>Your DID</span>
            <code>{wallet.did}</code>
          </div>
          <button disabled={busy} onClick={enroll}>Resume setup</button>
        </section>
      ) : wallet ? (
        <section aria-labelledby="setup-heading">
          <h1 id="setup-heading">Set up your wallet</h1>
          <p>Create your DID and enroll this phone to hold and present credentials.</p>
          <button disabled={busy} onClick={createWallet}>Create wallet</button>
        </section>
      ) : !busy ? (
        <button onClick={refresh}>Retry</button>
      ) : null}
      {busy && <p role="status">Working…</p>}
      {error && <p className="error" role="alert">{error}</p>}
    </main>
  );
}

function WalletIdentity({ did, onCopyError }: { did: string; onCopyError: (message: string) => void }) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const timeout = window.setTimeout(() => setCopied(false), 1800);
    return () => window.clearTimeout(timeout);
  }, [copied]);

  async function copy() {
    onCopyError("");
    try {
      await copyDid(did);
      setCopied(true);
    } catch {
      setCopied(false);
      onCopyError("Couldn’t copy your DID.");
    }
  }

  return (
    <div className="wallet-identity">
      <span className="identity-label">Your identity</span>
      <span className="identity-preview">
        {did.length > 28 ? `${did.slice(0, 18)}…${did.slice(-8)}` : did}
      </span>
      <button
        type="button"
        className="identity-copy"
        aria-label={copied ? "DID copied" : "Copy DID"}
        title={copied ? "DID copied" : "Copy DID"}
        onClick={copy}
      >
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          {copied ? <path d="m5 12 4 4L19 6" /> : (
            <>
              <rect x="8" y="8" width="12" height="12" rx="2" />
              <path d="M16 4H6a2 2 0 0 0-2 2v10" />
            </>
          )}
        </svg>
      </button>
    </div>
  );
}

async function copyDid(did: string) {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(did);
      return;
    } catch {
      // Some WebViews deny the Clipboard API.
    }
  }

  const focused = document.activeElement;
  const field = document.createElement("textarea");
  field.value = did;
  field.readOnly = true;
  field.style.cssText = "position:fixed;inline-size:1px;block-size:1px;opacity:0";
  document.body.append(field);
  try {
    field.select();
    field.setSelectionRange(0, did.length);
    if (!document.execCommand("copy")) throw new Error("Clipboard unavailable");
  } finally {
    field.remove();
    if (focused instanceof HTMLElement) focused.focus({ preventScroll: true });
  }
}

const root = document.getElementById("root");
if (!root) throw new Error("Missing wallet root element");
createRoot(root).render(<Wallet />);
