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
  const [activity, setActivity] = useState<"checking" | "creating" | "enrolling" | null>("checking");
  const [error, setError] = useState("");

  useEffect(() => {
    refresh();
  }, []);

  async function refresh() {
    setActivity("checking");
    setError("");
    try {
      const status = await walletStatus();
      setWallet(status);
      if (status.stage === "pending") await enroll();
    } catch (failure) {
      setError(String(failure));
    } finally {
      setActivity(null);
    }
  }

  async function createWallet() {
    setActivity("creating");
    setError("");
    try {
      setRecovery(await prepareWallet());
    } catch (failure) {
      setError(String(failure));
    } finally {
      setActivity(null);
    }
  }

  async function enroll() {
    setActivity("enrolling");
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
      setActivity(null);
    }
  }

  return (
    <main className={wallet?.stage === "enrolled" ? undefined : "onboarding"}>
      {activity ? (
        <SetupProgress activity={activity} />
      ) : recovery ? (
        <section className="onboarding-card" aria-labelledby="recovery-heading">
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
          <button disabled={!saved} onClick={enroll}>{error ? "Try again" : "Register and enroll"}</button>
        </section>
      ) : wallet?.stage === "enrolled" ? (
        <section className="wallet-home" aria-label="Your wallet">
          <WalletIdentity did={wallet.did} onCopyError={setError} />
          <Credentials />
        </section>
      ) : wallet?.stage === "pending" ? (
        <section className="onboarding-card onboarding-card--centered" aria-labelledby="pending-heading">
          <SetupMark />
          <h1 id="pending-heading">Finish setting up</h1>
          <p>Continue registering your DID and enrolling this phone.</p>
          <button onClick={enroll}>Try again</button>
        </section>
      ) : wallet ? (
        <section className="onboarding-card onboarding-card--centered" aria-labelledby="setup-heading">
          <SetupMark />
          <h1 id="setup-heading">Create your wallet</h1>
          <p>Create your DID and enroll this phone to hold and present credentials.</p>
          <button onClick={createWallet}>Create wallet</button>
        </section>
      ) : (
        <button onClick={refresh}>Retry</button>
      )}
      {error && <p className="error" role="alert">{error}</p>}
    </main>
  );
}

function SetupProgress({ activity }: { activity: "checking" | "creating" | "enrolling" }) {
  return (
    <section className="onboarding-card onboarding-card--centered setup-progress" role="status">
      <SetupMark spinning />
      <h1>{activity === "checking" ? "Opening your wallet" : "Setting up your wallet"}</h1>
      {activity === "enrolling" && <p>Follow any security prompts. Setup continues automatically while the ledger confirms your DID and this phone.</p>}
    </section>
  );
}

function SetupMark({ spinning = false }: { spinning?: boolean }) {
  return (
    <svg className={spinning ? "setup-mark setup-mark--spinning" : "setup-mark"} viewBox="490 227 275 275" aria-hidden="true">
      <path d="M536 274c47-52 122-55 170-19 26 19 39 49 39 70 0 23-30 25-57 11-33-17-36-47-62-63-26-16-55-13-90 2z" />
      <path d="M530 296c5 0-7 26-2 53 5 28 20 50 49 66 27 15 44 36 44 61 0 19-8 25-24 22-53-9-99-59-104-123-3-32 10-57 37-79z" />
      <path d="M759 355c4 1 5 33-6 60-17 45-62 78-104 83-16 2-18-8-4-14 54-18 89-51 104-101 4-12 8-28 10-28z" />
    </svg>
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
