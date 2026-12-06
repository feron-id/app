import React, { useCallback, useEffect, useId, useRef, useState } from "react";
import { Channel, invoke } from "@tauri-apps/api/core";

interface Credential {
  id: string;
  title: string;
  issuer: string;
  issuer_name: string;
}

export function Credentials() {
  const [credentials, setCredentials] = useState<Credential[] | null>(null);
  const [review, setReview] = useState<Credential | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [offerPending, setOfferPending] = useState(false);

  useEffect(() => {
    invoke<Credential[]>("list_credentials").then(setCredentials, (failure) => {
      setError(String(failure));
    });
  }, []);

  const receive = useCallback(async (command: "scan_credential" | "take_credential_offer") => {
    setBusy(true);
    setError("");

    try {
      const credential = await invoke<Credential | null>(command);
      if (credential) setReview(credential);
    } catch (failure) {
      setError(String(failure));
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    const onOffer = new Channel<unknown>();
    onOffer.onmessage = () => {
      if (active) setOfferPending(true);
    };
    invoke("watch_credential_offers", { onOffer }).catch((failure) => {
      if (active) setError(String(failure));
    });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    if (!offerPending || busy || review) return;
    setOfferPending(false);
    void receive("take_credential_offer");
  }, [offerPending, busy, review, receive]);

  async function finish(save: boolean) {
    setBusy(true);
    setError("");

    try {
      if (save) {
        setCredentials(await invoke<Credential[]>("save_credential"));
      } else {
        await invoke("discard_credential");
      }
      setReview(null);
    } catch (failure) {
      setError(String(failure));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="credential-section" aria-labelledby="credentials-heading">
      {review ? (
        <div className="credential-review">
          <h2 id="credentials-heading">Review credential</h2>
          <div className="credential-row">
            <CredentialIcon />
            <div>
              <strong>{review.title}</strong>
              <CredentialIssuer credential={review} />
            </div>
          </div>
          <div className="credential-actions">
            <button className="secondary-button" disabled={busy} onClick={() => finish(false)}>Cancel</button>
            <button disabled={busy} onClick={() => finish(true)}>Save credential</button>
          </div>
        </div>
      ) : (
        <>
          <button className="scan-action" disabled={busy} onClick={() => receive("scan_credential")}>
            <span className="scan-icon" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round">
                <path d="M4 9V6a2 2 0 0 1 2-2h3m6 0h3a2 2 0 0 1 2 2v3m0 6v3a2 2 0 0 1-2 2h-3m-6 0H6a2 2 0 0 1-2-2v-3m4-3h8" />
              </svg>
            </span>
            <span>
              <strong>Scan credential QR</strong>
              <small>Receive a credential from Charter</small>
            </span>
            <span className="chevron" aria-hidden="true" />
          </button>
          <h2 id="credentials-heading">Credentials</h2>
          {credentials?.length === 0 && (
            <div className="credentials-empty">
              <CredentialIcon />
              <p>No credentials yet</p>
            </div>
          )}
          {!!credentials?.length && (
            <ul className="credentials">
              {credentials.map((credential) => (
                <SavedCredential key={credential.id} credential={credential} />
              ))}
            </ul>
          )}
        </>
      )}
      {busy && <p className="wallet-status" role="status">{review ? "Updating wallet…" : "Reading credential…"}</p>}
      {error && <p className="error" role="alert">{error}</p>}
    </section>
  );
}

function CredentialIssuer({ credential, detailsLabel = "Issuer DID" }: { credential: Credential; detailsLabel?: string }) {
  const { issuer, issuer_name } = credential;

  return (
    <>
      <span>Issuer: <bdi>{issuer_name}</bdi></span>
      <details className="credential-issuer">
        <summary>{detailsLabel}</summary>
        {detailsLabel !== "Issuer DID" && <div>Issuer DID</div>}
        <code><bdi>{issuer}</bdi></code>
      </details>
    </>
  );
}

function CredentialIcon() {
  return (
    <span className="credential-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round">
        <path d="M8 4h7l4 4v11a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V5a1 1 0 0 1 1-1h2Zm7 0v5h4M8 13h8m-8 3h5" />
      </svg>
    </span>
  );
}

interface CheckedStatus {
  status: "active" | "revoked" | "unknown";
  height: string;
}

const statusLabels = {
  active: "Active",
  revoked: "Revoked",
  unknown: "Unknown",
};

function SavedCredential({ credential }: { credential: Credential }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const [result, setResult] = useState<CheckedStatus | "checking" | "error" | null>(null);

  async function checkStatus() {
    setResult("checking");
    try {
      setResult(await invoke<CheckedStatus>("check_credential_status", { id: credential.id }));
    } catch {
      setResult("error");
    }
  }

  return (
    <li>
      <button
        className="credential-preview"
        type="button"
        aria-haspopup="dialog"
        onClick={() => dialog.current?.showModal()}
      >
        <span className="credential-preview-title">
          <CredentialIcon />
          <bdi>{credential.title}</bdi>
          <span className="chevron" aria-hidden="true" />
        </span>
        <span className="credential-preview-face" aria-hidden="true" />
      </button>
      <dialog className="credential-dialog" ref={dialog} aria-labelledby={titleId}>
        <form method="dialog">
          <button type="submit" className="secondary-button">Back to wallet</button>
        </form>
        <div className="credential-dialog-face">
          <CredentialIcon />
          <h2 id={titleId}><bdi>{credential.title}</bdi></h2>
        </div>
        <CredentialIssuer credential={credential} detailsLabel="More details" />
        <div className="credential-status">
          <button
            className="secondary-button"
            aria-label={"Check status for " + credential.title}
            disabled={result === "checking"}
            onClick={checkStatus}
          >
            Check status
          </button>
          <div className="wallet-status" role="status">
            {result === "checking" && "Checking Anchor…"}
            {result === "error" && "Couldn’t verify status."}
            {result && typeof result === "object" && (
              <>Anchor status: {statusLabels[result.status]} · Block {result.height}</>
            )}
          </div>
        </div>
      </dialog>
    </li>
  );
}
