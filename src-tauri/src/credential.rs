use anchor_identity::{CredentialHash, IdentityState, PublicKey};
use anyhow::{Context, ensure};
use ed25519_dalek::VerifyingKey;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use ssi_dids_core::{DID, DIDURL};
use ssi_jwk::Algorithm;
use ssi_jws::{DecodedJws, Header, Jws};
use ssi_vc::{
    syntax::IdOr,
    v2::{JsonCredential, syntax::InternationalString},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

pub(crate) const MAX_JWT_BYTES: usize = 16 * 1024;

const JWT_TYPE: &str = "vc+jwt";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Subject {
    id: String,
    #[serde(rename = "https://feron.id/ns/attestation")]
    attestation: String,
}

pub(crate) struct Parsed<'a> {
    pub(crate) issuer: String,
    pub(crate) issuer_name: String,
    kid: String,
    pub(crate) title: String,
    pub(crate) subject: String,
    issued_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
    proof: DecodedJws<'a, ()>,
}

pub(crate) fn validate_subject(subject: &str) -> anyhow::Result<()> {
    ensure!(
        DID::new(subject).is_ok(),
        "credential subject must be a valid DID"
    );

    Ok(())
}

pub(crate) fn parse(jwt: &str) -> anyhow::Result<Parsed<'_>> {
    ensure!(
        jwt.len() <= MAX_JWT_BYTES,
        "credential JWT exceeds size limit"
    );
    let jws = Jws::new(jwt).map_err(|_| anyhow::anyhow!("expected a compact credential JWT"))?;
    let decoded = jws.decode().context("decoding credential JWS")?;
    let header = decoded.header();
    let kid = header
        .key_id
        .clone()
        .context("credential JWT must identify its assertion key")?;
    ensure!(
        *header == credential_header(kid.clone()),
        "expected a vc+jwt header with EdDSA and an assertion key ID"
    );

    let claims: JsonCredential<Subject> =
        serde_json::from_slice(decoded.signing_bytes.payload.as_ref())
            .context("invalid credential JWT payload")?;
    ensure!(
        claims.context.iter().len() == 1 && claims.types.additional_types().is_empty(),
        "additional credential contexts or types are not supported"
    );
    ensure!(
        claims.description.is_none()
            && claims.credential_status.is_empty()
            && claims.terms_of_use.is_empty()
            && claims.evidence.is_empty()
            && claims.credential_schema.is_empty()
            && claims.refresh_services.is_empty()
            && claims.extra_properties.is_empty(),
        "unsupported credential properties"
    );
    let id = claims.id.context("missing credential UUID URN")?;
    let uuid = Uuid::parse_str(id.as_str()).context("invalid credential UUID URN")?;
    ensure!(
        uuid.urn().to_string() == id.as_str(),
        "invalid credential UUID URN"
    );

    let IdOr::NotId(mut identity) = claims.issuer else {
        anyhow::bail!("expected a credential issuer with a DID and name");
    };
    let name = identity.extra_properties.remove("name");
    ensure!(
        identity.extra_properties.is_empty(),
        "unsupported credential issuer properties"
    );
    let issuer_name = name
        .as_ref()
        .and_then(|value| value.as_str())
        .map(str::trim)
        .context("credential issuer name must be a string")?;
    ensure!(
        !issuer_name.is_empty()
            && issuer_name.chars().count() <= 120
            && !issuer_name.chars().any(char::is_control),
        "invalid credential issuer name"
    );
    let issuer = identity.id.to_string();
    anchor_did::parse_did(&issuer).context("invalid issuer DID")?;
    let (controller, fragment) = kid
        .split_once('#')
        .context("expected an absolute issuer assertion method ID")?;
    ensure!(
        controller == issuer && fragment.starts_with("assertion-") && DIDURL::new(&kid).is_ok(),
        "expected an absolute issuer assertion method ID"
    );

    let [subject] = claims.credential_subjects.as_ref() else {
        anyhow::bail!("expected exactly one credential subject");
    };
    let Some(InternationalString::String(title)) = claims.name else {
        anyhow::bail!("credential name must be a string");
    };
    validate_subject(&subject.id)?;
    ensure!(
        subject.attestation == title,
        "credential attestation must match its name"
    );

    let valid_from = claims.valid_from.context("missing credential validFrom")?;
    let issued_at = OffsetDateTime::parse(&valid_from.to_string(), &Rfc3339)
        .context("invalid credential validFrom")?;
    let expires_at = claims
        .valid_until
        .map(|value| OffsetDateTime::parse(&value.to_string(), &Rfc3339))
        .transpose()
        .context("invalid credential validUntil")?;
    validate_claims(&title, issued_at, expires_at)?;

    Ok(Parsed {
        issuer,
        issuer_name: issuer_name.to_owned(),
        kid,
        title,
        subject: subject.id.clone(),
        issued_at,
        expires_at,
        proof: decoded.map(|_| ()),
    })
}

impl Parsed<'_> {
    /// Verifies the credential against the supplied verified issuer state.
    pub(crate) fn verify(&self, state: &IdentityState, now: OffsetDateTime) -> anyhow::Result<()> {
        ensure!(!state.is_deactivated(), "credential issuer is deactivated");
        ensure!(
            anchor_did::to_did(state.id()).as_str() == self.issuer,
            "Anchor identity does not match the credential issuer"
        );

        let key = state
            .assertion_keys()
            .iter()
            .find_map(|(id, key)| {
                (anchor_did::assertion_key_id(&self.issuer, id) == self.kid).then_some(key)
            })
            .context("credential assertion method is not authorized by the issuer")?;
        ensure!(
            !state.control().keys().contains(key),
            "credential assertion method is an issuer control key"
        );
        let PublicKey::Ed25519(bytes) = key else {
            anyhow::bail!("credential assertion method is not an Ed25519 key");
        };
        let key = VerifyingKey::from_bytes(bytes)?;
        let signature = ed25519_dalek::Signature::from_slice(self.proof.signature.as_bytes())?;
        key.verify_strict(self.proof.signing_bytes.bytes.as_ref(), &signature)
            .context("invalid credential JWT signature")?;

        ensure!(now >= self.issued_at, "credential is not yet valid");
        ensure!(
            self.expires_at.is_none_or(|expires_at| now < expires_at),
            "credential has expired"
        );

        Ok(())
    }
}

fn credential_header(kid: String) -> Header {
    Header {
        type_: Some(JWT_TYPE.into()),
        algorithm: Algorithm::EdDSA,
        key_id: Some(kid),
        ..Default::default()
    }
}

pub(crate) fn hash(jwt: &str) -> CredentialHash {
    CredentialHash::from_bytes(Sha256::digest(jwt.as_bytes()).into())
}

fn validate_claims(
    title: &str,
    issued_at: OffsetDateTime,
    expires_at: Option<OffsetDateTime>,
) -> anyhow::Result<()> {
    ensure!(!title.trim().is_empty(), "credential title is required");
    ensure!(
        expires_at.is_none_or(|expires_at| expires_at > issued_at),
        "credential expiration must be later than issuance"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requires_an_issuer_name_and_checks_the_did_against_the_key_controller() -> anyhow::Result<()>
    {
        let did = anchor_did::to_did(&anchor_identity::IdentityId::from_bytes([1; 32]));
        let header = credential_header(format!("{did}#assertion-example"));
        let jwt = |issuer: serde_json::Value| -> anyhow::Result<String> {
            let payload = serde_json::to_vec(&json!({
                "@context": ["https://www.w3.org/ns/credentials/v2"],
                "type": ["VerifiableCredential"],
                "id": Uuid::nil().urn().to_string(),
                "name": "Membership",
                "issuer": issuer,
                "validFrom": "2026-01-01T00:00:00Z",
                "credentialSubject": {
                    "id": "did:example:recipient",
                    "https://feron.id/ns/attestation": "Membership"
                }
            }))?;
            let signing_bytes = header.encode_signing_bytes(&payload);
            Ok(
                ssi_jws::JwsBuf::encode_from_signing_bytes_and_signature(signing_bytes, &[0; 64])
                    .expect("valid compact encoding")
                    .into_string(),
            )
        };

        let signed = jwt(json!({"id": did.as_str(), "name": "Example Organization"}))?;
        let parsed = parse(&signed)?;
        assert_eq!(parsed.issuer, did.as_str());
        assert_eq!(parsed.issuer_name, "Example Organization");

        let other = anchor_did::to_did(&anchor_identity::IdentityId::from_bytes([2; 32]));
        assert!(
            parse(&jwt(
                json!({"id": other.as_str(), "name": "Example Organization"})
            )?)
            .is_err()
        );
        assert!(parse(&jwt(json!({"id": did.as_str(), "name": "   "}))?).is_err());
        assert!(parse(&jwt(json!({"id": did.as_str()}))?).is_err());
        Ok(())
    }
}
