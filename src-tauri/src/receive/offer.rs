use std::time::Duration;

use anyhow::{Context, Result, ensure};
use oid4vci::{
    CredentialOffer, Oid4vciClient,
    client::{CredentialToken, CredentialTokenState, SimpleOid4vciClient},
    endpoints::credential::CredentialResponse,
    issuer::metadata::CredentialFormatMetadata,
    open_auth2::{ClientIdBuf, client::OAuth2ClientError, http, transport::HttpClient},
    profile::{StandardFormat, W3cVcFormat},
};
use reqwest::{Client, Url, redirect::Policy};
use uuid::Uuid;

use super::MAX_JWT_BYTES;

const MAX_OFFER_URI_BYTES: usize = 4096;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Default)]
pub(super) struct Exchange(Option<(Url, CredentialToken)>);

impl Exchange {
    pub(super) async fn fetch(&mut self, contents: &str) -> Result<String> {
        let (offer, reference) = parse_offer(contents)?;
        let transport = CharterTransport {
            client: Client::builder()
                .redirect(Policy::none())
                .timeout(Duration::from_secs(15))
                .build()?,
            reference: reference.clone(),
        };
        let client = SimpleOid4vciClient::new(
            ClientIdBuf::new("id.feron.app".to_owned()).expect("valid wallet client identifier"),
        );
        if self
            .0
            .as_ref()
            .is_none_or(|(previous, _)| previous != &reference)
        {
            let token = redeem(&client, &transport, offer).await?;
            self.0 = Some((reference, token));
        }

        let (_, token) = self.0.as_ref().expect("the offer has been redeemed");
        fetch_credential(&client, &transport, token).await
    }
}

async fn redeem(
    client: &SimpleOid4vciClient,
    transport: &CharterTransport,
    offer: CredentialOffer,
) -> Result<CredentialToken> {
    let offer = client.resolve_offer(transport, offer).await.map_err(|_| {
        anyhow::anyhow!("Could not load the credential offer. It may have expired.")
    })?;

    let [configuration] = offer.params.credential_configuration_ids.as_slice() else {
        anyhow::bail!("Expected a single credential in the Charter offer.");
    };
    let configuration = offer
        .issuer_metadata
        .credential_configurations_supported
        .get(configuration)
        .context("Charter did not describe the offered credential.")?;
    ensure!(
        configuration.format.id() == StandardFormat::W3c(W3cVcFormat::JwtVcJsonLd)
            && configuration.proof_types_supported.is_empty()
            && offer
                .params
                .grants
                .pre_authorized_code
                .as_ref()
                .is_some_and(|grant| grant.tx_code.is_none()),
        "This Charter offer requires an unsupported credential format or authorization method."
    );

    let CredentialTokenState::Ready(token) =
        client.accept_offer(transport, offer).await.map_err(|_| {
            anyhow::anyhow!(
                "Could not redeem the credential offer. It may have expired or already been used."
            )
        })?
    else {
        anyhow::bail!("This Charter offer requires an unsupported authorization method.");
    };
    Ok(token)
}

async fn fetch_credential(
    client: &SimpleOid4vciClient,
    transport: &CharterTransport,
    token: &CredentialToken,
) -> Result<String> {
    let credential_id = token
        .default_credential_id()
        .map_err(|_| anyhow::anyhow!("Charter did not authorize a credential for this offer."))?;
    let CredentialResponse::Immediate(response) = client
        .exchange_credential(transport, token, credential_id, None)
        .await
        .map_err(|_| anyhow::anyhow!("Charter could not deliver the credential. Reopen the offer to retry, or ask for a new claim link if it has expired."))?
    else {
        anyhow::bail!("Charter did not deliver the credential immediately.");
    };

    let [credential] = response.credentials.as_slice() else {
        anyhow::bail!("Expected a single credential JWT from Charter.");
    };
    let jwt = credential
        .value
        .as_str()
        .context("Charter did not return a credential JWT.")?;
    ensure!(
        jwt.len() <= MAX_JWT_BYTES,
        "Credential exceeds the size limit."
    );
    Ok(jwt.to_owned())
}

fn parse_offer(contents: &str) -> Result<(CredentialOffer, Url)> {
    ensure!(
        contents.len() <= MAX_OFFER_URI_BYTES && contents.starts_with("openid-credential-offer:"),
        "Scan a Charter OpenID4VCI credential offer."
    );
    let offer = contents
        .parse()
        .map_err(|_| anyhow::anyhow!("Invalid credential offer QR code."))?;
    let CredentialOffer::Reference(reference) = &offer else {
        anyhow::bail!("Expected a Charter credential offer link.");
    };
    let url = Url::parse(reference.as_str()).context("Invalid credential offer link.")?;
    let local_debug = cfg!(debug_assertions)
        && url.scheme() == "http"
        && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    ensure!(
        url.scheme() == "https" || local_debug,
        "Credential offers require HTTPS."
    );
    ensure!(plain_url(&url), "Expected a plain Charter offer URL.");
    let token = url
        .path()
        .strip_prefix("/claim/")
        .and_then(|path| path.strip_suffix("/offer"))
        .context("Expected a Charter credential offer link.")?;
    let id = Uuid::parse_str(token).context("Invalid credential offer token.")?;
    ensure!(token == id.to_string(), "Invalid credential offer path.");

    Ok((offer, url))
}

fn plain_url(url: &Url) -> bool {
    url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

/// Keep scanned offers and discovered endpoints on one origin and bound all
/// bodies before passing them to the protocol library.
struct CharterTransport {
    client: Client,
    reference: Url,
}

impl HttpClient for CharterTransport {
    async fn send(
        &self,
        request: http::Request<Vec<u8>>,
    ) -> Result<http::Response<Vec<u8>>, OAuth2ClientError> {
        let request: reqwest::Request = request
            .try_into()
            .map_err(|_| OAuth2ClientError::request("invalid issuer request"))?;
        if request.url().origin() != self.reference.origin() || !plain_url(request.url()) {
            return Err(OAuth2ClientError::request(
                "issuer endpoint is outside the offer origin",
            ));
        }

        let mut response = self
            .client
            .execute(request)
            .await
            .map_err(|_| OAuth2ClientError::request("could not reach the issuer"))?;
        let mut result = http::Response::builder().status(response.status());
        if let Some(headers) = result.headers_mut() {
            *headers = response.headers().clone();
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| OAuth2ClientError::response("could not read the issuer response"))?
        {
            if chunk.len() > MAX_RESPONSE_BYTES - bytes.len() {
                return Err(OAuth2ClientError::response(
                    "issuer response exceeds the size limit",
                ));
            }
            bytes.extend_from_slice(&chunk);
        }
        result
            .body(bytes)
            .map_err(|_| OAuth2ClientError::response("invalid issuer response"))
    }
}
