use anyhow::Context;
use async_trait::async_trait;
use bytes::{Buf, BufMut, Bytes, BytesMut};

use hyper::Method;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use wisp_mux::{
	extensions::{AnyProtocolExtension, ProtocolExtension, ProtocolExtensionBuilder},
	packet::CloseReason,
	ws::Transport,
	Role, WispError,
};

use crate::REQWEST_CLIENT;

#[derive(Serialize)]
struct AuthRequest {
	token: String,
}
#[derive(Deserialize)]
struct AuthResponse {
	#[serde(default)]
	allow: bool,
	/// The puter user the token belongs to; absent for guest tokens.
	#[serde(default)]
	user: Option<String>,
}

/// An accepted relay token.
#[derive(Debug, Clone)]
pub struct VerifiedToken {
	/// The puter user uuid usage is counted under, if the token has one.
	pub user: Option<String>,
}

/// `None` if the auth server refused the token.
pub async fn verify_relay_token(
	endpoint: &Url,
	token: &str,
) -> anyhow::Result<Option<VerifiedToken>> {
	let origin = endpoint.origin().ascii_serialization();

	let res = REQWEST_CLIENT
		.request(Method::POST, endpoint.clone())
		.header("Content-Type", "application/json")
		.header("Origin", origin)
		.json(&AuthRequest {
			token: token.to_string(),
		})
		.send()
		.await
		.context("failed to ask auth server for auth")?
		.json::<AuthResponse>()
		.await
		.context("auth server gave invalid response")?;

	Ok(res.allow.then(|| VerifiedToken {
		user: res.user.filter(|x| !x.is_empty()),
	}))
}

/// ID of Puter password protocol extension.
pub const PUTER_PASSWORD_PROTOCOL_EXTENSION_ID: u8 = 0x02;

/// Puter auth password protocol extension.
///
/// **Passwords are sent in plain text!!**
///
/// See [the docs](https://github.com/MercuryWorkshop/wisp-protocol/blob/v2/protocol.md#0x02---password-authentication)
#[derive(Debug, Clone)]
pub enum PuterPasswordProtocolExtension {
	/// Password protocol extension before the client INFO packet has been received.
	ServerBeforeClientInfo {
		/// Whether this authentication method is required.
		required: bool,
	},
	/// Password protocol extension after the client INFO packet has been received.
	ServerAfterClientInfo {
		/// Auth endpoint.
		endpoint: Url,
		/// The client's chosen user.
		chosen_user: String,
		/// The client's chosen password.
		chosen_password: String,
		/// The puter user the password (a relay token) belongs to, once verified. The client's
		/// chosen user is not trusted.
		verified_user: Option<String>,
	},

	/// Password protocol extension before the server INFO has been received.
	ClientBeforeServerInfo,
	/// Password protocol extension after the server INFO has been received.
	ClientAfterServerInfo {
		/// The user to send to the server.
		user: String,
		/// The password to send to the user.
		password: String,
	},
}

impl PuterPasswordProtocolExtension {
	/// ID of password protocol extension.
	pub const ID: u8 = PUTER_PASSWORD_PROTOCOL_EXTENSION_ID;
}

#[async_trait]
impl ProtocolExtension for PuterPasswordProtocolExtension {
	fn get_id(&self) -> u8 {
		PUTER_PASSWORD_PROTOCOL_EXTENSION_ID
	}

	async fn handle_handshake(
		&mut self,
		_transport: &mut dyn Transport,
	) -> Result<Option<(CloseReason, WispError)>, WispError> {
		match self {
			Self::ServerAfterClientInfo {
				endpoint,
				chosen_password,
				verified_user,
				..
			} => {
				if let Some(token) = verify_relay_token(endpoint, chosen_password)
					.await
					.context("failed to verify relay token")
					.map_err(|x| WispError::ExtensionImplError(x.into()))?
				{
					*verified_user = token.user;
					Ok(None)
				} else {
					Ok(Some((
						CloseReason::ExtensionsPasswordAuthFailed,
						WispError::PasswordExtensionCredsInvalid,
					)))
				}
			}
			_ => Ok(None),
		}
	}

	fn encode(&self) -> Bytes {
		match self {
			Self::ServerBeforeClientInfo { required } => {
				let mut out = BytesMut::with_capacity(1);
				out.put_u8(u8::from(*required));
				out.freeze()
			}
			Self::ClientAfterServerInfo { user, password } => {
				let mut out = BytesMut::with_capacity(1 + 2 + user.len() + password.len());
				out.put_u8(user.len().try_into().unwrap());
				out.put_u16_le(password.len().try_into().unwrap());
				out.extend_from_slice(user.as_bytes());
				out.extend_from_slice(password.as_bytes());
				out.freeze()
			}

			Self::ServerAfterClientInfo { .. } | Self::ClientBeforeServerInfo => Bytes::new(),
		}
	}

	fn box_clone(&self) -> Box<dyn ProtocolExtension + Sync + Send> {
		Box::new(self.clone())
	}
}

/// Puter password protocol extension builder.
///
/// **Passwords are sent in plain text!!**
///
/// See [the docs](https://github.com/MercuryWorkshop/wisp-protocol/blob/v2/protocol.md#0x02---password-authentication)
pub enum PuterPasswordProtocolExtensionBuilder {
	/// Password protocol extension builder before the client INFO has been received.
	ServerBeforeClientInfo {
		/// Auth endpoint.
		endpoint: Url,
		/// Whether this authentication method is required.
		required: bool,
	},
	/// Password protocol extension builder after the client INFO has been received.
	ServerAfterClientInfo {
		/// Auth endpoint.
		endpoint: Url,
		/// Whether this authentication method is required.
		required: bool,
	},

	/// Password protocol extension builder before the server INFO has been received.
	ClientBeforeServerInfo {
		/// The credentials to send to the server.
		creds: Option<(String, String)>,
	},
	/// Password protocol extension builder after the server INFO has been received.
	ClientAfterServerInfo {
		/// The credentials to send to the server.
		creds: Option<(String, String)>,
		/// Whether this authentication method is required.
		required: bool,
	},
}

impl PuterPasswordProtocolExtensionBuilder {
	/// ID of password protocol extension.
	pub const ID: u8 = PUTER_PASSWORD_PROTOCOL_EXTENSION_ID;

	/// Create a new server variant of the password protocol extension.
	pub fn new_server(endpoint: Url, required: bool) -> Self {
		Self::ServerBeforeClientInfo { endpoint, required }
	}

	/// Create a new client variant of the password protocol extension with a username and password.
	pub fn new_client(creds: Option<(String, String)>) -> Self {
		Self::ClientBeforeServerInfo { creds }
	}

	/// Get whether this authentication method is required. Could return None if the server has not
	/// sent the password protocol extension.
	pub fn is_required(&self) -> Option<bool> {
		match self {
			Self::ServerBeforeClientInfo { required, .. }
			| Self::ServerAfterClientInfo { required, .. }
			| Self::ClientAfterServerInfo { required, .. } => Some(*required),
			Self::ClientBeforeServerInfo { .. } => None,
		}
	}

	/// Set the credentials sent to the server, if this is a client variant.
	pub fn set_creds(&mut self, credentials: (String, String)) {
		match self {
			Self::ClientBeforeServerInfo { creds } | Self::ClientAfterServerInfo { creds, .. } => {
				*creds = Some(credentials);
			}
			Self::ServerBeforeClientInfo { .. } | Self::ServerAfterClientInfo { .. } => {}
		}
	}
}

impl ProtocolExtensionBuilder for PuterPasswordProtocolExtensionBuilder {
	fn get_id(&self) -> u8 {
		PUTER_PASSWORD_PROTOCOL_EXTENSION_ID
	}

	fn build_to_extension(&mut self, _role: Role) -> Result<AnyProtocolExtension, WispError> {
		match self {
			Self::ServerBeforeClientInfo { required, .. } => {
				Ok(PuterPasswordProtocolExtension::ServerBeforeClientInfo {
					required: *required,
				}
				.into())
			}
			Self::ServerAfterClientInfo { .. } | Self::ClientBeforeServerInfo { .. } => {
				Err(WispError::ExtensionImplNotSupported)
			}
			Self::ClientAfterServerInfo { creds, .. } => {
				let (user, password) = creds.clone().ok_or(WispError::PasswordExtensionNoCreds)?;
				Ok(PuterPasswordProtocolExtension::ClientAfterServerInfo { user, password }.into())
			}
		}
	}

	fn build_from_bytes(
		&mut self,
		mut bytes: Bytes,
		_role: Role,
	) -> Result<AnyProtocolExtension, WispError> {
		match self {
			Self::ServerBeforeClientInfo { endpoint, required } => {
				// The payload is entirely client controlled, and `Buf` panics rather than
				// erroring on a short read. `panic = "abort"` means a panic here takes the
				// whole server down, not just this connection, so every read is checked.
				if bytes.remaining() < size_of::<u8>() + size_of::<u16>() {
					return Err(WispError::PacketTooSmall);
				}

				let user_len = bytes.get_u8() as usize;

				let endpoint = endpoint.clone();
				let pw_len = bytes.get_u16_le() as usize;

				// Both lengths are read before either string, so check them together: a
				// spec-conforming client sends no password length at all (the password
				// fills the rest of the payload), and its first two password bytes land
				// here as a bogus `pw_len`.
				if bytes.remaining() < user_len + pw_len {
					return Err(WispError::PacketTooSmall);
				}

				let user = std::str::from_utf8(&bytes.split_to(user_len))?.to_string();
				let password = std::str::from_utf8(&bytes.split_to(pw_len))?.to_string();

				*self = Self::ServerAfterClientInfo {
					endpoint: endpoint.clone(),
					required: *required,
				};

				Ok(PuterPasswordProtocolExtension::ServerAfterClientInfo {
					endpoint,
					chosen_user: user,
					chosen_password: password,
					verified_user: None,
				}
				.into())
			}
			Self::ClientBeforeServerInfo { creds } => {
				if bytes.remaining() < size_of::<u8>() {
					return Err(WispError::PacketTooSmall);
				}

				let required = bytes.get_u8() != 0;

				*self = Self::ClientAfterServerInfo {
					creds: creds.clone(),
					required,
				};

				Ok(PuterPasswordProtocolExtension::ClientBeforeServerInfo.into())
			}
			Self::ClientAfterServerInfo { .. } | Self::ServerAfterClientInfo { .. } => {
				Err(WispError::ExtensionImplNotSupported)
			}
		}
	}
}

#[cfg(test)]
mod tests {
	use std::convert::Infallible;

	use http_body_util::Full;
	use hyper::{server::conn::http1, service::service_fn, Response};
	use hyper_util::rt::TokioIo;
	use tokio::net::TcpListener;

	use super::*;

	/// An auth server on localhost answering every request with `status` and `body`.
	async fn auth_server(status: u16, body: &'static str) -> Url {
		let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
		let url = format!("http://{}/verify", listener.local_addr().unwrap())
			.parse()
			.unwrap();
		tokio::spawn(async move {
			loop {
				let (stream, _) = listener.accept().await.unwrap();
				tokio::spawn(async move {
					let service = service_fn(move |_| async move {
						Ok::<_, Infallible>(
							Response::builder()
								.status(status)
								.body(Full::new(Bytes::from_static(body.as_bytes())))
								.unwrap(),
						)
					});
					let _ = http1::Builder::new()
						.serve_connection(TokioIo::new(stream), service)
						.await;
				});
			}
		});
		url
	}

	async fn verify(status: u16, body: &'static str) -> Option<Option<String>> {
		verify_relay_token(&auth_server(status, body).await, "token")
			.await
			.unwrap()
			.map(|x| x.user)
	}

	#[tokio::test]
	async fn verify_responses() {
		assert_eq!(
			verify(
				200,
				r#"{"allow": true, "user": "8c6d2a0e-3f1b-4b7e-9a51-0d2f6c7e1a9b"}"#
			)
			.await,
			Some(Some("8c6d2a0e-3f1b-4b7e-9a51-0d2f6c7e1a9b".into()))
		);
		// guest tokens and auth servers that predate the field
		assert_eq!(
			verify(200, r#"{"allow": true, "user": null}"#).await,
			Some(None)
		);
		assert_eq!(verify(200, r#"{"allow": true}"#).await, Some(None));
		assert_eq!(
			verify(200, r#"{"allow": true, "user": ""}"#).await,
			Some(None)
		);
		assert_eq!(verify(200, r#"{"allow": false, "user": "u"}"#).await, None);
		assert_eq!(verify(403, r#"{"error": "forbidden"}"#).await, None);
	}
}
