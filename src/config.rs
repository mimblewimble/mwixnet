// Copyright 2026 The Grin Developers
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use grin_core::global;
use grin_core::global::ChainTypes;
use grin_onion::crypto::secp::SecretKey;
use grin_tor::config::{
	TorBridgeConfig, TorConfig, TorOutboundProxy, TorProxyConfig, BOOTSTRAP_TIMEOUT_SECS,
	MIN_CIRCUIT_TIMEOUT_MS, REQUEST_TIMEOUT_SECS,
};
use grin_tor::ov3::OnionV3Address;
use grin_util::{file, ToHex, ZeroingString};
use grin_wallet_libwallet::mwixnet::onion::crypto::dalek::MwixnetServerIdentityKey;
use grin_wallet_libwallet::mwixnet::{onion as grin_onion, MwixnetServerPublicKey};

use core::num::NonZeroU32;
use rand::{thread_rng, Rng};
use ring::{aead, pbkdf2};
use serde_derive::{Deserialize, Serialize};
use std::fs::File;
use std::io::prelude::*;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::result::Result;
use thiserror::Error;

const GRIN_HOME: &str = ".grin";
const MWIXNET_DATA_DIR: &str = "mwixnet_data";
const NODE_FOREIGN_API_SECRET_FILE_NAME: &str = ".foreign_api_secret";
const WALLET_OWNER_API_SECRET_FILE_NAME: &str = ".owner_api_secret";
const CONFIG_HEADER: &str = "\
# MWixnet server configuration
# Wallet clients use the ordered X25519 onion keys printed at server startup.
";

/// The decrypted server config to be passed around and used by the rest of the mwixnet code
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ServerConfig {
	/// private key used by the server to decrypt onion packets
	pub key: SecretKey,
	/// interval (in seconds) to wait before each mixing round
	pub interval_s: u32,
	/// socket address the server listener should bind to
	pub addr: SocketAddr,
	/// foreign api address of the grin node
	pub grin_node_url: String,
	/// path to file containing the secret for the Grin node foreign API
	pub grin_node_foreign_api_secret_path: Option<String>,
	/// owner api address of the grin wallet
	pub wallet_owner_url: String,
	/// path to file containing secret for the grin wallet's owner api
	pub wallet_owner_secret_path: Option<String>,
	/// whether to collect excess hop fees in the server wallet
	pub collect_fees: bool,
	/// The directory in which mwixnet data files are stored
	pub data_dir: String,
	/// Ed25519 identity key of the previous mix/swap server (e.g. N_1 if this is N_2)
	#[serde(with = "grin_onion::crypto::dalek::option_dalek_pubkey_serde", default)]
	pub prev_server: Option<MwixnetServerIdentityKey>,
	/// Ed25519 identity key of the next mix server
	#[serde(with = "grin_onion::crypto::dalek::option_dalek_pubkey_serde", default)]
	pub next_server: Option<MwixnetServerIdentityKey>,
	/// Tor configuration.
	pub tor: TorMwixnetConfig,
}

/// Public protocol settings for clients.
#[derive(Clone, Debug, Serialize)]
pub struct ServerInfo {
	pub network: String,
	pub role: String,
	pub version: &'static str,
	pub round_interval_s: Option<u32>,
	pub minimum_fee: u64,
	pub uptime_s: u64,
}

/// Public information available from this server's configuration.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct PublicRoute {
	pub network: String,
	pub server: PublicServer,
	pub next: Option<PublicPeer>,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct PublicServer {
	pub role: String,
	pub onion_address: String,
	pub identity_key: String,
	pub onion_key: String,
}

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct PublicPeer {
	pub onion_address: String,
	pub identity_key: String,
}

impl ServerConfig {
	fn network() -> &'static str {
		match global::get_chain_type() {
			ChainTypes::Mainnet => "mainnet",
			ChainTypes::Testnet => "testnet",
			ChainTypes::UserTesting => "user_testing",
			ChainTypes::AutomatedTesting => "automated_testing",
		}
	}

	fn role(&self) -> &'static str {
		if self.prev_server.is_some() {
			"mixer"
		} else {
			"swap"
		}
	}

	pub fn server_info(&self, uptime_s: u64) -> ServerInfo {
		let swap = self.prev_server.is_none();
		ServerInfo {
			network: Self::network().into(),
			role: self.role().into(),
			version: env!("CARGO_PKG_VERSION"),
			uptime_s,
			round_interval_s: if swap { Some(self.interval_s) } else { None },
			minimum_fee: crate::tx::minimum_hop_fee(swap),
		}
	}

	pub fn public_route(&self) -> PublicRoute {
		PublicRoute {
			network: Self::network().into(),
			server: PublicServer {
				role: self.role().into(),
				onion_address: format!("{}.onion", self.onion_address()),
				identity_key: self.server_pubkey().to_hex(),
				onion_key: self.onion_pubkey().to_hex(),
			},
			next: self.next_server.as_ref().map(|key| PublicPeer {
				onion_address: format!(
					"{}.onion",
					OnionV3Address::from_bytes(key.as_ref().to_bytes())
				),
				identity_key: key.to_hex(),
			}),
		}
	}

	pub fn onion_address(&self) -> OnionV3Address {
		OnionV3Address::from_private(&self.key.0).unwrap()
	}

	pub fn server_pubkey(&self) -> MwixnetServerIdentityKey {
		MwixnetServerIdentityKey::from_secret(&self.key)
	}

	pub fn onion_pubkey(&self) -> MwixnetServerPublicKey {
		MwixnetServerPublicKey::from_secret(&self.key)
	}

	pub fn node_foreign_api_secret(&self) -> Option<String> {
		file::get_first_line(self.grin_node_foreign_api_secret_path.clone())
	}

	pub fn wallet_owner_api_secret(&self) -> Option<String> {
		file::get_first_line(self.wallet_owner_secret_path.clone())
	}
}

/// Error types for saving or loading configs
#[derive(Error, Debug)]
pub enum ConfigError {
	#[error("Error while writing config to file: {0:?}")]
	FileWriteError(std::io::Error),
	#[error("Error while encoding config as toml: {0:?}")]
	EncodingError(toml::ser::Error),
	#[error("Error while decoding toml config: {0:?}")]
	DecodingError(toml::de::Error),
	#[error("{0} not valid hex")]
	InvalidHex(String),
	#[error("Error decrypting seed: {0:?}")]
	DecryptionError(ring::error::Unspecified),
	#[error("Decrypted server key is invalid")]
	InvalidServerKey,
	#[error(
		"Unable to read server config. Perform init-config or pass in config path.\nError: {0:?}"
	)]
	ReadConfigError(std::io::Error),
}

/// Encrypted server key, for storing on disk and decrypting with a password.
/// Includes a salt used by key derivation and a nonce used when sealing the encrypted data.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct EncryptedServerKey {
	encrypted_key: String,
	salt: String,
	nonce: String,
}

impl EncryptedServerKey {
	/// Generates a random salt for pbkdf2 key derivation and a random nonce for aead sealing.
	/// Then derives an encryption key from the password and salt. Finally, it encrypts and seals
	/// the server key with chacha20-poly1305 using the derived key and random nonce.
	pub fn from_secret_key(server_key: &SecretKey, password: &ZeroingString) -> EncryptedServerKey {
		let salt: [u8; 8] = thread_rng().gen();
		let password = password.as_bytes();
		let mut key = [0; 32];
		pbkdf2::derive(
			pbkdf2::PBKDF2_HMAC_SHA512,
			NonZeroU32::new(100).unwrap(),
			&salt,
			password,
			&mut key,
		);
		let content = server_key.0.to_vec();
		let mut enc_bytes = content;

		let unbound_key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key).unwrap();
		let sealing_key: aead::LessSafeKey = aead::LessSafeKey::new(unbound_key);
		let nonce: [u8; 12] = thread_rng().gen();
		let aad = aead::Aad::from(&[]);
		sealing_key
			.seal_in_place_append_tag(
				aead::Nonce::assume_unique_for_key(nonce),
				aad,
				&mut enc_bytes,
			)
			.unwrap();

		EncryptedServerKey {
			encrypted_key: enc_bytes.to_hex(),
			salt: salt.to_hex(),
			nonce: nonce.to_hex(),
		}
	}

	/// Decrypt the server secret key using the provided password.
	pub fn decrypt(&self, password: &str) -> Result<SecretKey, ConfigError> {
		let mut encrypted_seed = grin_util::from_hex(&self.encrypted_key.clone())
			.map_err(|_| ConfigError::InvalidHex("Seed".to_string()))?;
		let salt = grin_util::from_hex(&self.salt.clone())
			.map_err(|_| ConfigError::InvalidHex("Salt".to_string()))?;
		let nonce = grin_util::from_hex(&self.nonce.clone())
			.map_err(|_| ConfigError::InvalidHex("Nonce".to_string()))?;
		let password = password.as_bytes();
		let mut key = [0; 32];
		pbkdf2::derive(
			pbkdf2::PBKDF2_HMAC_SHA512,
			NonZeroU32::new(100).unwrap(),
			&salt,
			password,
			&mut key,
		);

		let mut n = [0u8; 12];
		n.copy_from_slice(&nonce[0..12]);
		let unbound_key = aead::UnboundKey::new(&aead::CHACHA20_POLY1305, &key).unwrap();
		let opening_key: aead::LessSafeKey = aead::LessSafeKey::new(unbound_key);
		let aad = aead::Aad::from(&[]);
		let _ = opening_key
			.open_in_place(
				aead::Nonce::assume_unique_for_key(n),
				aad,
				&mut encrypted_seed,
			)
			.map_err(ConfigError::DecryptionError)?;

		for _ in 0..aead::AES_256_GCM.tag_len() {
			encrypted_seed.pop();
		}

		let secp = grin_util::secp::Secp256k1::new();
		let decrypted = SecretKey::from_slice(&secp, &encrypted_seed)
			.map_err(|_| ConfigError::InvalidServerKey)?;
		Ok(decrypted)
	}
}

/// Tor configuration.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TorMwixnetConfig {
	/// Whether to use integrated Tor library.
	pub use_integrated: bool,
	/// The address of the socks proxy for external process.
	pub socks_proxy_addr: String,
	/// Tor data directory.
	pub data_file_dir: String,
	/// Total timeout for request in seconds.
	pub request_timeout_secs: Option<u64>,
	/// Timeout for bootstrap in seconds.
	pub bootstrap_timeout_secs: Option<u64>,
	/// Minimum Tor circuit build timeout in milliseconds.
	pub min_circuit_timeout_ms: Option<i32>,
	/// Tor bridge config.
	#[serde(default)]
	pub bridge: TorBridgeConfig,
	/// Tor proxy config.
	#[serde(default)]
	pub proxy: TorProxyConfig,
}

impl TorConfig for TorMwixnetConfig {
	fn use_integrated(&self) -> bool {
		self.use_integrated
	}

	fn request_timeout_secs(&self) -> Option<u64> {
		self.request_timeout_secs
	}

	fn bootstrap_timeout_secs(&self) -> Option<u64> {
		self.bootstrap_timeout_secs
	}

	fn min_circuit_timeout_ms(&self) -> Option<i32> {
		self.min_circuit_timeout_ms
	}

	fn bridge_config(&self) -> TorBridgeConfig {
		self.bridge.clone()
	}

	fn proxy_config(&self) -> TorProxyConfig {
		self.proxy.clone()
	}

	fn outbound_proxy(&self) -> Option<TorOutboundProxy> {
		None
	}

	fn data_dir(&self) -> PathBuf {
		let mut path = PathBuf::from(&self.data_file_dir);
		path.push("tor");
		path
	}

	fn socks_proxy_addr(&self) -> String {
		self.socks_proxy_addr.clone()
	}
}

impl Default for TorMwixnetConfig {
	fn default() -> TorMwixnetConfig {
		TorMwixnetConfig {
			use_integrated: true,
			socks_proxy_addr: "127.0.0.1:59050".to_owned(),
			data_file_dir: ".".into(),
			request_timeout_secs: Some(REQUEST_TIMEOUT_SECS),
			bootstrap_timeout_secs: Some(BOOTSTRAP_TIMEOUT_SECS),
			min_circuit_timeout_ms: Some(MIN_CIRCUIT_TIMEOUT_MS),
			bridge: TorBridgeConfig::default(),
			proxy: TorProxyConfig::default(),
		}
	}
}

/// The config attributes saved to disk
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
struct RawConfig {
	encrypted_key: String,
	salt: String,
	nonce: String,
	interval_s: u32,
	addr: SocketAddr,
	grin_node_url: String,
	grin_node_foreign_api_secret_path: Option<String>,
	wallet_owner_url: String,
	wallet_owner_secret_path: Option<String>,
	collect_fees: bool,
	data_dir: Option<String>,
	#[serde(with = "grin_onion::crypto::dalek::option_dalek_pubkey_serde", default)]
	prev_server: Option<MwixnetServerIdentityKey>,
	#[serde(with = "grin_onion::crypto::dalek::option_dalek_pubkey_serde", default)]
	next_server: Option<MwixnetServerIdentityKey>,
	tor: Option<TorMwixnetConfig>,
}

fn config_comment(key: &str) -> Option<&'static str> {
	match key {
		"encrypted_key" => Some("Encrypted server identity and onion secret key."),
		"salt" => Some("Salt used to derive the server-key encryption key."),
		"nonce" => Some("Nonce used to encrypt the server key."),
		"interval_s" => Some("Seconds between mixing rounds."),
		"addr" => Some("Local RPC bind address, also exposed by the Tor onion service."),
		"grin_node_url" => Some("Grin node HTTP(S) URL or address."),
		"grin_node_foreign_api_secret_path" => Some("Path to the Grin node foreign API secret."),
		"wallet_owner_url" => Some("Wallet Owner API address used for fee collection."),
		"wallet_owner_secret_path" => Some("Path to the wallet Owner API secret."),
		"collect_fees" => {
			Some("Collect excess hop fees in the wallet; false pays all hop fees to miners.")
		}
		"prev_server" => {
			Some("Previous server Ed25519 identity key; setting it makes this server a mixer.")
		}
		"next_server" => Some("Next server Ed25519 identity key; leave unset for the final hop."),
		"[tor]" => Some("
#########################################
### TOR CONFIGURATION                 ###
#########################################
"),
		"use_integrated" => Some("Whether to use integrated Tor library."),
		"socks_proxy_addr" => Some("The address of the socks proxy for external process."),
		"data_dir" => Some("Mwixnet data directory"),
		"data_file_dir" => Some("Tor data directory"),
		"request_timeout_secs" => Some("Total timeout for request in seconds."),
		"bootstrap_timeout_secs" => Some("Timeout for bootstrap in seconds."),
		"min_circuit_timeout_ms" => Some("Minimum Tor circuit build timeout in milliseconds."),
		"[tor.bridge]" => Some("

#########################################
### TOR BRIDGE                        ###
#########################################
#Tor bridge relay: allow to send and receive via TOR in a country where it is censored.
#Set bridge_line to one or more bridge lines. Comment it out to disable bridges.
#Support of the transport: webtunnel, obfs4, and snowflake.
#webtunnel, obfs4proxy or snowflake client binary must be installed and on your path.
"),
		"client_args" => Some("Custom path for client binary
#bridge_bin_path = \"\"

#For example, the bridge line must be in the following format for obfs4 transport: \"obfs4 [IP:PORT] [FINGERPRINT] cert=[CERT] iat-mode=[IAT-MODE]\"
#bridge_line = \"\"

#Transport client arguments
"),
		"[tor.proxy]" => Some("
#########################################
### TOR PROXY                         ###
#########################################
"),
		_ => None,
	}
}

fn documented_config(raw_config: &RawConfig) -> Result<String, ConfigError> {
	let config = toml::to_string(raw_config).map_err(ConfigError::EncodingError)?;
	let mut encoded = CONFIG_HEADER.trim_end().to_string();

	for line in config.lines() {
		if let Some((key, _)) = line.split_once('=') {
			if let Some(comment) = config_comment(key.trim()) {
				encoded.push_str("\n\n# ");
				encoded.push_str(comment);
			}
		} else if line.contains('[') && line.contains(']') {
			if line == "[tor]" {
				encoded.push('\n');
				if raw_config.prev_server.is_none() {
					encoded.push_str(
						"\n# Previous server Ed25519 identity key; setting it makes this server a mixer.\n",
					);
					encoded
						.push_str("# prev_server = \"<previous server Ed25519 identity key>\"\n");
				}
				if raw_config.next_server.is_none() {
					encoded.push_str(
						"\n# Next server Ed25519 identity key; leave unset for the final hop.\n",
					);
					encoded.push_str("# next_server = \"<next server Ed25519 identity key>\"\n");
				}
			}
			if let Some(comment) = config_comment(line.trim()) {
				encoded.push_str(comment);
			}
		}
		encoded.push('\n');
		encoded.push_str(line);
	}
	encoded.push('\n');

	encoded.push_str(
		"
#Type of proxy, eg \"socks4\", \"socks5\", \"http\", \"https\"
#transport = \"https\"

#Proxy address, eg IP:PORT or Hostname
#address = \"\"

#Username for the proxy server authentification
#username = \"\"

#Password for the proxy server authentification
#password = \"\"

#This computer goes through a firewall that only allows connections to certain ports (Optional)
#allowed_port = [80, 443]",
	);

	Ok(encoded)
}

/// Writes the server config to the config_path given, encrypting the server_key first.
pub fn write_config(
	config_path: &PathBuf,
	server_config: &ServerConfig,
	password: &ZeroingString,
) -> Result<(), ConfigError> {
	let encrypted = EncryptedServerKey::from_secret_key(&server_config.key, password);

	let raw_config = RawConfig {
		encrypted_key: encrypted.encrypted_key,
		salt: encrypted.salt,
		nonce: encrypted.nonce,
		interval_s: server_config.interval_s,
		addr: server_config.addr,
		grin_node_url: server_config.grin_node_url.clone(),
		grin_node_foreign_api_secret_path: server_config.grin_node_foreign_api_secret_path.clone(),
		wallet_owner_url: server_config.wallet_owner_url.clone(),
		wallet_owner_secret_path: server_config.wallet_owner_secret_path.clone(),
		collect_fees: server_config.collect_fees,
		data_dir: Some(server_config.data_dir.clone()),
		prev_server: server_config.prev_server.clone(),
		next_server: server_config.next_server.clone(),
		tor: Some(server_config.tor.clone()),
	};
	let encoded = documented_config(&raw_config)?;

	let mut file = File::create(config_path).map_err(ConfigError::FileWriteError)?;
	file.write_all(encoded.as_bytes())
		.map_err(ConfigError::FileWriteError)?;

	Ok(())
}

/// Reads the server config from the config_path given and decrypts it with the provided password.
pub fn load_config(
	config_path: &Path,
	password: &ZeroingString,
) -> Result<ServerConfig, ConfigError> {
	let contents = std::fs::read_to_string(config_path).map_err(ConfigError::ReadConfigError)?;
	let raw_config: RawConfig = toml::from_str(&contents).map_err(ConfigError::DecodingError)?;

	let encrypted_key = EncryptedServerKey {
		encrypted_key: raw_config.encrypted_key,
		salt: raw_config.salt,
		nonce: raw_config.nonce,
	};
	let secret_key = encrypted_key.decrypt(password)?;

	let data_dir = raw_config.data_dir.unwrap_or_else(|| {
		mwixnet_data_path(&global::get_chain_type())
			.to_str()
			.unwrap()
			.to_string()
	});

	let tor_config = raw_config.tor.unwrap_or_else(|| TorMwixnetConfig {
		data_file_dir: data_dir.clone(),
		..Default::default()
	});

	Ok(ServerConfig {
		key: secret_key,
		interval_s: raw_config.interval_s,
		addr: raw_config.addr,
		grin_node_url: raw_config.grin_node_url,
		grin_node_foreign_api_secret_path: raw_config.grin_node_foreign_api_secret_path,
		wallet_owner_url: raw_config.wallet_owner_url,
		wallet_owner_secret_path: raw_config.wallet_owner_secret_path,
		collect_fees: raw_config.collect_fees,
		data_dir,
		prev_server: raw_config.prev_server,
		next_server: raw_config.next_server,
		tor: tor_config,
	})
}

pub fn get_grin_path(chain_type: &ChainTypes) -> PathBuf {
	grin_home_path().join(chain_type.shortname())
}

pub fn grin_home_path() -> PathBuf {
	let mut grin_path = std::env::var_os("SNAP_USER_COMMON")
		.filter(|_| matches!(std::env::var("SNAP_NAME").as_deref(), Ok("mwixnet")))
		.map(PathBuf::from)
		.or_else(dirs::home_dir)
		.unwrap_or_default();
	grin_path.push(GRIN_HOME);
	grin_path
}

pub fn node_foreign_api_secret_path(chain_type: &ChainTypes) -> PathBuf {
	let mut path = get_grin_path(chain_type);
	path.push(NODE_FOREIGN_API_SECRET_FILE_NAME);
	path
}

pub fn wallet_owner_secret_path(chain_type: &ChainTypes) -> PathBuf {
	let mut path = get_grin_path(chain_type);
	path.push(WALLET_OWNER_API_SECRET_FILE_NAME);
	path
}

pub fn mwixnet_data_path(chain_type: &ChainTypes) -> PathBuf {
	let mut path = get_grin_path(chain_type);
	path.push(MWIXNET_DATA_DIR);
	path
}

pub fn grin_node_url(chain_type: &ChainTypes) -> String {
	if *chain_type == ChainTypes::Testnet {
		"127.0.0.1:13413".into()
	} else {
		"127.0.0.1:3413".into()
	}
}

pub fn wallet_owner_url(_chain_type: &ChainTypes) -> String {
	"127.0.0.1:3420".into()
}

#[cfg(test)]
pub mod test_util {
	use super::{grin_onion, TorMwixnetConfig};
	use std::net::TcpListener;

	use crate::config::ServerConfig;
	use grin_onion::crypto::dalek::MwixnetServerIdentityKey;
	use grin_util::secp::SecretKey;
	use rand::{thread_rng, Rng};

	pub fn local_config(
		server_key: &SecretKey,
		prev_server: &Option<MwixnetServerIdentityKey>,
		next_server: &Option<MwixnetServerIdentityKey>,
	) -> Result<ServerConfig, Box<dyn std::error::Error>> {
		let data_dir: String = std::env::temp_dir()
			.join(format!("mwixnet_data_{}", thread_rng().gen::<u64>()))
			.to_str()
			.unwrap()
			.into();
		let tor = TorMwixnetConfig {
			data_file_dir: data_dir.clone(),
			..Default::default()
		};
		let config = ServerConfig {
			key: server_key.clone(),
			interval_s: 1,
			addr: TcpListener::bind("127.0.0.1:0")?.local_addr()?,
			grin_node_url: "127.0.0.1:3413".parse()?,
			grin_node_foreign_api_secret_path: None,
			wallet_owner_url: "127.0.0.1:3420".parse()?,
			wallet_owner_secret_path: None,
			collect_fees: true,
			data_dir,
			prev_server: prev_server.clone(),
			next_server: next_server.clone(),
			tor,
		};
		Ok(config)
	}
}

#[cfg(test)]
mod tests {
	use super::grin_onion;
	use grin_onion::crypto::secp;

	use super::*;

	#[test]
	fn public_route() {
		global::set_local_chain_type(ChainTypes::Testnet);
		let first = secp::random_secret(false);
		let second = secp::random_secret(false);
		let swap = test_util::local_config(
			&first,
			&None,
			&Some(MwixnetServerIdentityKey::from_secret(&second)),
		)
		.unwrap();
		let mixer = test_util::local_config(&second, &Some(swap.server_pubkey()), &None).unwrap();
		let info = swap.server_info(0);
		assert_eq!(info.network, "testnet");
		assert_eq!(info.minimum_fee, 12_500_000);
		assert_eq!(info.round_interval_s, Some(swap.interval_s));
		assert_eq!(mixer.server_info(0).minimum_fee, 1_500_000);
		assert_eq!(mixer.server_info(0).round_interval_s, None);
		let route = swap.public_route();
		assert_eq!(route.server.role, "swap");
		assert_eq!(route.server.onion_key, swap.onion_pubkey().to_hex());
		assert_eq!(
			route.next.as_ref().unwrap().identity_key,
			mixer.server_pubkey().to_hex()
		);
		assert_eq!(
			route.next.as_ref().unwrap().onion_address,
			mixer.public_route().server.onion_address
		);
		assert_eq!(mixer.public_route().server.role, "mixer");
		assert!(mixer.public_route().next.is_none());
		let value = serde_json::to_value(route).unwrap();
		assert_eq!(value.as_object().unwrap().len(), 3);
		assert_eq!(value["server"].as_object().unwrap().len(), 4);
		assert_eq!(value["next"].as_object().unwrap().len(), 2);
		let mut changed = swap.clone();
		changed.next_server = None;
		assert!(changed.public_route().next.is_none());
	}

	#[test]
	fn server_key_encrypt() {
		let password = ZeroingString::from("password");
		let server_key = secp::random_secret(false);
		let mut enc_key = EncryptedServerKey::from_secret_key(&server_key, &password);
		let decrypted_key = enc_key.decrypt(&password).unwrap();
		assert_eq!(server_key, decrypted_key);

		// Wrong password
		let decrypted_key = enc_key.decrypt("wrongpass");
		assert!(decrypted_key.is_err());

		// Wrong nonce
		enc_key.nonce = "wrongnonce".to_owned();
		let decrypted_key = enc_key.decrypt(&password);
		assert!(decrypted_key.is_err());
	}

	#[test]
	fn onion_pubkey() {
		let server_key = secp::SecretKey::from_slice(
			&secp::Secp256k1::new(),
			&grin_util::from_hex(
				"a129111d283b13bf93957c06bf6605c3417b4b89db4b5cb2e7dab2c15e36e0a4",
			)
			.unwrap(),
		)
		.unwrap();
		let config = test_util::local_config(&server_key, &None, &None).unwrap();

		assert_eq!(
			config.onion_pubkey().to_hex(),
			"96ced236bdf1aca722ef68b818445755e6ed4bacf23e19d7b71c43efc5f0077b"
		);
	}

	#[test]
	fn uses_node_foreign_api_secret_path() {
		let path = node_foreign_api_secret_path(&ChainTypes::Testnet);
		assert_eq!(path.file_name().unwrap(), ".foreign_api_secret");
	}

	#[test]
	fn writes_config_help() {
		let server_key = secp::random_secret(false);
		let mut config = test_util::local_config(&server_key, &None, &None).unwrap();
		config.tor.bridge.bridge_line = Some(
			"192.0.2.1:9001 0123456789ABCDEF0123456789ABCDEF01234567\n192.0.2.2:9001 0123456789ABCDEF0123456789ABCDEF01234567".into(),
		);
		let password = ZeroingString::from("password");
		let path =
			std::env::temp_dir().join(format!("mwixnet-config-{}.toml", thread_rng().gen::<u64>()));

		write_config(&path, &config, &password).unwrap();
		let contents = std::fs::read_to_string(&path).unwrap();
		let loaded = load_config(&path, &password).unwrap();
		std::fs::remove_file(path).unwrap();

		assert!(contents.contains("# Seconds between mixing rounds.\ninterval_s ="));
		assert!(contents.contains("interval_s = 1\n\n# Local RPC bind address"));
		assert!(contents.contains(
			"# Collect excess hop fees in the wallet; false pays all hop fees to miners.\ncollect_fees ="
		));
		assert!(contents.contains(&format!(
			"# Minimum Tor circuit build timeout in milliseconds.\nmin_circuit_timeout_ms = {}",
			MIN_CIRCUIT_TIMEOUT_MS
		)));
		assert!(contents.contains(
			"# Previous server Ed25519 identity key; setting it makes this server a mixer.\n# prev_server ="
		));
		assert!(contents.contains(
			"# Next server Ed25519 identity key; leave unset for the final hop.\n# next_server ="
		));
		assert_eq!(loaded, config);
	}
}
