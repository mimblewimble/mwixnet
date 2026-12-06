#[macro_use]
extern crate clap;

use clap::App;
use rand::{thread_rng, Rng};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::{sleep, spawn};
use std::time::Duration;

use grin_core::global;
use grin_core::global::ChainTypes;
use grin_onion::crypto;
use grin_onion::crypto::dalek::MwixnetServerIdentityKey;
use grin_tor::ov3::OnionV3Address;
use grin_tor::{start_onion_service, start_tor, stop_onion_service, stop_tor};
use grin_util::{StopState, ToHex, ZeroingString};
use grin_wallet_libwallet::mwixnet::onion as grin_onion;
use mwixnet::config::{self, ServerConfig, TorMwixnetConfig};
use mwixnet::mix_client::{MixClient, MixClientImpl};
use mwixnet::node::GrinNode;
use mwixnet::node::HttpGrinNode;
use mwixnet::servers;
use mwixnet::store::SwapStore;
use mwixnet::wallet::{HttpWallet, Wallet};

const DEFAULT_INTERVAL: u32 = 12 * 60 * 60;

struct StderrLogger;

impl log::Log for StderrLogger {
	fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
		metadata.level() <= log::max_level()
			&& (metadata.target().starts_with("mwixnet")
				|| metadata.target().starts_with("arti_client")
				|| metadata.target().starts_with("tor_")
				|| metadata.target().starts_with("grin_"))
	}

	fn log(&self, record: &log::Record<'_>) {
		if self.enabled(record.metadata()) {
			eprintln!("{} {} - {}", record.level(), record.target(), record.args());
		}
	}

	fn flush(&self) {}
}

static LOGGER: StderrLogger = StderrLogger;

fn init_logging() {
	if log::set_logger(&LOGGER).is_ok() {
		let level = std::env::var("MWIXNET_LOG")
			.ok()
			.and_then(|level| level.parse().ok())
			.unwrap_or(log::LevelFilter::Info);
		log::set_max_level(level);
	}
}

fn interval_elapsed(elapsed: &mut u32, interval: u32) -> bool {
	*elapsed = elapsed.saturating_add(1);
	if *elapsed >= interval {
		*elapsed = 0;
		true
	} else {
		false
	}
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
	real_main()
}

fn real_main() -> Result<(), Box<dyn std::error::Error>> {
	init_logging();

	let yml = load_yaml!("mwixnet.yml");
	let args = App::from_yaml(yml)
		.version(env!("CARGO_PKG_VERSION"))
		.get_matches();
	let server_pass_file = args.value_of("server_pass_file");
	let chain_type = if args.is_present("testnet") {
		ChainTypes::Testnet
	} else {
		ChainTypes::Mainnet
	};
	global::init_global_chain_type(chain_type);

	let config_path = match args.value_of("config_file") {
		Some(path) => PathBuf::from(path),
		None => {
			let mut grin_path = config::get_grin_path(&chain_type);
			if args.subcommand_name() == Some("init-config") {
				std::fs::create_dir_all(&grin_path)?;
			}
			grin_path.push("mwixnet-config.toml");
			grin_path
		}
	};

	let round_time = args
		.value_of("round_time")
		.map(|t| t.parse::<u32>().unwrap());
	let bind_addr = args.value_of("bind_addr");
	let grin_node_url = args.value_of("grin_node_url");
	let grin_node_foreign_api_secret_path = args.value_of("grin_node_foreign_api_secret_path");
	let wallet_owner_url = args.value_of("wallet_owner_url");
	let wallet_owner_secret_path = args.value_of("wallet_owner_secret_path");
	let no_fee_collection = args.is_present("no_fee_collection");
	let data_dir = args.value_of("data_dir");

	let server_identity = |data: &str| -> MwixnetServerIdentityKey {
		MwixnetServerIdentityKey::from_hex(data).unwrap_or_else(|_| match OnionV3Address::try_from(
			data,
		) {
			Ok(a) => {
				let key = a.to_ed25519().unwrap();
				MwixnetServerIdentityKey::from_hex(key.to_hex().as_str()).unwrap()
			}
			Err(e) => panic!("Can not get server key from {}: {}", data, e),
		})
	};
	let prev_server = args.value_of("prev_server").map(server_identity);
	let next_server = args.value_of("next_server").map(server_identity);

	// Write a new config file if init-config command is supplied
	if let ("init-config", Some(_)) = args.subcommand() {
		if config_path.exists() {
			panic!(
				"Config file already exists at {}",
				config_path.to_string_lossy()
			);
		}

		let data_dir = match data_dir {
			Some(p) => p.to_owned().replace("\\", "/"),
			None => config::mwixnet_data_path(&chain_type)
				.to_str()
				.unwrap()
				.to_owned(),
		};
		let tor_config = TorMwixnetConfig {
			data_file_dir: data_dir.clone(),
			..Default::default()
		};
		let server_config = ServerConfig {
			key: crypto::secp::random_secret(false),
			interval_s: round_time.unwrap_or(DEFAULT_INTERVAL),
			addr: bind_addr.unwrap_or("127.0.0.1:3000").parse()?,
			grin_node_url: match grin_node_url {
				Some(u) => u.parse()?,
				None => config::grin_node_url(&chain_type),
			},
			grin_node_foreign_api_secret_path: match grin_node_foreign_api_secret_path {
				Some(p) => Some(p.to_owned()),
				None => config::node_foreign_api_secret_path(&chain_type)
					.to_str()
					.map(|p| p.to_owned()),
			},
			wallet_owner_url: match wallet_owner_url {
				Some(u) => u.parse()?,
				None => config::wallet_owner_url(&chain_type),
			},
			wallet_owner_secret_path: match wallet_owner_secret_path {
				Some(p) => Some(p.to_owned()),
				None => config::wallet_owner_secret_path(&chain_type)
					.to_str()
					.map(|p| p.to_owned()),
			},
			collect_fees: !no_fee_collection,
			data_dir,
			prev_server,
			next_server,
			tor: tor_config,
		};

		let password = server_password(server_pass_file, true)?;
		config::write_config(&config_path, &server_config, &password)?;
		println!(
			"Config file written to {:?}. Please back this file up in a safe place.",
			config_path
		);
		return Ok(());
	}

	if !config_path.exists() {
		panic!(
			"No public address configured (Config file not found). {}",
			config_path.to_string_lossy()
		);
	}

	let password = server_password(server_pass_file, false)?;
	let mut server_config = config::load_config(&config_path, &password)?;
	if no_fee_collection {
		server_config.collect_fees = false;
	}

	// Write a new config file if init-config command is supplied
	if let ("pubkey", Some(_)) = args.subcommand() {
		let sub_args = args.subcommand_matches("pubkey").unwrap();
		let server_pubkey = server_config.server_pubkey();
		if sub_args.is_present("output_file") {
			//output server pubkey to file
			let output_file = sub_args.value_of("output_file").unwrap();
			std::fs::write(output_file, server_pubkey.to_hex())?;
			println!("Server pubkey written to file: {}", output_file);
		} else {
			println!("{}", server_pubkey.to_hex());
		}
		return Ok(());
	}

	if let ("onion-address", Some(_)) = args.subcommand() {
		let sub_args = args.subcommand_matches("onion-address").unwrap();
		let server_address = format!("{}.onion", server_config.onion_address());
		if sub_args.is_present("output_file") {
			let output_file = sub_args.value_of("output_file").unwrap();
			std::fs::write(output_file, server_address)?;
			println!("Server onion address written to file: {}", output_file);
		} else {
			println!("{}", server_address);
		}
		return Ok(());
	}

	if let ("onion-pubkey", Some(_)) = args.subcommand() {
		let sub_args = args.subcommand_matches("onion-pubkey").unwrap();
		let onion_pubkey = server_config.onion_pubkey();
		if sub_args.is_present("output_file") {
			let output_file = sub_args.value_of("output_file").unwrap();
			std::fs::write(output_file, onion_pubkey.to_hex())?;
			println!("Onion pubkey written to file: {}", output_file);
		} else {
			println!("{}", onion_pubkey.to_hex());
		}
		return Ok(());
	}

	// Override grin_node_url, if supplied
	if let Some(grin_node_url) = grin_node_url {
		server_config.grin_node_url = grin_node_url.parse()?;
	}

	// Override data_dir, if supplied
	if let Some(path) = data_dir {
		server_config.data_dir = path.to_owned().replace("\\", "/");
		server_config.tor.data_file_dir = server_config.data_dir.to_owned();
	}

	// Override grin_node_foreign_api_secret_path, if supplied
	if let Some(path) = grin_node_foreign_api_secret_path {
		server_config.grin_node_foreign_api_secret_path = Some(path.to_owned());
	}

	// Override wallet_owner_url, if supplied
	if let Some(wallet_owner_url) = wallet_owner_url {
		server_config.wallet_owner_url = wallet_owner_url.parse()?;
	}

	// Override wallet_owner_secret_path, if supplied
	if let Some(wallet_owner_secret_path) = wallet_owner_secret_path {
		server_config.wallet_owner_secret_path = Some(wallet_owner_secret_path.to_owned());
	}

	// Override bind_addr, if supplied
	if let Some(bind_addr) = bind_addr {
		server_config.addr = bind_addr.parse()?;
	}

	// Override prev_server, if supplied
	if let Some(prev_server) = prev_server {
		server_config.prev_server = Some(prev_server);
	}

	// Override next_server, if supplied
	if let Some(next_server) = next_server {
		server_config.next_server = Some(next_server);
	}

	// Create GrinNode
	let node = HttpGrinNode::new(
		&server_config.grin_node_url,
		&server_config.node_foreign_api_secret(),
	);

	// Node API health check
	let rt = tokio::runtime::Builder::new_multi_thread()
		.enable_all()
		.build()?;

	let rt_handle = rt.handle().clone();

	if let Err(e) = rt_handle.block_on(node.async_get_chain_tip()) {
		eprintln!("Node communication failure. Is node listening?");
		return Err(e.into());
	};

	// Open wallet when collecting excess hop fees.
	let wallet: Option<Arc<dyn Wallet>> = if server_config.collect_fees {
		let wallet_pass = prompt_wallet_password(&args.value_of("wallet_pass"));
		let wallet = rt_handle.block_on(HttpWallet::async_open_wallet(
			&server_config.wallet_owner_url,
			&server_config.wallet_owner_api_secret(),
			&wallet_pass,
		));
		match wallet {
			Ok(w) => Some(Arc::new(w)),
			Err(e) => {
				eprintln!("Wallet communication failure. Is wallet listening?");
				return Err(e.into());
			}
		}
	} else {
		println!("Fee collection disabled; hop fees will be paid to miners.");
		None
	};

	// Start Tor service.
	if server_config.next_server.is_some() {
		start_tor(&server_config.tor)?;
	}
	start_onion_service(
		server_config.key.clone(),
		server_config.addr.to_string().as_str(),
		&server_config.tor,
	)?;

	let stop_state = Arc::new(StopState::new());
	let stop_state_clone = stop_state.clone();

	let onion_address = server_config.onion_address().to_string();
	rt_handle.spawn(async move {
		build_signals_fut().await;
		if let Err(error) = tokio::task::spawn_blocking(move || {
			if let Err(error) = stop_onion_service(onion_address) {
				eprintln!("Could not stop Tor service cleanly: {error}");
			}
			if let Err(error) = stop_tor() {
				eprintln!("Could not stop Tor sender cleanly: {error}");
			}
		})
		.await
		{
			eprintln!("Tor shutdown task failed: {error}");
		}
		stop_state_clone.stop();
	});

	let next_mixer: Option<Arc<dyn MixClient>> = server_config.next_server.clone().map(|pk| {
		let client: Arc<dyn MixClient> =
			Arc::new(MixClientImpl::new(server_config.clone(), pk.clone()));
		client
	});

	if server_config.prev_server.is_some() {
		// Start the JSON-RPC HTTP 'mix' server
		println!(
			"Starting MIX server\nEd25519 identity key: {}\nX25519 onion key: {}",
			server_config.server_pubkey().to_hex(),
			server_config.onion_pubkey().to_hex()
		);

		let (_, http_server) = servers::mix_rpc::listen(
			&rt_handle,
			server_config,
			next_mixer,
			wallet,
			Arc::new(node),
		)?;

		let close_handle = http_server.close_handle();
		let round_handle = spawn(move || loop {
			if stop_state.is_stopped() {
				let _ = close_handle.try_send(());
				break;
			}

			sleep(Duration::from_millis(100));
		});

		http_server.wait();
		round_handle.join().unwrap();
	} else {
		println!(
			"Starting SWAP server\nEd25519 identity key: {}\nX25519 onion key: {}",
			server_config.server_pubkey().to_hex(),
			server_config.onion_pubkey().to_hex()
		);

		// Open SwapStore
		let store = SwapStore::new(server_config.data_dir.as_str())?;

		// Start the mwixnet JSON-RPC HTTP 'swap' server
		let (swap_server, http_server) = servers::swap_rpc::listen(
			rt.handle(),
			&server_config,
			next_mixer,
			wallet,
			Arc::new(node),
			store,
		)?;

		let close_handle = http_server.close_handle();
		let round_handle = spawn(move || {
			let mut rng = thread_rng();
			let mut secs = 0u32;
			let mut reorg_secs = 0u32;
			let mut reorg_window = rng.gen_range(900u32, 3600u32);
			let server = swap_server.clone();
			rt.block_on(async {
				tokio::select! {
					result = async { server.lock().await.check_pending().await } => {
						if let Err(error) = result {
							log::error!("Pending swap check failed: {}", error);
						}
					}
					_ = async {
						while !stop_state.is_stopped() {
							tokio::time::sleep(Duration::from_millis(100)).await;
						}
					} => {}
				}
			});

			loop {
				if stop_state.is_stopped() {
					let _ = close_handle.try_send(());
					break;
				}

				sleep(Duration::from_secs(1));
				let run_round = interval_elapsed(&mut secs, server_config.interval_s);
				let check_reorg = interval_elapsed(&mut reorg_secs, reorg_window);
				if check_reorg {
					reorg_window = rng.gen_range(900u32, 3600u32);
				}

				if run_round || check_reorg {
					let server_clone = server.clone();
					rt.spawn(async move {
						let server = server_clone.lock().await;
						if check_reorg {
							if let Err(error) = server.check_pending().await {
								log::error!("Pending swap check failed: {}", error);
							}
						}

						if run_round {
							if let Err(error) = server.execute_round().await {
								log::error!("Swap round failed: {}", error);
							}
						}
					});
				}
			}
		});

		http_server.wait();
		round_handle.join().unwrap();
	}

	Ok(())
}

#[cfg(unix)]
async fn build_signals_fut() {
	use tokio::signal::unix::{signal, SignalKind};

	// Listen for SIGINT, SIGQUIT, and SIGTERM
	let mut terminate_signal =
		signal(SignalKind::terminate()).expect("failed to create terminate signal");
	let mut quit_signal = signal(SignalKind::quit()).expect("failed to create quit signal");
	let mut interrupt_signal =
		signal(SignalKind::interrupt()).expect("failed to create interrupt signal");

	futures::future::select_all(vec![
		Box::pin(terminate_signal.recv()),
		Box::pin(quit_signal.recv()),
		Box::pin(interrupt_signal.recv()),
	])
	.await;
}

#[cfg(not(unix))]
async fn build_signals_fut() {
	tokio::signal::ctrl_c()
		.await
		.expect("failed to install CTRL+C signal handler");
}

fn prompt_password() -> ZeroingString {
	ZeroingString::from(rpassword::prompt_password_stdout("Server password: ").unwrap())
}

fn prompt_password_confirm() -> ZeroingString {
	let mut first = "first".to_string();
	let mut second = "second".to_string();
	while first != second {
		first = rpassword::prompt_password_stdout("Server password: ").unwrap();
		second = rpassword::prompt_password_stdout("Confirm server password: ").unwrap();
	}
	ZeroingString::from(first)
}

fn prompt_wallet_password(wallet_pass: &Option<&str>) -> ZeroingString {
	match *wallet_pass {
		Some(wallet_pass) => ZeroingString::from(wallet_pass),
		None => {
			ZeroingString::from(rpassword::prompt_password_stdout("Wallet password: ").unwrap())
		}
	}
}

fn server_password(
	password_file: Option<&str>,
	confirm: bool,
) -> Result<ZeroingString, std::io::Error> {
	if let Some(path) = password_file {
		let mut password = std::fs::read_to_string(path)?;
		while password.ends_with('\n') || password.ends_with('\r') {
			password.pop();
		}
		return Ok(ZeroingString::from(password));
	}

	Ok(if confirm {
		prompt_password_confirm()
	} else {
		prompt_password()
	})
}

#[cfg(test)]
mod tests {
	use super::{global, interval_elapsed, server_password, ChainTypes};

	#[test]
	fn independent_intervals() {
		let mut round_elapsed = 0;
		let mut reorg_elapsed = 0;
		let mut rounds = 0;
		let mut reorg_checks = 0;

		for _ in 0..10 {
			rounds += interval_elapsed(&mut round_elapsed, 2) as u32;
			reorg_checks += interval_elapsed(&mut reorg_elapsed, 5) as u32;
		}

		assert_eq!(rounds, 5);
		assert_eq!(reorg_checks, 2);
	}

	#[test]
	fn chain_type_is_available_to_worker_threads() {
		global::init_global_chain_type(ChainTypes::Testnet);
		let worker_chain_type = std::thread::spawn(global::get_chain_type).join().unwrap();
		assert_eq!(worker_chain_type, ChainTypes::Testnet);
	}

	#[test]
	fn reads_server_password_file() {
		let path =
			std::env::temp_dir().join(format!("mwixnet-server-password-{}", std::process::id()));
		std::fs::write(&path, "test\r\n").unwrap();

		let password = server_password(path.to_str(), false).unwrap();
		std::fs::remove_file(path).unwrap();

		assert_eq!(&*password, "test");
	}
}
