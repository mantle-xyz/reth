//! `--rpc.send-raw-transaction-sync-timeout` of the `op-reth` binary.
//!
//! reth parses the flag but never passes it on to the `eth` API; `main.rs` does. Only running the
//! binary covers that, so these tests start it and talk to it over IPC.

#![cfg(unix)]

use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

/// A transfer with nonce 5 on the `dev` chain, from an account funded there whose nonce is 0. The
/// pool accepts it, but no block can include it.
const NONCE_GAP_TX: &str = "0x02f86d82053905843b9aca0085174876e80082520894f39fd6e51aad88f6f4ce6ab8827279cfffb922660180c080a0805a5575d514ba2a437cfc098f4953c05188057f808b7db89fd4671ca4fca546a053c801811e942f421ea275e1fdadd10fd9d0f0a1e94ab01b03e26464981ed196";

/// How long the node may take to open its IPC endpoint.
const STARTUP: Duration = Duration::from_secs(60);

/// Kills the node when the test ends, also when it fails.
struct Node(Child);

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `op-reth node` on the `dev` chain in `dir`, without mining, and connects to its IPC
/// endpoint.
fn start(dir: &Path, args: &[&str]) -> (Node, UnixStream) {
    let ipc = dir.join("ipc");
    let log = dir.join("log");
    let output = File::create(&log).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_op-reth"))
        .args(["node", "--chain", "dev", "--disable-discovery"])
        .args(["--port", "0", "--authrpc.port", "0", "--log.file.max-files", "0"])
        .arg("--datadir")
        .arg(dir.join("data"))
        .arg("--ipcpath")
        .arg(&ipc)
        .args(args)
        .stdout(output.try_clone().unwrap())
        .stderr(output)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let mut node = Node(child);

    let started = Instant::now();
    loop {
        if let Ok(stream) = UnixStream::connect(&ipc) {
            return (node, stream);
        }
        let exited = node.0.try_wait().unwrap();
        assert!(
            exited.is_none() && started.elapsed() < STARTUP,
            "no IPC endpoint, exit status {exited:?}:\n{}",
            fs::read_to_string(&log).unwrap()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Asks for a wait far above the configured one, for a transaction that no block includes.
fn check(args: &[&str]) {
    let dir = tempfile::tempdir().unwrap();
    let args = [&["--rpc.send-raw-transaction-sync-timeout", "2s"], args].concat();
    let (_node, mut stream) = start(dir.path(), &args);

    let sent = Instant::now();
    writeln!(
        stream,
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransactionSync","params":["{NONCE_GAP_TX}",100000]}}"#
    )
    .unwrap();
    let mut response = String::new();
    BufReader::new(stream).read_line(&mut response).unwrap();
    let waited = sent.elapsed();

    assert!(response.contains("wasn't confirmed within 2s"), "{response}");
    assert!(waited >= Duration::from_secs(2), "answered after {waited:?}");
}

#[test]
fn the_flag_limits_the_wait() {
    check(&[]);
}

/// The flashblocks consumer replaces `eth_sendRawTransactionSync` with its own. Nothing listens at
/// the URL: the consumer keeps reconnecting.
#[test]
fn the_flag_limits_the_wait_of_the_flashblocks_consumer() {
    check(&["--flashblocks.websocket-url", "ws://127.0.0.1:1"]);
}
