use std::env;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn examples_dir() -> PathBuf {
    let target_dir: PathBuf = env::var("CARGO_TARGET_DIR")
        .unwrap_or_else(|_| "target".to_string())
        .into();
    target_dir
        .join("debug")
        .join("examples")
}

fn server_command() -> Command {
    Command::new(examples_dir().join("server"))
}

fn start_server() -> (Child, SocketAddr) {
    let mut srv = server_command()
        .arg("0")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("cannot run server example");

    let stdout = srv
        .stdout
        .take()
        .expect("failed to get stdout");

    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .expect("failed to read line");

    let addr = line
        .trim()
        .strip_prefix("Starting to serve on https://")
        .expect("unexpected output")
        .parse()
        .expect("failed to parse socket address");

    (srv, addr)
}

fn client_command() -> Command {
    Command::new(examples_dir().join("client"))
}

#[test]
fn client() {
    let rc = client_command()
        .arg("https://google.com")
        .output()
        .expect("cannot run client example");

    if !rc.status.success() {
        assert_eq!(String::from_utf8_lossy(&rc.stdout), "");
        assert_eq!(String::from_utf8_lossy(&rc.stderr), "");
        panic!("test failed");
    }
}

#[test]
fn server() {
    let (mut srv, addr) = start_server();

    let output = Command::new("curl")
        .arg("--insecure")
        .arg("--http1.0")
        .arg(format!("https://localhost:{}", addr.port()))
        .output()
        .expect("cannot run curl");

    srv.kill().unwrap();
    srv.wait()
        .expect("failed to wait on server process");

    if !output.status.success() {
        let version_stdout = Command::new("curl")
            .arg("--version")
            .output()
            .expect("cannot run curl to collect --version")
            .stdout;
        println!("curl version: {}", String::from_utf8_lossy(&version_stdout));
        println!("curl stderr:\n{}", String::from_utf8_lossy(&output.stderr));
    }

    assert_eq!(String::from_utf8_lossy(&output.stdout), "Try POST /echo\n");
}

#[test]
fn server_provides_peer_certificates_to_service() {
    let (mut srv, addr) = start_server();

    let output = tokio::runtime::Runtime::new().unwrap().block_on(async {
        let certs = CertificateDer::pem_file_iter("examples/sample.pem")
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file("examples/sample.rsa").unwrap();

        let mut roots = RootCertStore::empty();
        roots.add(certs.last().unwrap().clone()).unwrap();
        #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
        #[expect(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        #[cfg(feature = "aws-lc-rs")]
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)
            .unwrap();
        let connector = TlsConnector::from(Arc::new(config));
        let tcp_stream = TcpStream::connect(addr).await.unwrap();
        let server_name = ServerName::try_from("localhost".to_owned()).unwrap();
        let mut tls_stream = connector.connect(server_name, tcp_stream).await.unwrap();
        tls_stream
            .write_all(
                b"GET /peer-certificates HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        tls_stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).unwrap()
    });

    srv.kill().unwrap();
    srv.wait()
        .expect("failed to wait on server process");

    assert!(
        output.ends_with("client certificate received\n"),
        "unexpected response: {output}"
    );
}

#[test]
fn custom_ca_store() {
    let (mut srv, addr) = start_server();

    let rc = client_command()
        .arg(format!("https://localhost:{}", addr.port()))
        .arg("examples/sample.pem")
        .output()
        .expect("cannot run client example");

    srv.kill().unwrap();
    srv.wait()
        .expect("failed to wait on server process");

    if !rc.status.success() {
        assert_eq!(String::from_utf8_lossy(&rc.stdout), "");
        assert_eq!(String::from_utf8_lossy(&rc.stderr), "");
        panic!("test failed");
    }
}
