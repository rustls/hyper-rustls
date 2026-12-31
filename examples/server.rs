//! Simple HTTPS echo service based on hyper_util and rustls
//!
//! First parameter is the mandatory port to use.
//! Certificate and private key are hardcoded to sample files.
//! hyper will automatically use HTTP/2 if a client starts talking HTTP/2,
//! otherwise HTTP/1.1 will be used.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::{env, io};

use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

fn main() {
    // Serve an echo service over HTTPS, with proper error handling.
    if let Err(e) = run_server() {
        eprintln!("FAILED: {e}");
        std::process::exit(1);
    }
}

fn error(err: String) -> io::Error {
    io::Error::other(err)
}

#[tokio::main]
async fn run_server() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    #[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
    #[expect(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    #[cfg(feature = "aws-lc-rs")]
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

    // First parameter is port number (optional, defaults to 1337)
    let port = match env::args().nth(1) {
        Some(ref p) => p.parse()?,
        None => 1337,
    };
    let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port);

    // Load public certificate.
    let certs = CertificateDer::pem_file_iter("examples/sample.pem")?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| error(format!("could not read certificate file: {e}")))?;
    // Load private key.
    let key = PrivateKeyDer::from_pem_file("examples/sample.rsa")
        .map_err(|e| error(format!("could not read private key file: {e}")))?;

    // Create a TCP listener via tokio.
    let incoming = TcpListener::bind(&addr).await?;
    let addr = incoming.local_addr()?;

    println!("Starting to serve on https://{addr}");

    // Allow clients with a trusted certificate, but do not require one.
    let client_cert = certs
        .last()
        .ok_or_else(|| error("certificate chain is empty".to_string()))?;
    let mut client_auth_roots = RootCertStore::empty();
    client_auth_roots
        .add(client_cert.clone())
        .map_err(|e| error(e.to_string()))?;
    let client_cert_verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(client_auth_roots),
        provider.clone(),
    )
        .allow_unauthenticated()
        .build()
        .map_err(|e| error(e.to_string()))?;

    // Build TLS configuration.
    let mut server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_client_cert_verifier(client_cert_verifier)
        .with_single_cert(certs, key)
        .map_err(|e| error(e.to_string()))?;
    server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"http/1.0".to_vec()];
    let tls_acceptor = TlsAcceptor::from(Arc::new(server_config));

    loop {
        let (tcp_stream, _remote_addr) = incoming.accept().await?;

        let tls_acceptor = tls_acceptor.clone();
        tokio::spawn(async move {
            let tls_stream = match tls_acceptor.accept(tcp_stream).await {
                Ok(tls_stream) => tls_stream,
                Err(err) => {
                    eprintln!("failed to perform tls handshake: {err:#}");
                    return;
                }
            };
            let peer_certificates = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .map(|certificates| Arc::<[CertificateDer<'static>]>::from(certificates.to_vec()));
            let service = service_fn(move |req| echo(req, peer_certificates.clone()));
            if let Err(err) = Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls_stream), service)
                .await
            {
                eprintln!("failed to serve connection: {err:#}");
            }
        });
    }
}

// Custom echo service, handling two different routes and a
// catch-all 404 responder.
async fn echo(
    req: Request<Incoming>,
    peer_certificates: Option<Arc<[CertificateDer<'static>]>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let mut response = Response::new(Full::default());
    match (req.method(), req.uri().path()) {
        // Help route.
        (&Method::GET, "/") => {
            *response.body_mut() = Full::from("Try POST /echo\n");
        }
        (&Method::GET, "/peer-certificates") => {
            *response.body_mut() = Full::from(
                if peer_certificates
                    .as_ref()
                    .is_some_and(|certificates| !certificates.is_empty())
                {
                    "client certificate received\n"
                } else {
                    "no client certificate received\n"
                },
            );
        }
        // Echo service route.
        (&Method::POST, "/echo") => {
            *response.body_mut() = Full::from(
                req.into_body()
                    .collect()
                    .await?
                    .to_bytes(),
            );
        }
        // Catch-all 404.
        _ => {
            *response.status_mut() = StatusCode::NOT_FOUND;
        }
    };
    Ok(response)
}
