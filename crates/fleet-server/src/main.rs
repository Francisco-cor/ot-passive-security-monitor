#![forbid(unsafe_code)]

use std::net::SocketAddr;

use ot_fleet_server::{AppState, build_router};

#[tokio::main]
async fn main() {
    let bind_addr: SocketAddr = std::env::var("OT_FLEET_BIND")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_owned())
        .parse()
        .expect("invalid OT_FLEET_BIND socket address");

    let state = AppState::new(120, 50.0);
    let app = build_router(state);

    eprintln!("ot-fleet-server listening on http://{bind_addr}");
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("failed to bind TCP listener");
    axum::serve(listener, app).await.expect("server error");
}
