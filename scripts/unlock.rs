//! Helper estático exclusivo de la medición con la cuenta canario.
#![forbid(unsafe_code)]
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

fn main() -> std::io::Result<()> {
    let mut socket = UnixStream::connect("/run/vaultmcp/admin.sock")?;
    socket.set_read_timeout(Some(Duration::from_secs(90)))?;
    writeln!(
        socket,
        r#"{{"op":"unlock","password":"CANARY-MASTER-7f3a"}}"#
    )?;
    let mut line = String::new();
    BufReader::new(socket).read_line(&mut line)?;
    assert!(line.trim() == r#"{"status":"unlocked"}"#, "unlock failed");
    Ok(())
}
