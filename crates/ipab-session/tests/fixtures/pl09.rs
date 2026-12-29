use std::io::{self, Write};
use std::process::{Command, Stdio};

use ipab_protocol::{encode_up_frame, parse_down_frame, Bytes, Down, Payload, Up};

#[allow(clippy::zombie_processes)] // The supervised process tree owns the descendant cleanup.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    match std::env::args().nth(1).as_deref() {
        Some("--version") => println!("v22.0.0"),
        Some("--hold-pipes") => {
            // Hold the inherited handles until supervision kills us or the test closes stdin.
            io::copy(&mut io::stdin().lock(), &mut io::sink())?;
        }
        Some("--") => {
            let mut line = String::new();
            io::stdin().read_line(&mut line)?;
            // EOF also lets the fixture exit cleanly if the test drops the session.
            if line.is_empty() {
                return Ok(());
            }
            let Down::Request { .. } = parse_down_frame(line.as_bytes())? else {
                return Err("expected a request to leave pending".into());
            };
            let descendant = Command::new(std::env::current_exe()?)
                .arg("--hold-pipes")
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .spawn()?;
            // Report the spawn without replying. The descendant outlives this process.
            let payload = Payload {
                data: Bytes::new(descendant.id().to_le_bytes().to_vec()),
            };
            let mut stdout = io::stdout().lock();
            stdout.write_all(&encode_up_frame(&Up::Message { payload })?)?;
            stdout.flush()?;
        }
        _ => return Err("unexpected PL-09 fixture invocation".into()),
    }
    Ok(())
}
