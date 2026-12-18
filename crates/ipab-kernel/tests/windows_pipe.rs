#![cfg(windows)]

use std::os::windows::io::AsRawHandle;
use std::time::Duration;

use ipab_kernel::{KernelConfig, KernelDaemon};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::ClientOptions;
use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

#[tokio::test]
async fn ipc_09_10_identification_pipe_authenticates_after_first_byte() {
    let tmp = tempfile::tempdir().unwrap();
    let config = KernelConfig::new(tmp.path().join("workbench"));
    let daemon = KernelDaemon::start(config.clone()).await.unwrap();
    assert!(KernelDaemon::start(config).await.is_err());
    let mut client = ClientOptions::new()
        .security_qos_flags(SECURITY_IDENTIFICATION)
        .open(daemon.endpoint().pipe_name())
        .unwrap();
    let mut pid = 0;
    #[allow(unsafe_code)]
    let ok = unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) };
    assert_ne!(ok, 0);
    assert_eq!(pid, std::process::id());
    client.write_all(b"P").await.unwrap();
    client.write_all(b"OST /v1/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
    let mut status = [0; 12];
    tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut status))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&status, b"HTTP/1.1 200");
    daemon.shutdown().await.unwrap();
}
