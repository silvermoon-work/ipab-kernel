use super::{bind, read_chunk, request, start_get, status};
use ipab_kernel::{DownloadBufferHook, KernelConfig, KernelDaemon};
use ipab_protocol::{v2::Target, Cid, Path};
use ipab_store::{car::read_car_v1_blocks, unixfs::CHUNK_SIZE, StoreIoCheckpoint};
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::io::{AsyncBufRead, AsyncReadExt};

const TIMEOUT: Duration = Duration::from_secs(15);
const MAX_SEGMENT: usize = 256 * 1024;
const PATH: &str = "/payload";

fn data() -> Vec<u8> {
    let mut data = vec![b'x'; CHUNK_SIZE * 24];
    for (i, chunk) in data.chunks_mut(CHUNK_SIZE).enumerate() {
        chunk[0] = i as u8;
    }
    data
}

fn assert_headers(head: &str, root: &Value, node: &Cid) {
    assert_eq!(status(head), 200, "{head}");
    let header = |name| {
        head.lines()
            .filter_map(|line| line.split_once(": "))
            .find_map(|(key, value)| key.eq_ignore_ascii_case(name).then_some(value))
    };
    assert_eq!(header("ipab-root-cid"), root.as_str(), "{head}");
    assert_eq!(header("ipab-node-cid"), Some(node.as_str()), "{head}");
}

async fn download_body(stream: &mut (impl AsyncBufRead + Unpin), car: bool) -> Vec<u8> {
    tokio::time::timeout(TIMEOUT, async {
        let mut data = Vec::new();
        if car {
            loop {
                let chunk = read_chunk(stream).await.expect("CAR final chunk");
                if chunk.is_empty() {
                    break;
                }
                data.extend_from_slice(&chunk);
            }
        } else {
            stream.read_to_end(&mut data).await.unwrap();
        }
        data
    })
    .await
    .expect("complete download")
}

fn append_aborted_car_chunks(mut wire: &[u8], payload: &mut Vec<u8>) {
    while !wire.is_empty() {
        let Some(end) = wire.windows(2).position(|pair| pair == b"\r\n") else {
            assert!(wire
                .strip_suffix(b"\r")
                .unwrap_or(wire)
                .iter()
                .all(u8::is_ascii_hexdigit));
            break;
        };
        let size = usize::from_str_radix(std::str::from_utf8(&wire[..end]).unwrap(), 16).unwrap();
        assert_ne!(size, 0, "unexpected normal CAR zero terminator");
        wire = &wire[end + 2..];
        let received = size.min(wire.len());
        payload.extend_from_slice(&wire[..received]);
        wire = &wire[received..];
        if received != size || wire.len() < 2 {
            assert!(b"\r\n".starts_with(wire));
            break;
        }
        assert!(wire.starts_with(b"\r\n"));
        wire = &wire[2..];
    }
}

fn selectors(kind: &str, id: &Value, root: &Value) -> (String, String) {
    (
        format!(
            "/v2/content/{kind}?rootId={}&path={PATH}",
            id.as_str().unwrap()
        ),
        format!(
            "/v2/content/{kind}?cid={}&path={PATH}",
            root.as_str().unwrap()
        ),
    )
}

fn reference_car(kernel: &RunningFixture, start: &Value) -> Vec<u8> {
    let mut expected = Vec::new();
    kernel
        .daemon
        .content_store()
        .export_target_to_writer(
            &Target::Cid {
                cid: Cid::parse(start.as_str().unwrap()).unwrap(),
                path: Path::parse(PATH).unwrap(),
            },
            &mut expected,
        )
        .unwrap();
    expected
}

struct RunningFixture {
    daemon: ipab_kernel::RunningKernel,
    node: Cid,
    id: Value,
    root: Value,
    data: Vec<u8>,
}

async fn prepare(config: KernelConfig) -> RunningFixture {
    let daemon = KernelDaemon::start(config).await.unwrap();
    let data = data();
    let node = daemon
        .content_store()
        .upload_file(data.as_slice())
        .unwrap()
        .cid;
    let (status, root) = request(
        daemon.endpoint(),
        "POST",
        "/v2/root/create",
        r#"{"initialCid":null,"ttlMs":null}"#,
    )
    .await;
    assert_eq!(status, 200);
    let id = root["rootId"].clone();
    let commit = bind(daemon.endpoint(), &id, PATH, &node).await;
    RunningFixture {
        daemon,
        node,
        id,
        root: commit["headCid"].clone(),
        data,
    }
}

async fn wait_stalled(
    events: &mut tokio::sync::mpsc::UnboundedReceiver<usize>,
    attempted: &AtomicUsize,
    completed: &AtomicUsize,
) -> usize {
    tokio::time::timeout(TIMEOUT, async {
        while let Some(seq) = events.recv().await {
            let stalled = || seq == attempted.load(SeqCst) && seq == completed.load(SeqCst) + 1;
            if stalled() {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if stalled() {
                    return seq;
                }
            }
        }
        panic!("download observer disconnected");
    })
    .await
    .expect("producer waiting with one queued chunk")
}

#[tokio::test]
async fn both_download_routes_decode_the_path_once_and_keep_literal_plus() {
    let tmp = tempfile::tempdir().unwrap();
    let daemon = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
        .await
        .unwrap();
    let bytes = b"literal path segment";
    let node = daemon.content_store().put_raw_block(bytes).unwrap().cid;
    let commit = bind(daemon.endpoint(), &json!("main"), "/a+%2Fb", &node).await;
    for kind in ["file", "car"] {
        let car = kind == "car";
        let (head, mut stream) = start_get(
            daemon.endpoint(),
            &format!("/v2/content/{kind}?rootId=main&path=%2Fa+%252Fb"),
            "",
        )
        .await;
        assert_headers(&head, &commit["headCid"], &node);
        let payload = download_body(&mut stream, car).await;
        if car {
            let (header, blocks) = read_car_v1_blocks(payload.as_slice()).unwrap();
            assert_eq!(header.roots, vec![node.clone()]);
            assert_eq!(blocks.len(), 1);
            assert_eq!(blocks[0].cid, node);
            assert_eq!(blocks[0].data, bytes);
        } else {
            assert_eq!(payload, bytes);
        }
    }
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn file_and_car_pause_on_bounded_buffers_keep_capture_and_release_on_cancel() {
    for kind in ["file", "car"] {
        let car = kind == "car";
        let tmp = tempfile::tempdir().unwrap();
        let (attempted, completed) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (full, mut full_events) = tokio::sync::mpsc::unbounded_channel();
        let mut config = KernelConfig::new(tmp.path().join("wb"));
        config.max_data_streams = 1;
        config.download_buffer_hook = Some(DownloadBufferHook(Arc::new({
            let (attempted, completed) = (attempted.clone(), completed.clone());
            move |bytes, queued, sent| {
                assert!(
                    bytes <= MAX_SEGMENT && queued <= 1,
                    "{bytes} bytes, {queued} queued"
                );
                if sent {
                    completed.fetch_add(1, SeqCst);
                } else {
                    let sequence = attempted.fetch_add(1, SeqCst) + 1;
                    if queued == 1 {
                        let _ = full.send(sequence);
                    }
                }
            }
        })));
        let fixture = prepare(config).await;
        let endpoint = fixture.daemon.endpoint();
        let store = fixture.daemon.content_store();
        let root_cid = Cid::parse(fixture.root.as_str().unwrap()).unwrap();
        let (by_root, by_cid) = selectors(kind, &fixture.id, &fixture.root);
        let expected = if car {
            reference_car(&fixture, &fixture.root)
        } else {
            fixture.data.clone()
        };

        let (head, mut live) = start_get(endpoint, &by_root, "").await;
        assert_headers(&head, &fixture.root, &fixture.node);
        let stopped = wait_stalled(&mut full_events, &attempted, &completed).await;
        assert!(store.is_pinned(&root_cid));
        let replacement = store.put_raw_block(b"replacement").unwrap().cid;
        let switched = bind(endpoint, &fixture.id, PATH, &replacement).await;
        assert_ne!(switched["headCid"], fixture.root);
        assert_eq!(
            request(
                endpoint,
                "POST",
                "/v2/root/delete",
                &json!({"rootId":fixture.id}).to_string()
            )
            .await
            .0,
            200
        );
        assert_eq!(
            request(endpoint, "POST", "/v2/kernel/ping", "{}").await,
            (200, json!({}))
        );
        let (busy, _) = start_get(endpoint, &by_cid, "").await;
        assert_eq!(status(&busy), 503);
        assert_eq!(attempted.load(SeqCst), stopped);
        assert_eq!(completed.load(SeqCst) + 1, stopped);
        assert_eq!(download_body(&mut live, car).await, expected);

        let (head, cancelled) = start_get(endpoint, &by_cid, "").await;
        assert_headers(&head, &fixture.root, &fixture.node);
        let _ = wait_stalled(&mut full_events, &attempted, &completed).await;
        assert!(store.is_pinned(&root_cid));
        drop(cancelled);
        tokio::time::timeout(TIMEOUT, async {
            while store.is_pinned(&root_cid) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("disconnect releases the production worker and capture pin");
        let (head, mut retry) = start_get(endpoint, &by_cid, "").await;
        assert_headers(&head, &fixture.root, &fixture.node);
        assert_eq!(download_body(&mut retry, car).await, expected);
        fixture.daemon.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn file_and_car_abort_instead_of_finishing_after_a_read_error() {
    for kind in ["file", "car"] {
        let car = kind == "car";
        let tmp = tempfile::tempdir().unwrap();
        let fixture = prepare(KernelConfig::new(tmp.path().join("wb"))).await;
        let endpoint = fixture.daemon.endpoint();
        let store = fixture.daemon.content_store();
        let expected_car = reference_car(&fixture, &fixture.root);
        let (header, blocks) = read_car_v1_blocks(expected_car.as_slice()).unwrap();
        assert_eq!(header.roots, vec![fixture.node.clone()]);
        let victim = blocks[10].cid.clone();
        let original = blocks[10].data.clone();
        let (at_read, reached) = tokio::sync::oneshot::channel();
        let (resume, permit) = std::sync::mpsc::channel();
        let block_read = Mutex::new(Some((at_read, permit)));
        store.set_io_hook({
            let victim = victim.clone();
            move |phase| {
                if matches!(phase, StoreIoCheckpoint::BeforeBlockRead(cid) if cid == &victim) {
                    let gate = block_read.lock().unwrap().take();
                    if let Some((notify, permit)) = gate {
                        notify.send(()).unwrap();
                        let _ = permit.recv_timeout(TIMEOUT);
                    }
                }
            }
        });
        let (_, by_cid) = selectors(kind, &fixture.id, &fixture.root);
        let (head, mut stream) = start_get(endpoint, &by_cid, "").await;
        assert_headers(&head, &fixture.root, &fixture.node);
        if !car {
            assert!(
                head.lines().any(|line| line
                    .eq_ignore_ascii_case(&format!("content-length: {}", fixture.data.len()))),
                "{head}"
            );
        }
        let mut prefix = Vec::new();
        if car {
            for _ in 0..2 {
                prefix.extend(
                    tokio::time::timeout(TIMEOUT, read_chunk(&mut stream))
                        .await
                        .unwrap()
                        .unwrap(),
                );
            }
        } else {
            prefix.resize(MAX_SEGMENT * 2, 0);
            tokio::time::timeout(TIMEOUT, stream.read_exact(&mut prefix))
                .await
                .unwrap()
                .unwrap();
        }
        assert!(!prefix.is_empty());
        // Keep draining IPC so the producer can reach the late block with socket backpressure.
        let tail = tokio::spawn(async move {
            tokio::time::timeout(TIMEOUT, async {
                if car {
                    let mut wire = Vec::new();
                    stream.read_to_end(&mut wire).await.unwrap();
                    append_aborted_car_chunks(&wire, &mut prefix);
                } else {
                    stream.read_to_end(&mut prefix).await.unwrap();
                }
                prefix
            })
            .await
            .unwrap()
        });
        tokio::time::timeout(TIMEOUT, reached)
            .await
            .unwrap()
            .unwrap();
        store
            .corrupt_block_on_disk(&victim, b"simulated disk corruption")
            .unwrap();
        resume.send(()).unwrap();
        let prefix = tail.await.unwrap();
        let expected = if car { &expected_car } else { &fixture.data };
        assert!(!prefix.is_empty() && prefix.len() < expected.len());
        assert!(
            expected.starts_with(&prefix),
            "unexpected error envelope after success headers"
        );
        store.corrupt_block_on_disk(&victim, &original).unwrap();
        let (head, mut retry) = start_get(endpoint, &by_cid, "").await;
        assert_headers(&head, &fixture.root, &fixture.node);
        assert_eq!(&download_body(&mut retry, car).await, expected);
        fixture.daemon.shutdown().await.unwrap();
    }
}
