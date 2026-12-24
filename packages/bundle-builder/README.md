# Bundle builder

`@ipab/bundle-builder` lives in `silvermoon-work/ipab-kernel`
(`packages/bundle-builder`) and provides deterministic UnixFS v1 + canonical
DAG-CBOR type-block CARv1 construction with no Store upload or pinning, verified
directly against the shared Rust/TypeScript golden vectors in
`spec/golden-vectors/`. Requires Node >=22.20.0.

`encodeBundleCar(tree, { signal?, limits? })` fully consumes and validates a
repeatable `ReadonlyFileTree` before returning
`{ cid, stream, retainedBytes, close }`. Consume `stream` completely for a
completed CAR; cancel or close to release staged bytes. Node temporary disk
storage holds payload blocks; memory holds the block/path index and one block at
a time rather than the complete payload. `retainedBytes` reports staged block
bytes, not resident memory. Input bytes are preserved, including manifests.
Input lifetime must remain stable through construction; each `read` returns a
fresh byte stream and each `list` returns the same directory.

`memoryTree`, `fileTree`, `memoryFile`, `listTree`, `readBytes`, `streamChunks`
provide small VFS helpers. `encodePreviewManifest` and `withBundleCardPreview`
serialize and immutably attach declarative card preview metadata (requiring an
explicit `previewPath` with no implicit default filename), optional static
raster thumbnails, and optional multi-view/multi-page `snapshots`
(`snapshotFiles`, supporting static raster images and Safe Static SVG) while
updating `.bundle.yaml`'s `preview` reference. `filesystemTree(directory)` from
`@ipab/bundle-builder/node` is an explicit directory-bound Node adapter that
rejects symlinks and nonregular files. Paths in the virtual protocol use `/`,
not OS separators.

The importer is fixed: CIDv1/SHA-256, raw leaves, 256 KiB chunks, balanced
174-child nodes, small raw file self-roots, no mode/mtime, no directory
sharding. CARv1 contains one root, its block first, then unique storage blocks
sorted lexicographically by CID binary bytes. Equal input produces equal root
CID and CAR bytes. The loader accepts other legitimate layouts within budget.

The root `.bundle.yaml` contains instance title/description, entry path and type
file path. Both referenced files must be included. The pure type file contains
only MIME and optional JSON Schema. The builder computes and includes its
canonical DAG-CBOR type block alongside the UnixFS DAG, with no wrapper,
directory graft or extra root. No external `schemaBlocks` or resolver is needed.
The result's `schema` exposes the exact validated type; content-root consumers
can reconstruct it from the definition, even without the extra block.

`encodeSchemaCar(definition, options?)` checks the pure type profile and returns
the same lifecycle interface with exactly one DAG-CBOR root/block. It does not
require an actual entry file. Both results have `cid`, `schema`, `stream`,
`manifest` (validated content instance, or `null` for a type-only CAR),
`retainedBytes` and `close`; all CAR bytes must still be consumed.

`filesystemTree(directory, { exclude? })` allows a caller-owned selection rule
before traversing excluded directories; selected files remain no-symlink,
directory-bound reads. CLI `.bundle-ignore` and output exclusions use this
adapter. Generic Builder input is already selected; it does not implicitly
interpret local ignore files.

Builder limits use the runtime defaults, with no default content byte, block or
file-count ceiling. Nested Bundle files count toward caller-supplied finite
budgets, when specified. Parsing, per-block and depth protections still apply.
The schema block's 1 MiB hard ceiling cannot be raised by these options.
