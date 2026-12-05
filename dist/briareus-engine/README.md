# Briareus engine distribution

The `briareus` branch publishes an independent Linux/amd64 Debian Bookworm
engine bundle. This is the native engine, r2mcp worker, r2ghidra and r2dec
(including matching SLEIGH and QuickJS data), not the Rust Hand or an MCP
deployment. The upstream engine commit and plugin revisions are recorded in
the installed license/revision manifest. The same 15 native loader,
decompiler and checkpoint contracts must pass before publishing.

The release workflow pins the checked-out source commit, chooses parallelism
from the runner's available CPUs (maximum 12), and publishes a new immutable
release tag `briareus-engine-<full-source-commit>` with
`radare2-briareus-linux-amd64-bookworm.tar.gz` and its SHA-256 checksum.
Existing tags/assets are never overwritten by the workflow. The Hand pins
the specific release and checksum; no source checkout, compiler or plugin
installation is needed during its image build.

To reproduce the engine build locally from the repository root:

```sh
docker build --build-arg R2_ENGINE_REVISION="$(git rev-parse HEAD)" \
  --build-arg ENGINE_BUILD_JOBS=8 \
  -t briareus-radare2-engine dist/briareus-engine
```

The build-only test runner, toolchains and temporary sources remain in
intermediate stages. The runtime has no Python or compiler. The accepted
runtime ABI and native regression suite are inherited from Briareus V1
commit 248db15b; engine updates require their own passing release.
