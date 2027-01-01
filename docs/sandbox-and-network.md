# Sandbox & network

Policy decides whether a command may run. The sandbox and network controls limit what an allowed command can reach once it does, including anything it starts, such as a package's postinstall script.

## [Sandbox](sandbox.md)

With `prismor sandbox on`, every allowed shell command runs under the OS's own sandbox (Seatbelt on macOS, bubblewrap or Landlock on Linux): writes are held to the project, credential stores are hidden, git hooks and agent config are locked, and the network is held to your egress allowlist, for the command and everything it starts.

## [Network Isolation](network-isolation.md)

Policy-driven egress control, raw IP detection and tunnel blocking.

## [Docker and Containers](docker.md)

Hardening a container an agent runs in (Docker, Kubernetes, CI runners), with prerequisites and known limitations. To run Prismor itself as a container, see [Deploying Prismor as a service](deploy-docker.md).
