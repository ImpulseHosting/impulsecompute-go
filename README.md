# ImpulseCompute Go SDK (`impulsecompute-go`)

Official zero-dependency Go 1.22+ SDK for **[ImpulseCompute](https://impulsecompute.io)** — Firecracker microVM workers, staging slots & canary rollouts, AI code & `desktop-browser` sandboxes, RAM+disk checkpoints & forking, NVMe volumes, Cloaked Secrets, egress firewall policies, Multi-Agent Service Grants, and ephemeral GitHub Actions CI runners.

## Install

```bash
go get github.com/ImpulseHosting/impulsecompute-go@v0.3.0
```

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"

	impulsecompute "github.com/ImpulseHosting/impulsecompute-go"
)

func main() {
	ctx := context.Background()
	client := impulsecompute.New(impulsecompute.Config{
		// Reads IMPULSE_COMPUTE_KEY or COMPUTE_API_KEY automatically when APIKey is omitted.
	})

	env, err := client.GetEnvironment(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Workspace:", env["name"], "Plan:", env["plan"])

	// Launch a Computer-Use desktop-browser Firecracker sandbox
	sbx, err := client.CreateSandbox(ctx, map[string]any{
		"name":     "agent-browser-1",
		"template": "desktop-browser",
		"ttl":      "30m",
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Sandbox:", sbx["id"], "Desktop:", sbx["desktop"])
}
```

## Features

- **Zero external dependencies** — Go standard library only.
- **Automatic `Idempotency-Key`** generation on every mutation (`POST`/`PUT`/`PATCH`/`DELETE`), preserved across retries.
- **Bounded retries** on `429`, `502`, `503`, `504` and RFC 9457 Problem Details decoding (`*impulsecompute.APIError`).
- **Constant-time HMAC-SHA256 webhook verification** via `VerifyWebhookSignature`.

## Documentation

- Complete API & SDK Docs: [docs.impulsecompute.io](https://docs.impulsecompute.io)
- OpenAPI 3.1 Spec: [docs.impulsecompute.io/openapi.yaml](https://docs.impulsecompute.io/openapi.yaml)
