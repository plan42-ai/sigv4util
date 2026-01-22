# Project Context

## Purpose
Shared Go utilities for AWS SigV4 authentication, providing both client helpers to sign requests and server middleware to validate/authorize callers.

## Tech Stack
- Go 1.25
- AWS SigV4 signing utilities
- Gorilla/mux middleware for server-side auth flows
- plan42 clock helpers for time abstractions

## Project Conventions

### Code Style
Use gofmt and golangci-lint (`make lint`). Maintain clear package separation between `client` and `server` code and follow AWS SigV4 terminology (credentials, region, service).

### Architecture Patterns
Packages under `client/` add auth headers to outbound HTTP requests; `server/sigv4auth` exposes middleware for authentication/authorization and context helpers. Minimal dependencies to keep signing logic focused.

### Testing Strategy
`go test ./...` covers signing, verification, and middleware flows. Use fixed credentials/fixtures to keep tests deterministic and avoid live AWS calls.

### Git Workflow
Feature branches with PR review. Tag releases when updating public APIs to keep downstream services aligned.

## Domain Context
Utilities are used by Plan42 and Agile Security services for SigV4-protected endpoints. Authentication middleware attaches the caller identity to the request context; authorization helpers compare allowed role ARNs. Time-sensitive signing uses injected clocks for testability.

## Important Constraints
- Avoid logging secrets or raw signatures.
- Keep signing behavior compatible with AWS SigV4 spec; changes can break interop.
- Maintain backward compatibility for context keys and middleware contracts used by consumers.

## External Dependencies
- AWS SigV4 signing/verification expectations
- Services consuming/serving SigV4-protected HTTP endpoints
