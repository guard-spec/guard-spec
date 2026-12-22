// govulncheck for CI (ci.yml, .github/workflows/vuln-scan.yml), pinned here
// and kept out of the main module so its dependencies never reach the
// binaries; Dependabot updates it like any other module. Run it with
//
//	go tool -modfile=tools/go.mod govulncheck ./...
module github.com/guard-spec/guard-spec/tools

go 1.26.10

tool golang.org/x/vuln/cmd/govulncheck

require (
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/telemetry v0.0.0-20261209163622-71384a4e5764 // indirect
	golang.org/x/tools v0.54.0 // indirect
	golang.org/x/vuln v1.11.0 // indirect
)
