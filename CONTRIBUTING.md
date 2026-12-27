# Contributing

Thanks for your interest in zonelint.

## Ground rules

* Use the reserved names `example.com`, `example.net`, `example.org` and the
  documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `2001:db8::/32`
  in tests and docs. Do not paste real zones into issues; reduce them to the
  records that trigger the problem.
* Every check needs a stable code, a severity matching how resolvers and
  mail servers actually behave, a reference (RFC or well-known behaviour)
  in its message, and tests for both the clean and the failing case.
* False positives are bugs. If a check cannot be precise, make it a
  warning and document the limitation.

## Development

```sh
go vet ./...
go test -race ./...
golangci-lint run
```

CI runs the tests on Linux and Windows with Go 1.22, 1.23 and stable,
checks that `go.mod`/`go.sum` are tidy and cross-compiles every release
target.

## Pull requests

Keep pull requests focused, describe the motivation, and update
`CHANGELOG.md` under "Unreleased".
