# Check Networks API for Go

The official Go client for the
[Check Networks API](https://api.checknetworks.tools/docs). Its services and
models are generated from the API's OpenAPI document, so every path, parameter
and field is typed, and it adds what every integration needs:

- **Signing in.** It gets an access token with your API key's Client ID and
  Client Secret, keeps it, and gets a new one shortly before it expires (a
  token lasts an hour). A `401` makes it get a new token and try once more.
- **Safe retries.** Every write (`POST`, `PUT`, `PATCH`, `DELETE`) carries an
  `Idempotency-Key`, so a retry never does the work twice. Send your own key
  to keep one across your own retries.
- **Waiting when asked.** A `429`, `503` or `409` with a `Retry-After` header
  is waited out and sent again, up to twice by default.

The client's version is the API document's version.

## Install

```
go get github.com/CheckNetworksAU/checknetworks-go/v2
```

Go 1.26 or later.

## Get a key

Build against the **sandbox** first: a separate copy of the platform where
nothing reaches a carrier. Its base URL is `https://api.checknetworks.dev/v2`.
Ask your Account Manager for one, then create an API key in the sandbox portal
under **Company Settings → Integrations → API Keys**. A sandbox secret starts
`cn_test_`. See [The API sandbox](https://api.checknetworks.tools/docs/start/sandbox/).

## Token, ping and a first read

```go
package main

import (
	"context"
	"fmt"
	"log"
	"os"

	checknetworks "github.com/CheckNetworksAU/checknetworks-go/v2"
)

func main() {
	ctx := context.Background()
	cn, err := checknetworks.NewClient(checknetworks.Options{
		ClientID:     os.Getenv("CN_CLIENT_ID"),
		ClientSecret: os.Getenv("CN_CLIENT_SECRET"), // cn_test_…: the sandbox
		Scope:        []string{"account:read"},
		BaseURL:      checknetworks.SandboxBaseURL, // https://api.checknetworks.dev/v2
	})
	if err != nil {
		log.Fatal(err)
	}

	// The token: fetched on the first call, or now if you ask for it.
	if _, err := cn.Tokens.Token(ctx); err != nil {
		log.Fatal(err) // a *checknetworks.AuthError says why
	}
	fmt.Println(cn.Tokens.Scopes()) // what the token really carries

	// GET /ping: which key, account and environment answered.
	ping, _, err := cn.AuthenticationAPI.Ping(ctx).Execute()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(ping.Result.AccountId, ping.Result.Environment) // … sandbox

	// GET /account: your account's details.
	account, _, err := cn.AccountAPI.GetAccount(ctx).Execute()
	if err != nil {
		log.Fatal(err) // a *checknetworks.GenericOpenAPIError carries the error body
	}
	fmt.Println(account.Result.GetClientNumber(), account.Result.GetStatus())
}
```

Leave out `BaseURL` and the client picks it from the secret: `cn_test_` is the
sandbox and `cn_live_` production. In production every call runs against your
real account, and a carrier write places a real order.

Each tag of the reference is a service on the client (`cn.AccountAPI`,
`cn.DataOrdersAPI`, `cn.NumbersAPI`, …); a call is built with its parameters and sent with
`Execute()`, which returns the result, the `*http.Response` and an error. A
refused token request is an `*AuthError`.

## Options

`checknetworks.Options{ClientID, ClientSecret, Scope, BaseURL, MaxRetries,
MaxRetryWait, RefreshMargin, HTTPClient}`. Zero values take the defaults: 2
retries, a 60 second `MaxRetryWait` and a 60 second `RefreshMargin`; a
negative `MaxRetries` turns retries off. A `Retry-After` longer than
`MaxRetryWait` is not waited: the response comes back to you. The calls go
through `HTTPClient`'s transport, and its timeout covers a call's retries.
`checknetworks.Transport` gives the same signing in and retries as a plain
`http.RoundTripper`, for a client of your own.

## More

- [API reference](https://api.checknetworks.tools/docs/reference/): every endpoint, its scope and fields
- [Getting started, errors and limits](https://api.checknetworks.tools/docs/start/overview/)
- Support: support@checknetworks.com.au. Quote the `CN-Message-Id` header of the call.

## Licence

This library is MIT licensed: see [LICENSE](LICENSE). The Check Networks API
it calls is used under your agreement with Check Networks and the
[API Terms](https://help.checknetworks.tools/api/terms/).
