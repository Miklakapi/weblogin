# weblogin

[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
![language](https://img.shields.io/badge/language-Go_1.27.5-blue)
![version](https://img.shields.io/github/v/tag/Miklakapi/weblogin)

The login of a web application in Go: access and refresh tokens in cookies, sessions that can be
ended at once, a block after wrong passwords, and optional two-step login with codes (TOTP).

## Installation

```bash
go get github.com/Miklakapi/weblogin
```

## Usage

The library knows who is logged in. The application keeps the accounts and tells about them:

```go
type accounts struct{ db *sql.DB }

// Check tells whose the username and password are.
func (a accounts) Check(ctx context.Context, username, password string) (string, bool, error) {
	var id string
	var hash []byte
	err := a.db.QueryRowContext(ctx, `SELECT id, password_hash FROM users WHERE name = ?`, username).Scan(&id, &hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", false, err
	}

	return id, weblogin.CheckPassword(hash, password), nil
}

// Stamp changes with the password, which ends the sessions. Empty means no login.
func (a accounts) Stamp(ctx context.Context, userID string) ([]byte, error) {
	var hash []byte
	err := a.db.QueryRowContext(ctx, `SELECT password_hash FROM users WHERE id = ?`, userID).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}

	return hash, err
}
```

Then add the login to the server. Open SQLite with a busy timeout, or requests made at once fail.
With `modernc.org/sqlite` that is `sql.Open("sqlite", "file:app.db?_pragma=busy_timeout(5000)")`.

```go
store, err := weblogin.NewSQLite(db)
if err != nil {
	return err
}
auth := weblogin.New(store, accounts{db}, weblogin.Lifetimes{})
web, err := weblogin.NewWeb("myapp", auth, weblogin.Config{})
if err != nil {
	return err
}

web.Routes(mux)
mux.HandleFunc("GET /api/things", web.Require(func(w http.ResponseWriter, r *http.Request, s weblogin.Session) {
	// s.UserID is who asks.
}))
```

In the page, use `request` or `call` from `api.js`, which the library serves. They refresh the tokens
when the access token has ended:

```js
import { call } from './api.js'

const things = await call('GET', 'things')
```

Log in with a plain `fetch`, so a wrong password is not sent twice:

```js
await fetch('api/login', { method: 'POST', body: JSON.stringify({ username, password }) })
```

## Endpoints

| Added by      | Endpoint                    | Description                                    |
| ------------- | --------------------------- | ---------------------------------------------- |
| `Routes`      | `POST /api/login`           | `{"username": "", "password": ""}`             |
|               | `POST /api/refresh`         | New tokens                                     |
|               | `POST /api/logout`          | Ends the session                               |
|               | `GET /api/session`          | 204 when logged in                             |
|               | `GET /api.js`               | The script for the page                        |
| `DeviceRoutes`| `GET /api/sessions`         | Devices that are logged in                     |
|               | `DELETE /api/sessions/{id}` | Logs out one of them                           |
|               | `DELETE /api/sessions`      | Logs out all but the current one               |
| `TOTPRoutes`  | `GET /api/totp`             | `{"enabled": false}`                           |
|               | `POST /api/totp`            | `{"username": "", "password": ""}`, new secret |
|               | `POST /api/totp/enable`     | `{"code": ""}`, logs out other devices         |
|               | `DELETE /api/totp`          | `{"code": ""}` or the username and password    |
| `SetUpRoutes` | `GET /api/account`          | `{"ready": false}` while there is no password  |
|               | `POST /api/account`         | `{"password": ""}`, only while there is none   |

`SetUpRoutes` is for an application with one password set on the first visit, see `FirstAccount`.
Until it is set, anybody who opens the application can set it.

For a change of password there are also:

- `web.Verify` checks the old password behind the block,
- `weblogin.HashPassword` hashes the new one,
- `web.Start` logs the browser in again, as the change has ended every session.

## Two-step login

Add `web.TOTPRoutes(mux)`, and each user can turn it on for themselves:

1. `POST /api/totp` answers with `{"secret": "", "qr": ""}` for an authenticator app. `qr` is a
   `data:` image, so a Content Security Policy needs `img-src 'self' data:`.
2. `POST /api/totp/enable` with the first code turns it on.

From then on `POST /api/login` with a good password answers 401 `code required`. The page asks for
the code and sends `{"username": "", "password": "", "code": ""}`. The same answer comes from
`POST /api/account` when the password of an account with the second step on is set again.

- A code works once.
- 5 wrong codes block the codes of the user for an hour. This cannot be configured.
- There are no recovery codes. For a lost phone let the application call `auth.DisableTOTP`, for
  example from a command-line flag or for an administrator. `auth.UnlockTOTP` only ends the block.
  A reset of the password leaves the second step on.
- The database keeps the secrets as they are, so only the application may read it.
- When you delete an account, call `auth.DisableTOTP` for it.

## Sessions

- The tokens are random. The database keeps only their hashes.
- A refresh replaces both tokens, and the old ones stop working.
- The previous refresh token used again ends the session, because somebody has copied it. In
  the first 10 seconds it is only refused, as two tabs may refresh at once. Any other token
  that does not fit is only refused.
- A new password, or none, ends every session of the user.

## Configuration

`Config` has YAML tags, so it can be a part of the application's own configuration file.

| Option            | Default | Description                                         |
| ----------------- | ------- | --------------------------------------------------- |
| `login_attempts`  | `5`     | Wrong passwords before a block, `-1` means no limit |
| `block_for`       | `1h`    | How long the block lasts                            |
| `trusted_proxies` | none    | Proxies whose `X-Forwarded-For` is believed         |

Behind a reverse proxy set `trusted_proxies`. Without it everybody has the address of the proxy,
so one person's wrong passwords block all. IPv6 addresses are blocked by their `/64` network.
Wrong passwords are forgotten `block_for` after the last one, a good login does not reset them.

How long a login lasts is set in `Lifetimes`:

| Field    | Default    | Description                    |
| -------- | ---------- | ------------------------------ |
| `Access` | 15 minutes | Access token                   |
| `Idle`   | 30 days    | Session that is not used       |
| `Max`    | 180 days   | Session, however much it is used |

## Good to know

- Give every application its own hostname and use HTTPS. Browsers send cookies to every port of a
  host, so another service on the same one would get the tokens.
- The endpoints of the library refuse requests made by other sites. Protect your own with
  `http.NewCrossOriginProtection`.
- For long answers, such as a stream of events, check `auth.Active` from time to time.
- For other secrets than the login, such as API tokens, use `NewGuard` and `ClientAddress`.
- For another database than SQLite, implement `Store`.
