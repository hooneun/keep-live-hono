To install dependencies:
```sh
bun install
```

To run:
```sh
bun run dev
```

open http://localhost:3000

## POST /login

Set `LOGIN_USERNAME` and `LOGIN_PASSWORD_HASH` in the server's environment before running `bun run dev`. Generate the encoded hash with `Bun.password.hash()`. [Bun password hashing](https://bun.com/docs/runtime/hashing)

Send `username` and `password` to `http://localhost:3000/login` as JSON or URL-encoded form data. Valid credentials return `302` with `Location: /`. Incorrect credentials return `401`, invalid input returns `400`, and an unsupported content type returns `415`. If either environment variable is missing, a validly formatted request returns `503`.
