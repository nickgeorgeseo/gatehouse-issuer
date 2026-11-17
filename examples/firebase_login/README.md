# Signing in at /authorize with Firebase

Firebase has no authorize endpoint for other servers to send users to, so
`/authorize` hands off to a sign-in page you host (decision B14):

1. The issuer records the MCP client's request and sends the browser to
   your page, with the request's handle in the URL fragment (never in the
   query, so no server logs it).
2. Your page signs the user in with the Firebase SDK and posts the
   Firebase ID token back to the issuer's `/authorize/complete`.
3. The issuer checks the token as it checks the sign-in exchange (the
   Firebase keys, `iss`, `aud`, `auth_time`), maps it to a member, runs your
   admission hooks, shows the consent page if the client isn't first-party,
   and sends the code back to the client.

[`issuer-login.html`](issuer-login.html) is the whole page. Put your
issuer URL and Firebase web config in it, host it on your front end's
origin, and point the issuer at it:

```yaml
upstream:
  firebase: my-project
  session_claims: [agreement_version]
  login:
    handoff: https://app.example.com/issuer-login.html
```

What keeps it safe:

- The page has the issuer's URL built in. It reads only the handle from the
  link, and checks its shape.
- The issuer accepts `/authorize/complete` only with an `Origin` equal to
  the configured page's, and only once per request.
- The request is bound to the browser that started it: after the post, the
  browser returns to the issuer, which checks the binding cookie before
  going on.
- A non-first-party client still gets the consent page, which names it
  and where it returns to.
