---
title: "HTTPS to HTTP Redirect"
description: "Detects servers that accept HTTPS and redirect to an http:// URL, which exposes the client's next request on the network."
---

# [https_downgrade_redirect] HTTPS requests redirected to plain HTTP

## What this check looks for

This plugin flags a `return` or `rewrite` that redirects to an `http://` URL in a server that accepts TLS, when an HTTPS request can reach it. A server accepts TLS when any `listen` on one of its sockets carries `ssl` or `quic`, even in another `server` block.

It does not report:

- redirects that only plain HTTP requests reach, such as those inside `if ($scheme = http)`, `if ($ssl_protocol = "")` or after `if ($https) { return https://...; }`;
- `$scheme://` targets, which keep the client's protocol;
- targets that are not on the public internet: `localhost`, private and loopback addresses, `.onion`, and names outside the public DNS such as `intranet`, `printer.local` or `nas.home.arpa`;
- redirects of `/.well-known/acme-challenge/`, which a CA requests over plain HTTP.

## Why this is a problem

The client sends its next request unencrypted. Anyone on the network path can read the URL and any cookie without the `Secure` attribute, or answer the request themselves, even if the target then redirects back to HTTPS.

## Bad configuration

```nginx
server {
    listen 80;
    listen 443 ssl;
    server_name example.com;

    return 301 http://www.example.com$request_uri;
}
```

## Better configuration

```nginx
server {
    listen 80;
    listen 443 ssl;
    server_name example.com;

    return 301 https://www.example.com$request_uri;
}
```

## Additional notes

- NGINX runs the `return`, `rewrite` and `if` directives of the `server` block first, then those of the matched `location`, each in the order they are written. An `if ($https)` placed after the redirect does not protect it.
- Conditions on other variables, including flags set from `$scheme`, are assumed to be reachable over HTTPS.
- A server behind a load balancer that terminates TLS shows only plain HTTP in its configuration, so its redirects are not checked.
