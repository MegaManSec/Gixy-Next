---
title: "If Is Evil (in Location)"
description: "Explains why if inside a location block can behave unpredictably and how to rewrite the config using return, rewrite, map, or separate locations."
---

# [if_is_evil] `if` is evil when used in location context

## What this check looks for

This plugin warns about directives that are unsafe inside an `if` in a `location` block, and about an empty `if` in a `location` that uses `try_files`.

## Why this is a problem

`if` belongs to the rewrite module and is evaluated during the rewrite phase. Inside a `location`, mixing `if` with directives from other modules can produce surprising results, including directives being skipped, headers not being set, or in some historical edge cases even crashes. The configuration may look reasonable, but the request processing model is not "run these directives in order".

NGINX treats each `if` in a location as a hidden nested location. When the condition matches, the request moves into it and uses its configuration, which inherits most, but not all, of the outer location's settings. If a later `if` also matches, the request moves again and loses what the first one set.

The only operations that are considered consistently safe inside an `if` in a location are:

- `return ...;`
- `rewrite ... last;`
- `rewrite ... redirect;`
- `rewrite ... permanent;`
- `rewrite` to an absolute URL (`http://`, `https://` or `$scheme`), which always redirects
- `tunnel_pass`, unless a later `if` in the same location can replace it (see below)

## Bad configuration

```nginx
location /only-one-if {
    set $true 1;

    if ($true) {
        add_header X-First 1;
    }

    if ($true) {
        add_header X-Second 1;
    }
}
```

You expect both headers but get only the second: each matching `if` replaces the location's configuration with its own, and an `add_header` set in one `if` block is not inherited by the next.

Another common pitfall:

```nginx
location /if-try-files {
    try_files /file @fallback;

    set $true 1;
    if ($true) {
        # nothing
    }
}
```

When the `if` matches, its own configuration replaces the location's, so `try_files` does not run.

A later `if` also breaks `tunnel_pass`:

```nginx
location / {
    if ($allow_connect) {
        tunnel_pass;
    }

    if ($request_method = CONNECT) {
        set $is_connect 1;
    }
}
```

When both match, the request keeps the tunnel handler but loses its configuration, and NGINX returns a 500. Put the `if` with `tunnel_pass` last. A later `if` that contains `return` or its own `tunnel_pass` is not reported.

## Better configuration

If your goal is to return early based on a condition, keep it simple and use `return`:

```nginx
location / {
    if ($bad) {
        return 403;
    }

    # Normal processing continues here
}
```

For anything more complex, move the logic out of `if`:

- use `map` at `http` level to compute a variable,
- or split behavior into separate locations and use `error_page` with a named location.

Example: choose an alternate handler via a named location:

```nginx
location / {
    error_page 418 = @other;
    recursive_error_pages on;

    if ($something) {
        return 418;
    }

    # normal handling
}

location @other {
    # alternate handling
}
```

## Additional notes

If you still want to use `if` inside a location, treat it as a rewrite-only tool, apart from the `tunnel_pass` case above. As soon as you are using it to toggle headers, access rules, proxying, or file handling, you are in the territory where configs become fragile. To read more about "If Is Evil", read [this page](https://web.archive.org/web/20220316092522/https://www.nginx.com/resources/wiki/start/topics/depth/ifisevil/) and [this page](https://web.archive.org/web/20240908024013/http://forum.nginx.org/read.php?2,174917).
