vcl 4.1;

import std;

backend origin {
    .host = "nginx-origin";
    .port = "80";
}

sub vcl_recv {
    # Deliberately minimal: the cache key is built from Host + URL only
    # (Varnish's default hash). X-Forwarded-Host, X-Original-URL, and
    # Origin are all passed through to the backend but are NOT part of
    # the key — this is the unkeyed-header bug CacheForge's default
    # pattern pack targets.
    unset req.http.Cookie;
    return (hash);
}

sub vcl_backend_response {
    # Short, deterministic TTL so CacheForge's expiry-check step
    # (--ttl-wait) has something fast and predictable to confirm against.
    set beresp.ttl = 10s;
    set beresp.http.X-Cache-Status = "MISS-FROM-BACKEND"; # overwritten below
    return (deliver);
}

sub vcl_deliver {
    # Varnish sets the standard "Age" response header itself on every
    # delivered (cacheable) object; X-Cache is the extra hit/miss signal
    # CacheForge's --kind of cache-status detection looks for.
    if (obj.hits > 0) {
        set resp.http.X-Cache = "HIT";
    } else {
        set resp.http.X-Cache = "MISS";
    }
}
