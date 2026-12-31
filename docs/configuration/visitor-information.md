# What your application knows about a visitor

[Rakitra WAF documentation](../README.md) › [Configuration](README.md)

Rakitra WAF stands between the visitor and your application. Your application therefore sees a connection from Rakitra WAF, and not from the visitor. The address of the visitor is in a header. This page says which headers there are, and how to read them.

You do not have to turn anything on in Rakitra WAF.

## The headers

| Header | Content | Example |
|---|---|---|
| `X-Forwarded-For` | IP address of the visitor. Always one address | `203.0.113.9` |
| `X-Forwarded-Proto` | How the visitor connected, `http` or `https` | `https` |
| `X-Forwarded-Host` | The domain that the visitor opened, without a port | `shop.example.com` |

`Host` stays as the visitor sent it. Other headers, such as `User-Agent`, `Referer`, and `Accept-Language`, are passed on too, and so are the cookies of your application.

Some things are different on purpose:

- **Made-up addresses are removed.** Visitors can send headers such as `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `CF-Connecting-IP`, and `True-Client-IP` themselves. Rakitra WAF removes all of them, and then adds the three headers above with what it saw itself.
- **`X-Real-IP` and `X-Forwarded-Port` are not sent.** Use `X-Forwarded-For` and `X-Forwarded-Proto`.
- **Cookies that start with `rakitra_` are not passed on.** They belong to Rakitra WAF.
- **`Accept-Encoding` can become `identity`** when answers are inspected or changed, because compressed answers cannot be read.

The country of the visitor, the attack score, and the account of the [sign-in gate](apps.md#gate) are not passed on.

## Two rules for your application

1. **Only believe these headers when the connection comes from Rakitra WAF.** Every example below names its address. They use `127.0.0.1`, for an application on the same server. When it runs on another one, use the IP address of the server with Rakitra WAF.
2. **Do not let visitors reach your application directly.** Otherwise they can go around the firewall and make up the headers. Let it listen on `127.0.0.1`, or close its port in the firewall.

## Web servers

### Nginx

```nginx
set_real_ip_from 127.0.0.1;
real_ip_header X-Forwarded-For;
```

Nginx then uses the address of the visitor in its log, and passes it to PHP as `REMOTE_ADDR`. This needs the module `ngx_http_realip_module`, which the packages of most systems have.

### Apache

```apache
RemoteIPHeader X-Forwarded-For
RemoteIPInternalProxy 127.0.0.1
```

Turn the module on first, on Debian and Ubuntu with `sudo a2enmod remoteip`.

## Frameworks

### Laravel

In `bootstrap/app.php`, for Laravel 11 and newer:

```php
->withMiddleware(function (Middleware $middleware) {
    $middleware->trustProxies(at: ['127.0.0.1']);
})
```

`$request->ip()` and links with `https://` are right then.

### WordPress

At the top of `wp-config.php`, below `<?php`:

```php
if (($_SERVER['REMOTE_ADDR'] ?? '') === '127.0.0.1') {
    if (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https') {
        $_SERVER['HTTPS'] = 'on';
    }
    if (filter_var($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '', FILTER_VALIDATE_IP)) {
        $_SERVER['REMOTE_ADDR'] = $_SERVER['HTTP_X_FORWARDED_FOR'];
    }
}
```

Without the first part, WordPress can send visitors in circles between HTTP and HTTPS. When Nginx or Apache already sets the address as above, `REMOTE_ADDR` is not `127.0.0.1` anymore. Then only use the part about `HTTPS`, without the check around it, and make sure that nobody can reach the web server directly.

### Express (Node.js)

```js
app.set('trust proxy', 'loopback');
```

Then use `req.ip` and `req.protocol`. For another server, write its address instead of `loopback`.

### Django

In `settings.py`:

```python
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
```

`request.is_secure()` is right then. Django does not change the address, so read it yourself:

```python
def visitor_ip(request):
    if request.META["REMOTE_ADDR"] == "127.0.0.1":
        return request.META.get("HTTP_X_FORWARDED_FOR", "127.0.0.1")
    return request.META["REMOTE_ADDR"]
```

### Flask

```python
from werkzeug.middleware.proxy_fix import ProxyFix

app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
```

Then use `request.remote_addr`. `ProxyFix` does not check who connects, so rule 2 above matters even more.

### Ruby on Rails

`request.remote_ip` works without a setting when Rakitra WAF connects from the same server or from a private network. For a public address, add it in `config/environments/production.rb`:

```ruby
config.action_dispatch.trusted_proxies =
  ActionDispatch::RemoteIp::TRUSTED_PROXIES + [IPAddr.new("203.0.113.7")]
```

### Spring Boot

In `application.properties`:

```properties
server.forward-headers-strategy=native
```

Then use `request.getRemoteAddr()` and `request.isSecure()`. The built-in Tomcat believes addresses of private networks.

### Go

Check who connected before you believe the header:

```go
func visitorIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host == "127.0.0.1" {
		if ip := r.Header.Get("X-Forwarded-For"); ip != "" {
			return ip
		}
	}
	return host
}
```

`X-Forwarded-For` holds one address, so nothing has to be split. For another server, compare against the address of the server with Rakitra WAF instead of `127.0.0.1`.

### Another framework

Look for "trusted proxies" or "behind a reverse proxy" in its documentation. To read the header yourself, first check that the connection comes from Rakitra WAF, and then take `X-Forwarded-For` as it is. There is only one address in it, so nothing has to be split.

## Behind a CDN

When a CDN or load balancer stands in front of Rakitra WAF, every visitor seems to have its address. Tell Rakitra WAF who that is with [`client_ip`](apps.md#client-ip). Your application needs no change.

## Try it

Rakitra WAF shows which address it saw. Open your site, then:

```sh
sudo rakitra-waf app check shop
sudo rakitra-waf events list --app shop
```

The check sends a harmless sample attack from the server itself, so its event has the address of the server. For your own address, open `https://shop.example.com/?file=../../etc/passwd` in a browser, and compare the event with the log of your application. In block mode the request does not reach your application, so use an ordinary page for its log.

| What you see | Cause | What to do |
|---|---|---|
| Every visitor has `127.0.0.1` or the address of Rakitra WAF | The application does not read the header | Use the example for your framework |
| Every visitor has the address of your CDN | Rakitra WAF does not know the CDN | Set [`client_ip.trusted_proxies`](apps.md#client-ip) |
| The browser says "too many redirects" | The application thinks that the visitor uses HTTP | Let it read `X-Forwarded-Proto` |

---

Previous: [Application settings](apps.md) · Next: [Rules](rules.md)
