//! The address of a transport: a URL with one of four schemes, a host and a port.

use openkeri::Result;

use crate::failed;

/// How messages travel to an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// `tcp`: frames on a TCP connection.
    Tcp,
    /// `tls`: frames inside TLS.
    Tls,
    /// `http`: each message a `POST`.
    Http,
    /// `https`: the same inside TLS.
    Https,
}

impl Scheme {
    /// The scheme as a URL writes it.
    pub fn name(self) -> &'static str {
        match self {
            Scheme::Tcp => "tcp",
            Scheme::Tls => "tls",
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

/// An address: where a transport sends to or listens at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub scheme: Scheme,
    /// A host name or an IP address. An IPv6 address is without its brackets.
    pub host: String,
    pub port: u16,
    /// The path, with the query where there is one. `/` where the URL has none, and always
    /// for `tcp` and `tls`.
    pub path: String,
}

impl Address {
    /// Reads an address. The port is the scheme's own where an `http` or `https` URL gives
    /// none: 80 or 443. A `tcp` or `tls` URL gives its port, and has no path.
    ///
    /// Refused: another scheme, a user or a password, a fragment, a host in brackets that is
    /// no IPv6 address, and any character outside printable ASCII. An address may come from an identifier's document, which its
    /// controller wrote, and it goes into the head of a request.
    pub fn parse(url: &str) -> Result<Self> {
        if !url.bytes().all(|b| b.is_ascii_graphic()) {
            return failed(
                "an address is printable ASCII with no space",
                url.escape_debug(),
            );
        }
        let Some((scheme, rest)) = url.split_once("://") else {
            return failed("an address is a URL with a scheme", url);
        };
        let scheme = match scheme {
            "tcp" => Scheme::Tcp,
            "tls" => Scheme::Tls,
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            other => return failed("a transport here is tcp, tls, http or https, not", other),
        };
        if rest.contains('#') {
            return failed("an address has no fragment", url);
        }
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return failed("an address has no user or password", url);
        }
        let (host, port) = match authority.strip_prefix('[') {
            Some(inner) => match inner.split_once(']') {
                Some((host, "")) => (host, None),
                Some((host, after)) => match after.strip_prefix(':') {
                    Some(port) => (host, Some(port)),
                    None => return failed("an address has a port after its host", url),
                },
                None => return failed("an IPv6 address ends with a bracket", url),
            },
            None => match authority.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (authority, None),
            },
        };
        if host.is_empty() || host.contains(['[', ']']) {
            return failed("an address has a host", url);
        }
        // Brackets are for an IPv6 address and nothing else, so that one host has one form.
        if authority.starts_with('[') && host.parse::<std::net::Ipv6Addr>().is_err() {
            return failed("the host in brackets is not an IPv6 address", url);
        }
        let framed = matches!(scheme, Scheme::Tcp | Scheme::Tls);
        let port = match (port, scheme) {
            (Some(port), _) => match port.parse::<u16>() {
                // No sign, no space and no empty port: digits alone.
                Ok(number) if port.bytes().all(|b| b.is_ascii_digit()) => number,
                _ => return failed("a port is a number up to 65535", url),
            },
            (None, Scheme::Http) => 80,
            (None, Scheme::Https) => 443,
            (None, _) => return failed("a tcp or tls address gives its port", url),
        };
        if framed && path != "/" {
            return failed("a tcp or tls address has no path", url);
        }
        let path = match path.starts_with('?') {
            true => format!("/{path}"),
            false => path.to_string(),
        };
        Ok(Self {
            scheme,
            host: host.to_string(),
            port,
            path,
        })
    }

    /// The host and the port as the head of a request names them.
    pub(crate) fn authority(&self) -> String {
        match self.host.contains(':') {
            true => format!("[{}]:{}", self.host, self.port),
            false => format!("{}:{}", self.host, self.port),
        }
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let path = match self.path.as_str() {
            "/" => "",
            path => path,
        };
        write!(f, "{}://{}{path}", self.scheme.name(), self.authority())
    }
}
