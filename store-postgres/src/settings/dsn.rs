// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Parses libpq URI and keyword connection strings into [`Config`] during `open` and `check`.

use crate::credentials::{well_formed, CredUrl, RequireAuth};
use crate::pgwire::{
    config_err, opportunistic_refused, Config, Endpoint, Error, SessionAttrs, SslMode,
    APPLICATION_NAME,
};
use percent_encoding::percent_decode_str;

// Matches host connector's fixed TCP keepalive idle timeout.
const KEEPALIVE_IDLE_SECS: i64 = 60;

const FIXED_SOCKET_POLICY: &str =
    "the host's connector dials every connection with TCP keepalive on, \
                            probing after 60 s idle at the OS's interval and count, and has no \
                            per-store setting for it";

impl Config {
    #[cfg(test)]
    pub fn parse(s: &str) -> Result<Self, Error> {
        Self::captured(CredUrl::parse_postgres(s).map_err(config_err)?)
    }

    pub(crate) fn captured(captured: CredUrl) -> Result<Self, Error> {
        let s = captured.public();
        let mut pairs: Vec<(String, String)> = Vec::new();
        let mut withhold_names = captured.password().is_some();
        if let Some(rest) = s
            .strip_prefix("postgresql://")
            .or_else(|| s.strip_prefix("postgres://"))
        {
            let (main, query) = match rest.split_once('?') {
                Some((m, q)) => (m, Some(q)),
                None => (rest, None),
            };
            let (authority, path) = match main.split_once('/') {
                Some((a, p)) => (a, Some(p)),
                None => (main, None),
            };
            let (userinfo, hostport) = match authority.rsplit_once('@') {
                Some((u, h)) => (Some(u), h),
                None => (None, authority),
            };
            // A raw `?` in a password makes its tail read as an option name.
            withhold_names |= userinfo.is_none() || query.is_some_and(|q| q.contains('@'));
            if let Some(u) = userinfo {
                pairs.push(("user".into(), decode(u)?));
            }
            if !hostport.is_empty() {
                let (mut hosts, mut ports) = (Vec::new(), Vec::new());
                for one in hostport.split(',') {
                    let (host, port) = if let Some(v6) = one.strip_prefix('[') {
                        match v6.split_once(']') {
                            Some((h, rest)) => {
                                let port = if rest.is_empty() {
                                    None
                                } else {
                                    Some(rest.strip_prefix(':').ok_or_else(|| {
                                        config_err("unexpected text after bracketed IPv6 host")
                                    })?)
                                };
                                (h.to_string(), port)
                            }
                            None => return Err(config_err("unterminated IPv6 host")),
                        }
                    } else {
                        match one.rsplit_once(':') {
                            Some((h, _)) if h.contains(':') => {
                                return Err(config_err(
                                    "an IPv6 host in a URI must be in brackets",
                                ));
                            }
                            Some((h, p)) => (h.to_string(), Some(p)),
                            None => (one.to_string(), None),
                        }
                    };
                    let host = decode(&host)?;
                    if one.starts_with('[') && host.parse::<std::net::Ipv6Addr>().is_err() {
                        return Err(config_err("invalid bracketed IPv6 host"));
                    }
                    hosts.push(host);
                    ports.push(port.unwrap_or("").to_string());
                }
                // Several empty hosts still pair with their ports; each means localhost.
                if hosts.len() > 1 || hosts.iter().any(|h| !h.is_empty()) {
                    pairs.push(("host".into(), hosts.join(",")));
                }
                if ports.iter().any(|p| !p.is_empty()) {
                    pairs.push(("port".into(), ports.join(",")));
                }
            }
            if let Some(db) = path.filter(|p| !p.is_empty()) {
                pairs.push(("dbname".into(), decode(db)?));
            }
            if let Some(q) = query {
                for kv in q.split('&').filter(|kv| !kv.is_empty()) {
                    let (k, v) = kv.split_once('=').ok_or_else(|| {
                        config_err("invalid query parameter (expected key=value)")
                    })?;
                    pairs.push((decode(k)?, decode(v)?));
                }
            }
        } else {
            pairs = keywords(s)?;
        }
        let mut c = Config {
            endpoints: Vec::new(),
            user: String::new(),
            credentials: std::sync::Arc::new(captured),
            dbname: None,
            application_name: None,
            options: None,
            // Default to verified TLS when `sslmode` is omitted.
            ssl: SslMode::Require,
            target_session_attrs: SessionAttrs::Any,
        };
        let (mut hosts, mut hostaddrs, mut ports) = (None, None, String::new());
        let mut sslmode_seen = false;
        for (k, v) in pairs {
            if matches!(
                k.as_str(),
                "user" | "dbname" | "application_name" | "options"
            ) && v.as_bytes().contains(&0)
            {
                return Err(config_err(format!("NUL byte in startup option `{k}`")));
            }
            match k.as_str() {
                "host" => hosts = Some(v),
                "hostaddr" => hostaddrs = Some(v),
                "port" => ports = v,
                "user" => c.user = v,

                "password" => return Err(config_err("password was not captured")),
                "require_auth" => {
                    RequireAuth::parse(&v).map_err(config_err)?;
                }
                "dbname" => c.dbname = Some(v),
                "application_name" => {
                    c.application_name = Some(format!("{APPLICATION_NAME}:{v}"));
                }
                "options" => c.options = Some(v),
                "sslmode" => {
                    if std::mem::replace(&mut sslmode_seen, true) {
                        return Err(config_err(
                            "option `sslmode` is stated more than once (state it once: the \
                             accepted values are verify-full, verify-ca and require)",
                        ));
                    }
                    c.ssl = match v.as_str() {
                        "disable" => SslMode::Plain,
                        "prefer" | "allow" => {
                            return Err(opportunistic_refused(&v));
                        }
                        "require" | "verify-ca" | "verify-full" => SslMode::Require,
                        _ => {
                            return Err(config_err(
                                "invalid value for option `sslmode` (the accepted values are \
                                 verify-full, verify-ca and require)",
                            ));
                        }
                    }
                }

                "connect_timeout" => {
                    let secs: i64 = v.parse().map_err(|_| {
                        config_err(
                            "invalid value for option `connect_timeout` (a whole number of \
                             seconds; accepted for compatibility, the host sets the timeout)",
                        )
                    })?;

                    // Syntax-validated for libpq compatibility; host dial/step timeouts govern connections.
                    let _ = secs;
                }
                "target_session_attrs" => {
                    c.target_session_attrs = match v.as_str() {
                        "any" => SessionAttrs::Any,
                        "read-write" => SessionAttrs::ReadWrite,
                        // Store requires a writable primary (`native::DURABLE`).
                        "read-only" => {
                            return Err(config_err(
                                "invalid value for option `target_session_attrs`: the store \
                                 needs a writable primary, so `read-only` cannot open \
                                 (any or read-write)",
                            ));
                        }
                        _ => {
                            return Err(config_err(
                                "invalid value for option `target_session_attrs` \
                                 (any or read-write)",
                            ));
                        }
                    }
                }

                "channel_binding" => match v.as_str() {
                    "disable" | "prefer" => {}
                    "require" => {
                        return Err(config_err(
                            "channel_binding=require is not supported: this client has no \
                             SCRAM-SHA-256-PLUS, so it could not authenticate the way that asks \
                             (use prefer or disable)",
                        ));
                    }
                    _ => return Err(config_err("invalid value for option `channel_binding`")),
                },

                "sslrootcert" => {
                    return Err(config_err(
                        "sslrootcert is not supported: the connection is verified against \
                         busbar's trust anchors, not a per-store root certificate",
                    ));
                }

                "keepalives" => {
                    let on: i64 = v
                        .parse()
                        .map_err(|_| config_err("invalid value for option `keepalives`"))?;
                    if on == 0 {
                        return Err(config_err(
                            "keepalives=0 is not supported: the host's connector keeps TCP \
                             keepalive on for every connection it dials and cannot turn it off \
                             for this store (remove the option, or set keepalives=1)",
                        ));
                    }
                }

                "keepalives_idle" | "keepalives_interval" | "tcp_user_timeout" => {
                    let n: i64 = v
                        .parse()
                        .map_err(|_| config_err(format!("invalid value for option `{k}`")))?;

                    let applied = n <= 0 || (k == "keepalives_idle" && n == KEEPALIVE_IDLE_SECS);
                    if !applied {
                        return Err(config_err(format!(
                            "nondefault `{k}` is not supported: {FIXED_SOCKET_POLICY}"
                        )));
                    }
                }
                "keepalives_count" | "keepalives_retries" => {
                    let n: u32 = v
                        .parse()
                        .map_err(|_| config_err(format!("invalid value for option `{k}`")))?;
                    if n != 0 {
                        return Err(config_err(format!(
                            "nondefault `{k}` is not supported: {FIXED_SOCKET_POLICY}"
                        )));
                    }
                }

                "load_balance_hosts" => match v.as_str() {
                    "disable" => {}
                    "random" => {
                        return Err(config_err(
                            "load_balance_hosts=random is not supported: the endpoints are tried \
                             in the order given, the one that last connected first; this store \
                             does not shuffle them",
                        ));
                    }
                    _ => return Err(config_err("invalid value for option `load_balance_hosts`")),
                },

                "sslnegotiation" => match v.as_str() {
                    "postgres" => {}
                    "direct" => {
                        return Err(config_err(
                            "sslnegotiation=direct is not supported: this store asks for TLS with \
                             an SSLRequest (sslnegotiation=postgres); sslmode still decides \
                             whether the connection is secured",
                        ));
                    }
                    _ => return Err(config_err("invalid value for option `sslnegotiation`")),
                },
                _ if withhold_names || !plain_word(&k) => {
                    return Err(config_err(
                        "unknown option (its name is withheld: the connection string may carry a \
                         password)",
                    ));
                }
                _ => return Err(config_err(format!("unknown option `{k}`"))),
            }
        }
        c.endpoints = endpoints(hosts.as_deref(), hostaddrs.as_deref(), &ports)?;
        if c.ssl == SslMode::Require && c.endpoints.iter().any(|ep| !ep.unix && ep.name != ep.dial)
        {
            return Err(config_err(
                "combining `host` and `hostaddr` with TLS is not supported: the host verifies \
                 TLS against the dialled address, so drop `hostaddr`",
            ));
        }
        if c.user.is_empty() {
            return Err(config_err("user missing"));
        }
        Ok(c)
    }
}

// Every libpq option name has this shape; anything else may be a piece of a malformed DSN's password.
fn plain_word(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

pub(crate) fn target(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

// Pairs libpq `host`, `hostaddr`, and `port` lists positionally; `hostaddr` sets the dial IP.
fn endpoints(
    hosts: Option<&str>,
    hostaddrs: Option<&str>,
    ports: &str,
) -> Result<Vec<Endpoint>, Error> {
    let names: Vec<&str> = hosts.map_or_else(Vec::new, |h| h.split(',').collect());
    let addrs: Vec<&str> = hostaddrs.map_or_else(Vec::new, |h| h.split(',').collect());
    if !names.is_empty() && !addrs.is_empty() && names.len() != addrs.len() {
        return Err(config_err(format!(
            "could not match {} host names to {} hostaddr values",
            names.len(),
            addrs.len()
        )));
    }
    let n = names.len().max(addrs.len()).max(1);
    let ports = ports
        .split(',')
        .map(|p| {
            if p.is_empty() {
                Ok(5432)
            } else {
                p.parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or_else(|| config_err("invalid value for option `port`"))
            }
        })
        .collect::<Result<Vec<u16>, Error>>()?;
    if ports.len() != 1 && ports.len() != n {
        return Err(config_err(format!(
            "could not match {} port numbers to {n} hosts",
            ports.len()
        )));
    }
    (0..n)
        .map(|i| {
            let name = names.get(i).copied().unwrap_or("");
            let addr = addrs.get(i).copied().unwrap_or("");
            if !addr.is_empty() && addr.parse::<std::net::IpAddr>().is_err() {
                return Err(config_err("invalid value for option `hostaddr`"));
            }
            let (name, dial) = match (name.is_empty(), addr.is_empty()) {
                (true, true) => ("localhost", "localhost"),
                (true, false) => (addr, addr),
                (false, true) => (name, name),
                (false, false) => (if name.starts_with('/') { addr } else { name }, addr),
            };
            let port = ports[if ports.len() == 1 { 0 } else { i }];
            // Leading `/` denotes a libpq Unix socket directory (`<dir>/.s.PGSQL.<port>`).
            let unix = dial.starts_with('/');
            let address = if unix {
                format!("unix:{}/.s.PGSQL.{port}", dial.trim_end_matches('/'))
            } else {
                target(dial, port)
            };
            Ok(Endpoint {
                name: name.to_string(),
                dial: dial.to_string(),
                port,
                address,
                unix,
            })
        })
        .collect()
}

fn decode(s: &str) -> Result<String, Error> {
    if !well_formed(s) {
        return Err(config_err("invalid percent encoding"));
    }
    let mut out = Vec::with_capacity(s.len());
    out.extend(percent_decode_str(s));
    String::from_utf8(out).map_err(|_| config_err("invalid percent encoding"))
}

pub(crate) fn keywords(s: &str) -> Result<Vec<(String, String)>, Error> {
    let mut out = Vec::new();
    let mut it = s.chars().peekable();
    loop {
        while it.peek().is_some_and(|c| c.is_whitespace()) {
            it.next();
        }
        if it.peek().is_none() {
            return Ok(out);
        }
        let mut key = String::new();
        while let Some(&c) = it.peek() {
            if c == '=' || c.is_whitespace() {
                break;
            }
            key.push(c);
            it.next();
        }
        while it.peek().is_some_and(|c| c.is_whitespace()) {
            it.next();
        }
        if it.next() != Some('=') {
            return Err(config_err(
                "unexpected EOF: a connection parameter without `=` (expected key=value)",
            ));
        }
        while it.peek().is_some_and(|c| c.is_whitespace()) {
            it.next();
        }
        let mut value = String::new();
        if it.peek() == Some(&'\'') {
            it.next();
            loop {
                match it.next() {
                    None => {
                        return Err(config_err("unterminated quoted connection parameter value"));
                    }
                    Some('\'') => break,
                    Some('\\') => match it.next() {
                        Some(c) => value.push(c),
                        None => {
                            return Err(config_err(
                                "unterminated quoted connection parameter value",
                            ));
                        }
                    },
                    Some(c) => value.push(c),
                }
            }
        } else {
            while let Some(&c) = it.peek() {
                if c.is_whitespace() {
                    break;
                }
                if c == '\\' {
                    it.next();
                    if let Some(n) = it.next() {
                        value.push(n);
                    }
                    continue;
                }
                value.push(c);
                it.next();
            }
        }
        out.push((key, value));
    }
}
