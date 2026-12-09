pub(crate) async fn guard_external_endpoint_async(endpoint: &str) -> Result<(), String> {
    let (host, port) = parse_endpoint_authority(endpoint).map_err(|reason| reason.to_string())?;
    let domain = match check_host(&host).map_err(|reason| reason.to_string())? {
        Some(domain) => domain,
        None => return Ok(()),
    };
    let lookup = format!("{}:{}", domain, port);
    let resolved = match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::lookup_host(lookup),
    )
    .await
    {
        Ok(Ok(it)) => it.collect::<Vec<_>>(),
        Ok(Err(e)) => {
            return Err(format!("DNS resolution failed for '{}': {}", domain, e));
        }
        Err(_) => {
            return Err(format!("DNS resolution timed out for '{}'", domain));
        }
    };
    if resolved.is_empty() {
        return Err(format!("hostname '{}' resolves to no addresses", domain));
    }
    for sa in &resolved {
        if let Err(reason) = reject_internal_ip(sa.ip()) {
            return Err(format!(
                "hostname '{}' resolves to internal address {} ({})",
                domain,
                sa.ip(),
                reason
            ));
        }
    }
    Ok(())
}

fn parse_endpoint_authority(endpoint: &str) -> Result<(url::Host<String>, u16), &'static str> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() {
        return Err("empty endpoint");
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("invalid characters in endpoint URL");
    }
    let scheme_idx = trimmed
        .find("://")
        .ok_or("missing scheme (use http:// or https://)")?;
    let scheme = &trimmed[..scheme_idx];
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return Err("only http and https schemes are allowed");
    }
    let after_scheme = &trimmed[scheme_idx + 3..];
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    if authority.contains('@') {
        return Err("credentials in endpoint URL are not allowed");
    }
    if authority
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '%' || c == '\\')
    {
        return Err("invalid characters in endpoint host");
    }
    let url = url::Url::parse(trimmed).map_err(|_| "malformed endpoint URL")?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("only http and https schemes are allowed");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("credentials in endpoint URL are not allowed");
    }
    let host = url.host().ok_or("missing host")?.to_owned();
    let port = url.port_or_known_default().ok_or("invalid port")?;
    Ok((host, port))
}

fn check_host(host: &url::Host<String>) -> Result<Option<String>, &'static str> {
    let domain = match host {
        url::Host::Ipv4(v4) => return reject_internal_ip((*v4).into()).map(|_| None),
        url::Host::Ipv6(v6) => return reject_internal_ip((*v6).into()).map(|_| None),
        url::Host::Domain(domain) => domain,
    };
    let lowered = domain.trim_end_matches('.').to_ascii_lowercase();
    if lowered.is_empty() {
        return Err("missing host");
    }
    if matches!(
        lowered.as_str(),
        "localhost" | "ip6-localhost" | "ip6-loopback"
    ) {
        return Err("loopback hostnames are not allowed");
    }
    if lowered.ends_with(".localhost") || lowered.ends_with(".local") {
        return Err("loopback or mDNS hostnames are not allowed");
    }
    let numeric_label = |label: &str| {
        label.chars().all(|c| c.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .is_some_and(|hex| hex.chars().all(|c| c.is_ascii_hexdigit()))
    };
    if lowered.split('.').all(numeric_label) {
        return Err("non-canonical numeric hosts are not allowed");
    }
    Ok(Some(domain.clone()))
}

#[cfg(test)]
fn guard_external_endpoint(endpoint: &str) -> Result<(), &'static str> {
    let (host, _) = parse_endpoint_authority(endpoint)?;
    check_host(&host).map(|_| ())
}

pub(crate) fn reject_internal_ip(ip: std::net::IpAddr) -> Result<(), &'static str> {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return Err("loopback addresses are not allowed");
            }
            if v4.is_link_local() {
                return Err("link-local addresses are not allowed");
            }
            if v4.is_unspecified() {
                return Err("unspecified addresses are not allowed");
            }
            if v4.is_broadcast() || v4.is_multicast() {
                return Err("broadcast/multicast addresses are not allowed");
            }
            if v4.is_private() {
                return Err("RFC1918 private addresses are not allowed");
            }
            let octets = v4.octets();
            if octets[0] == 100 && (64..=127).contains(&octets[1]) {
                return Err("CGNAT (100.64.0.0/10) addresses are not allowed");
            }
            if octets[0] == 0 {
                return Err("0.0.0.0/8 addresses are not allowed");
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return Err("loopback addresses are not allowed");
            }
            if v6.is_unspecified() {
                return Err("unspecified addresses are not allowed");
            }
            if v6.is_multicast() {
                return Err("multicast addresses are not allowed");
            }
            let segs = v6.segments();
            if segs[0] & 0xffc0 == 0xfe80 {
                return Err("link-local addresses are not allowed");
            }
            if (segs[0] & 0xfe00) == 0xfc00 {
                return Err("unique-local (fc00::/7) addresses are not allowed");
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return reject_internal_ip(IpAddr::V4(v4));
            }
            if segs[..6].iter().all(|s| *s == 0) {
                return Err("IPv4-compatible IPv6 addresses are not allowed");
            }
            if segs[..4].iter().all(|s| *s == 0) && segs[4] == 0xffff && segs[5] == 0 {
                return Err("IPv4-translated IPv6 addresses are not allowed");
            }
            if segs[0] == 0x0064 && segs[1] == 0xff9b {
                return Err("NAT64 (64:ff9b::/96) addresses are not allowed");
            }
            if segs[0] == 0x2002 {
                return Err("6to4 (2002::/16) addresses are not allowed");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::guard_external_endpoint;

    #[test]
    fn rejects_loopback() {
        assert!(guard_external_endpoint("http://127.0.0.1:9000").is_err());
        assert!(guard_external_endpoint("http://localhost:9000").is_err());
        assert!(guard_external_endpoint("http://[::1]:9000").is_err());
    }

    #[test]
    fn rejects_link_local_and_metadata() {
        assert!(guard_external_endpoint("http://169.254.169.254/").is_err());
        assert!(guard_external_endpoint("http://[fe80::1]/").is_err());
    }

    #[test]
    fn rejects_rfc1918() {
        assert!(guard_external_endpoint("http://10.0.0.5").is_err());
        assert!(guard_external_endpoint("http://10.255.255.255:9000").is_err());
        assert!(guard_external_endpoint("http://172.16.0.1").is_err());
        assert!(guard_external_endpoint("http://172.31.255.255:9000").is_err());
        assert!(guard_external_endpoint("http://192.168.1.10").is_err());
        assert!(guard_external_endpoint("http://192.168.255.1:9000").is_err());
    }

    #[test]
    fn rejects_cgnat() {
        assert!(guard_external_endpoint("http://100.64.0.1").is_err());
        assert!(guard_external_endpoint("http://100.127.255.255").is_err());
    }

    #[test]
    fn rejects_unique_local_v6() {
        assert!(guard_external_endpoint("http://[fc00::1]").is_err());
        assert!(guard_external_endpoint("http://[fdff::1]").is_err());
    }

    #[test]
    fn rejects_v4_mapped_internal_v6() {
        assert!(guard_external_endpoint("http://[::ffff:127.0.0.1]").is_err());
        assert!(guard_external_endpoint("http://[::ffff:10.0.0.1]").is_err());
    }

    #[test]
    fn rejects_userinfo_and_embedded_v4_ranges() {
        assert!(guard_external_endpoint("http://a@[::1]:5000/").is_err());
        assert!(guard_external_endpoint("http://a@[::ffff:169.254.169.254]/").is_err());
        assert!(guard_external_endpoint("http://user:pw@example.com/").is_err());
        assert!(guard_external_endpoint("http://[::127.0.0.1]/").is_err());
        assert!(guard_external_endpoint("http://[::ffff:0:a9fe:a9fe]/").is_err());
        assert!(guard_external_endpoint("http://[64:ff9b::a9fe:a9fe]/").is_err());
        assert!(guard_external_endpoint("http://[2002:7f00:1::]/").is_err());
        assert!(guard_external_endpoint("http://2130706433/").is_err());
        assert!(guard_external_endpoint("http://0x7f.1/").is_err());
        assert!(guard_external_endpoint("http://localhost./").is_err());
    }

    #[test]
    fn rejects_unicode_ip_literals_and_backslash_authority() {
        assert!(guard_external_endpoint("http://169。254。169。254/latest/meta-data/").is_err());
        assert!(guard_external_endpoint("http://１６９．２５４．１６９．２５４/").is_err());
        assert!(guard_external_endpoint("http://127。0。0。1/").is_err());
        assert!(guard_external_endpoint("http://ｌｏｃａｌｈｏｓｔ/").is_err());
        assert!(guard_external_endpoint("http://example.com\\@127.0.0.1/").is_err());
        assert!(guard_external_endpoint("http://example.com\\foo").is_err());
    }

    #[tokio::test]
    async fn async_guard_rejects_unicode_ip_literals() {
        use super::guard_external_endpoint_async;
        assert!(
            guard_external_endpoint_async("http://169。254。169。254/latest/meta-data/")
                .await
                .is_err()
        );
        assert!(guard_external_endpoint_async("http://ｌｏｃａｌｈｏｓｔ/")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn async_guard_checks_ip_literals() {
        use super::guard_external_endpoint_async;
        assert!(guard_external_endpoint_async("http://a@[::1]:5000/")
            .await
            .is_err());
        assert!(
            guard_external_endpoint_async("http://a@[::ffff:169.254.169.254]/")
                .await
                .is_err()
        );
        assert!(
            guard_external_endpoint_async("http://169.254.169.254/latest/meta-data/")
                .await
                .is_err()
        );
        assert!(guard_external_endpoint_async("http://192.0.2.10:9000/")
            .await
            .is_ok());
    }

    #[test]
    fn rejects_unsupported_scheme() {
        assert!(guard_external_endpoint("file:///etc/passwd").is_err());
        assert!(guard_external_endpoint("gopher://x").is_err());
    }

    #[test]
    fn allows_normal_remote() {
        assert!(guard_external_endpoint("https://s3.example.com").is_ok());
        assert!(guard_external_endpoint("http://192.0.2.10:9000").is_ok());
        assert!(guard_external_endpoint("http://172.32.0.1").is_ok());
        assert!(guard_external_endpoint("http://100.63.255.255").is_ok());
        assert!(guard_external_endpoint("http://100.128.0.1").is_ok());
    }
}
