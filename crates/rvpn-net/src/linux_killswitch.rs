use crate::{KillSwitchBackend, KillSwitchSpec, NetError};
use nftnl::{Batch, Chain, ChainType, Policy, ProtoFamily, Rule, Table, nft_expr};
use std::{
    ffi::CStr,
    io::Write,
    net::SocketAddr,
    process::{Command, Stdio},
};

const CHAIN_NAME: &CStr = c"output";
const OUTPUT_HOOK_PRIORITY: i32 = -100;

#[derive(Clone, Debug, Eq, PartialEq)]
enum OutputRule {
    AcceptInterface {
        uid: u32,
        name: String,
    },
    AcceptEndpoint {
        uid: u32,
        endpoint: SocketAddr,
    },
    DropDns {
        protocol: u8,
        tunnel_interface: Option<String>,
    },
    DropUid {
        uid: u32,
    },
}

#[cfg(test)]
#[derive(Clone, Copy)]
struct OutputPacket<'a> {
    uid: u32,
    interface: &'a str,
    protocol: u8,
    destination: Option<SocketAddr>,
}

#[cfg(test)]
fn policy_allows(rules: &[OutputRule], packet: OutputPacket<'_>) -> bool {
    for rule in rules {
        match rule {
            OutputRule::AcceptInterface { uid, name }
                if packet.uid == *uid && packet.interface == name =>
            {
                return true;
            }
            OutputRule::AcceptEndpoint { uid, endpoint }
                if packet.uid == *uid
                    && packet.protocol == 17
                    && packet.destination == Some(*endpoint) =>
            {
                return true;
            }
            OutputRule::DropDns {
                protocol,
                tunnel_interface,
            } if packet.protocol == *protocol
                && packet
                    .destination
                    .is_some_and(|endpoint| endpoint.port() == 53)
                && packet.interface != "lo"
                && tunnel_interface.as_deref() != Some(packet.interface) =>
            {
                return false;
            }
            OutputRule::DropUid { uid } if packet.uid == *uid => return false,
            _ => {}
        }
    }
    true
}

fn output_rules(spec: &KillSwitchSpec) -> Vec<OutputRule> {
    let mut rules = vec![OutputRule::AcceptInterface {
        uid: spec.uid,
        name: "lo".to_owned(),
    }];
    if let Some(tunnel_interface) = &spec.tunnel_interface {
        rules.push(OutputRule::AcceptInterface {
            uid: spec.uid,
            name: tunnel_interface.clone(),
        });
    }
    rules.extend([
        OutputRule::AcceptEndpoint {
            uid: spec.uid,
            endpoint: spec.endpoint,
        },
        OutputRule::DropDns {
            protocol: 17,
            tunnel_interface: spec.tunnel_interface.clone(),
        },
        OutputRule::DropDns {
            protocol: 6,
            tunnel_interface: spec.tunnel_interface.clone(),
        },
        OutputRule::DropUid { uid: spec.uid },
    ]);
    rules
}

fn table_name(uid: u32) -> String {
    format!("rvpn_ks_{uid}")
}

pub fn install(spec: &KillSwitchSpec) -> Result<(), NetError> {
    let backend = match spec.backend {
        KillSwitchBackend::Nftables => {
            install_nftables(spec)?;
            remove_iptables(spec.uid).unwrap_or_else(
                |error| tracing::warn!(%error, "could not remove old RVPN iptables kill switch"),
            );
            KillSwitchBackend::Nftables
        }
        KillSwitchBackend::Iptables => {
            install_iptables(spec)?;
            if let Err(error) = delete_table(spec.uid) {
                tracing::warn!(%error, "could not remove old RVPN nftables kill switch");
            }
            KillSwitchBackend::Iptables
        }
        KillSwitchBackend::Auto => match install_nftables(spec) {
            Ok(()) => {
                remove_iptables(spec.uid).unwrap_or_else(|error| {
                    tracing::warn!(%error, "could not remove old RVPN iptables kill switch")
                });
                KillSwitchBackend::Nftables
            }
            Err(nft_error) => {
                tracing::debug!(%nft_error, "nftables kill switch unavailable; trying legacy iptables");
                install_iptables(spec).map_err(|iptables_error| {
                    NetError::Operation(format!(
                        "nftables failed ({nft_error}); legacy iptables failed ({iptables_error})"
                    ))
                })?;
                if let Err(error) = delete_table(spec.uid) {
                    tracing::warn!(%error, "could not remove old RVPN nftables kill switch");
                }
                KillSwitchBackend::Iptables
            }
        },
    };
    let backend_name = match backend {
        KillSwitchBackend::Nftables => "nftables",
        KillSwitchBackend::Iptables => "iptables",
        KillSwitchBackend::Auto => unreachable!("auto resolves to an installed backend"),
    };
    tracing::info!(uid = spec.uid, endpoint = %spec.endpoint, tunnel = ?spec.tunnel_interface, backend = backend_name, "installed persistent RVPN kill switch");
    Ok(())
}

fn install_nftables(spec: &KillSwitchSpec) -> Result<(), NetError> {
    match send_batch(build_batch(spec, true)?) {
        Ok(()) => {}
        Err(error) if is_missing_table_error(&error) => {
            // First installation has nothing to replace. The replacement path
            // is a single nftables transaction, so a failed update leaves the
            // previous policy installed.
            send_batch(build_batch(spec, false)?)?;
        }
        Err(error) => return Err(error),
    }
    Ok(())
}

fn iptables_chain(uid: u32) -> String {
    format!("RVPNKS_{uid}")
}

fn iptables_binary(ipv6: bool) -> &'static str {
    if ipv6 {
        "ip6tables-legacy"
    } else {
        "iptables-legacy"
    }
}

fn run_iptables(ipv6: bool, args: &[&str]) -> Result<std::process::Output, NetError> {
    Command::new(iptables_binary(ipv6))
        .arg("-w")
        .args(args)
        .output()
        .map_err(|error| NetError::Operation(format!("running {}: {error}", iptables_binary(ipv6))))
}

fn run_iptables_restore(ipv6: bool, rules: &str) -> Result<(), NetError> {
    let binary = if ipv6 {
        "ip6tables-legacy-restore"
    } else {
        "iptables-legacy-restore"
    };
    let mut child = Command::new(binary)
        .args(["-w", "--noflush"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| NetError::Operation(format!("running {binary}: {error}")))?;
    if let Err(error) = child
        .stdin
        .take()
        .expect("iptables-restore stdin was piped")
        .write_all(rules.as_bytes())
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(NetError::Operation(format!(
            "writing rules to {binary}: {error}"
        )));
    }
    let output = child
        .wait_with_output()
        .map_err(|error| NetError::Operation(format!("waiting for {binary}: {error}")))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(NetError::Operation(format!(
            "{binary} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )))
    }
}

fn install_iptables_family(spec: &KillSwitchSpec, ipv6: bool) -> Result<(), NetError> {
    let chain = iptables_chain(spec.uid);
    iptables_chain_exists_and_owned(ipv6, &chain, spec.uid)?;
    let hook_exists = run_iptables(ipv6, &["-t", "filter", "-C", "OUTPUT", "-j", &chain])?
        .status
        .success();
    let mut rules = String::from("*filter\n");
    // With --noflush, declaring an existing user chain flushes only that
    // chain; the restore transaction switches its contents atomically.
    rules.push_str(&format!(":{chain} - [0:0]\n"));
    if !hook_exists {
        rules.push_str(&format!("-I OUTPUT 1 -j {chain}\n"));
    }
    if spec.tunnel_interface.as_deref() != Some("lo") {
        rules.push_str(&format!("-A {chain} -o lo -j RETURN\n"));
    }
    if let Some(tunnel) = spec.tunnel_interface.as_deref() {
        validate_iptables_token(tunnel)?;
        rules.push_str(&format!("-A {chain} -o {tunnel} -j RETURN\n"));
    }

    for protocol in ["udp", "tcp"] {
        let mut rule = format!("-A {chain} -p {protocol} --dport 53");
        if let Some(tunnel) = spec.tunnel_interface.as_deref() {
            rule.push_str(&format!(" ! -o {tunnel}"));
        }
        rule.push_str(" -j DROP\n");
        rules.push_str(&rule);
    }

    let uid = spec.uid.to_string();
    let endpoint = spec.endpoint.ip().to_string();
    if spec.endpoint.is_ipv6() == ipv6 {
        let port = spec.endpoint.port().to_string();
        rules.push_str(&format!(
            "-A {chain} -m owner --uid-owner {uid} -p udp -d {endpoint} --dport {port} -j ACCEPT\n"
        ));
    }
    rules.push_str(&format!(
        "-A {chain} -m owner --uid-owner {uid} -j DROP\nCOMMIT\n"
    ));

    run_iptables_restore(ipv6, &rules)
}

fn validate_iptables_token(value: &str) -> Result<(), NetError> {
    if value.is_empty()
        || value.len() >= libc::IFNAMSIZ
        || value
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'!' | b'"' | b'\\'))
    {
        return Err(NetError::Operation(format!(
            "invalid tunnel interface name for legacy firewall: {value:?}"
        )));
    }
    Ok(())
}

fn iptables_chain_exists_and_owned(ipv6: bool, chain: &str, uid: u32) -> Result<bool, NetError> {
    let output = run_iptables(ipv6, &["-t", "filter", "-S", chain])?;
    if !output.status.success() {
        return Ok(false);
    }
    let marker = format!("-m owner --uid-owner {uid} -j DROP");
    if !String::from_utf8_lossy(&output.stdout).contains(&marker) {
        return Err(NetError::Operation(format!(
            "legacy firewall chain {chain} exists but is not an RVPN kill-switch chain"
        )));
    }
    Ok(true)
}

fn install_iptables(spec: &KillSwitchSpec) -> Result<(), NetError> {
    if let Some(tunnel) = &spec.tunnel_interface {
        std::ffi::CString::new(tunnel.as_str())
            .map_err(|_| NetError::Operation("invalid tunnel interface name".into()))?;
    }
    install_iptables_family(spec, false)?;
    install_iptables_family(spec, true)?;
    Ok(())
}

fn remove_iptables_family(uid: u32, ipv6: bool) -> Result<(), NetError> {
    let chain = iptables_chain(uid);
    let output = match run_iptables(ipv6, &["-t", "filter", "-S", &chain]) {
        Ok(output) => output,
        Err(NetError::Operation(error)) if error.contains("No such file") => return Ok(()),
        Err(error) => return Err(error),
    };
    if !output.status.success() {
        return Ok(());
    }
    let marker = format!("-m owner --uid-owner {uid} -j DROP");
    if !String::from_utf8_lossy(&output.stdout).contains(&marker) {
        return Err(NetError::Operation(format!(
            "legacy firewall chain {chain} exists but is not an RVPN kill-switch chain"
        )));
    }

    let mut rules = String::from("*filter\n");
    while run_iptables(ipv6, &["-t", "filter", "-C", "OUTPUT", "-j", &chain])
        .is_ok_and(|output| output.status.success())
    {
        rules.push_str(&format!("-D OUTPUT -j {chain}\n"));
    }
    rules.push_str(&format!("-F {chain}\n-X {chain}\nCOMMIT\n"));
    run_iptables_restore(ipv6, &rules)
}

fn remove_iptables(uid: u32) -> Result<(), NetError> {
    let ipv4 = remove_iptables_family(uid, false);
    let ipv6 = remove_iptables_family(uid, true);
    match (ipv4, ipv6) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(ipv4), Err(ipv6)) => Err(NetError::Operation(format!(
            "IPv4 cleanup failed ({ipv4}); IPv6 cleanup failed ({ipv6})"
        ))),
    }
}

fn build_batch(spec: &KillSwitchSpec, replace: bool) -> Result<Batch, NetError> {
    let table_name = table_name(spec.uid);
    let table_c = std::ffi::CString::new(table_name.clone())
        .map_err(|_| NetError::Operation("invalid nftables table name".into()))?;
    if let Some(tunnel_interface) = &spec.tunnel_interface {
        std::ffi::CString::new(tunnel_interface.clone())
            .map_err(|_| NetError::Operation("invalid tunnel interface name".into()))?;
    }

    let mut batch = Batch::new();
    let table = Table::new(table_c.as_c_str(), ProtoFamily::Inet);
    if replace {
        batch.add(&table, nftnl::MsgType::Del);
    }
    batch.add(&table, nftnl::MsgType::Add);

    let mut chain = Chain::new(CHAIN_NAME, &table);
    chain.set_type(ChainType::Filter);
    chain.set_hook(nftnl::Hook::Out, OUTPUT_HOOK_PRIORITY);
    chain.set_policy(Policy::Accept);
    batch.add(&chain, nftnl::MsgType::Add);

    for rule in output_rules(spec) {
        match rule {
            OutputRule::AcceptInterface { uid, name } => {
                add_interface_accept(&mut batch, &chain, uid, name.as_bytes())?;
            }
            OutputRule::AcceptEndpoint { uid, endpoint } => {
                add_endpoint_accept(&mut batch, &chain, uid, endpoint)?;
            }
            OutputRule::DropDns {
                protocol,
                tunnel_interface,
            } => add_dns_drop(&mut batch, &chain, &tunnel_interface, protocol),
            OutputRule::DropUid { uid } => add_uid_drop(&mut batch, &chain, uid),
        }
    }

    Ok(batch)
}

pub fn remove(uid: u32) -> Result<(), NetError> {
    let nftables = delete_table(uid);
    let iptables = remove_iptables(uid);
    match (nftables, iptables) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(nftables), Err(iptables)) => Err(NetError::Operation(format!(
            "nftables cleanup failed ({nftables}); iptables cleanup failed ({iptables})"
        ))),
    }
}

fn add_interface_accept(
    batch: &mut Batch,
    chain: &Chain,
    uid: u32,
    interface: &[u8],
) -> Result<(), NetError> {
    let mut rule = Rule::new(chain);
    rule.add_expr(&nft_expr!(meta skuid));
    rule.add_expr(&nft_expr!(cmp == uid));
    rule.add_expr(&nft_expr!(meta oifname));
    rule.add_expr(&nft_expr!(cmp == interface));
    rule.add_expr(&nft_expr!(verdict accept));
    batch.add(&rule, nftnl::MsgType::Add);
    Ok(())
}

fn add_endpoint_accept(
    batch: &mut Batch,
    chain: &Chain,
    uid: u32,
    endpoint: SocketAddr,
) -> Result<(), NetError> {
    let mut rule = Rule::new(chain);
    rule.add_expr(&nft_expr!(meta skuid));
    rule.add_expr(&nft_expr!(cmp == uid));
    rule.add_expr(&nft_expr!(meta l4proto));
    rule.add_expr(&nft_expr!(cmp == 17_u8));

    match endpoint.ip() {
        std::net::IpAddr::V4(ip) => {
            rule.add_expr(&nft_expr!(meta nfproto));
            rule.add_expr(&nft_expr!(cmp == 2_u8));
            rule.add_expr(&nft_expr!(payload ipv4 daddr));
            rule.add_expr(&nft_expr!(cmp == ip));
        }
        std::net::IpAddr::V6(ip) => {
            rule.add_expr(&nft_expr!(meta nfproto));
            rule.add_expr(&nft_expr!(cmp == 10_u8));
            rule.add_expr(&nft_expr!(payload ipv6 daddr));
            rule.add_expr(&nft_expr!(cmp == ip));
        }
    }

    rule.add_expr(&nft_expr!(payload udp dport));
    rule.add_expr(&nft_expr!(cmp == endpoint.port().to_be()));
    rule.add_expr(&nft_expr!(verdict accept));
    batch.add(&rule, nftnl::MsgType::Add);
    Ok(())
}

fn add_uid_drop(batch: &mut Batch, chain: &Chain, uid: u32) {
    let mut rule = Rule::new(chain);
    rule.add_expr(&nft_expr!(meta skuid));
    rule.add_expr(&nft_expr!(cmp == uid));
    rule.add_expr(&nft_expr!(verdict drop));
    batch.add(&rule, nftnl::MsgType::Add);
}

fn add_dns_drop(batch: &mut Batch, chain: &Chain, tunnel_interface: &Option<String>, protocol: u8) {
    let mut rule = Rule::new(chain);
    rule.add_expr(&nft_expr!(meta oifname));
    rule.add_expr(&nft_expr!(cmp != &b"lo"[..]));
    if let Some(tunnel_interface) = tunnel_interface {
        rule.add_expr(&nft_expr!(meta oifname));
        rule.add_expr(&nft_expr!(cmp != tunnel_interface.as_bytes()));
    }
    rule.add_expr(&nft_expr!(meta l4proto));
    rule.add_expr(&nft_expr!(cmp == protocol));
    if protocol == 17 {
        rule.add_expr(&nft_expr!(payload udp dport));
    } else {
        rule.add_expr(&nft_expr!(payload tcp dport));
    }
    rule.add_expr(&nft_expr!(cmp == 53_u16.to_be()));
    rule.add_expr(&nft_expr!(verdict drop));
    batch.add(&rule, nftnl::MsgType::Add);
}

fn delete_table(uid: u32) -> Result<(), NetError> {
    let table_name = table_name(uid);
    let table_c = std::ffi::CString::new(table_name)
        .map_err(|_| NetError::Operation("invalid nftables table name".into()))?;
    let mut batch = Batch::new();
    let table = Table::new(table_c.as_c_str(), ProtoFamily::Inet);
    batch.add(&table, nftnl::MsgType::Del);
    match send_batch(batch) {
        Ok(()) => Ok(()),
        Err(error) => {
            // The table not existing is safe during startup/teardown. Preserve other errors.
            let message = error.to_string();
            if message.contains("No such file")
                || message.contains("No such file or directory")
                || message.contains("ENOENT")
            {
                Ok(())
            } else {
                Err(error)
            }
        }
    }
}

fn is_missing_table_error(error: &NetError) -> bool {
    let message = error.to_string();
    message.contains("No such file")
        || message.contains("No such file or directory")
        || message.contains("ENOENT")
}

fn send_batch(batch: Batch) -> Result<(), NetError> {
    let finalized = batch.finalize();
    let socket =
        mnl::Socket::new(mnl::Bus::Netfilter).map_err(|e| NetError::Operation(e.to_string()))?;
    let portid = socket.portid();

    socket
        .send_all(&finalized)
        .map_err(|e| NetError::Operation(e.to_string()))?;

    let mut buffer = vec![0; nftnl::nft_nlmsg_maxsize() as usize];
    let mut expected = finalized.sequence_numbers();

    while !expected.is_empty() {
        for message in socket
            .recv(&mut buffer)
            .map_err(|e| NetError::Operation(e.to_string()))?
        {
            let message = message.map_err(|e| NetError::Operation(e.to_string()))?;
            let seq = expected
                .next()
                .ok_or_else(|| NetError::Operation("unexpected nftables ACK".into()))?;
            mnl::cb_run(message, seq, portid).map_err(|e| NetError::Operation(e.to_string()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(endpoint: &str) -> KillSwitchSpec {
        KillSwitchSpec {
            endpoint: endpoint.parse().unwrap(),
            tunnel_interface: Some("rvpn0".into()),
            uid: 1001,
            backend: KillSwitchBackend::Auto,
        }
    }

    #[test]
    fn uid_rules_only_allow_loopback_tunnel_and_the_exact_udp_endpoint() {
        let rules = output_rules(&spec("198.51.100.9:51820"));
        assert_eq!(
            rules,
            [
                OutputRule::AcceptInterface {
                    uid: 1001,
                    name: "lo".into()
                },
                OutputRule::AcceptInterface {
                    uid: 1001,
                    name: "rvpn0".into()
                },
                OutputRule::AcceptEndpoint {
                    uid: 1001,
                    endpoint: "198.51.100.9:51820".parse().unwrap()
                },
                OutputRule::DropDns {
                    protocol: 17,
                    tunnel_interface: Some("rvpn0".into())
                },
                OutputRule::DropDns {
                    protocol: 6,
                    tunnel_interface: Some("rvpn0".into())
                },
                OutputRule::DropUid { uid: 1001 }
            ]
        );
    }

    #[test]
    fn endpoint_rule_preserves_ipv6_address_and_port() {
        assert_eq!(
            output_rules(&spec("[2001:db8::9]:51820")).get(2),
            Some(&OutputRule::AcceptEndpoint {
                uid: 1001,
                endpoint: "[2001:db8::9]:51820".parse().unwrap()
            })
        );
    }

    #[test]
    fn bootstrap_policy_allows_only_loopback_and_exact_endpoint() {
        let rules = output_rules(&KillSwitchSpec {
            endpoint: "203.0.113.9:51820".parse().unwrap(),
            tunnel_interface: None,
            uid: 1001,
            backend: KillSwitchBackend::Auto,
        });
        let packet = |interface, protocol, destination| OutputPacket {
            uid: 1001,
            interface,
            protocol,
            destination,
        };

        assert!(policy_allows(
            &rules,
            packet("eth0", 17, Some("203.0.113.9:51820".parse().unwrap()))
        ));
        assert!(policy_allows(
            &rules,
            packet("lo", 17, Some("127.0.0.1:53".parse().unwrap()))
        ));
        assert!(!policy_allows(
            &rules,
            packet("eth0", 17, Some("192.0.2.53:53".parse().unwrap()))
        ));
        assert!(!policy_allows(
            &rules,
            packet("rvpn0", 17, Some("192.0.2.53:53".parse().unwrap()))
        ));
        assert!(!policy_allows(
            &rules,
            packet("eth0", 6, Some("198.51.100.10:443".parse().unwrap()))
        ));
    }

    #[test]
    fn endpoint_refresh_only_allows_the_new_exact_endpoint() {
        let old = output_rules(&spec("198.51.100.9:51820"));
        let new = output_rules(&spec("[2001:db8::9]:51820"));
        let packet = |destination| OutputPacket {
            uid: 1001,
            interface: "eth0",
            protocol: 17,
            destination: Some(destination),
        };

        assert!(policy_allows(
            &old,
            packet("198.51.100.9:51820".parse().unwrap())
        ));
        assert!(!policy_allows(
            &old,
            packet("[2001:db8::9]:51820".parse().unwrap())
        ));
        assert!(!policy_allows(
            &new,
            packet("198.51.100.9:51820".parse().unwrap())
        ));
        assert!(policy_allows(
            &new,
            packet("[2001:db8::9]:51820".parse().unwrap())
        ));
    }

    #[test]
    fn policy_fails_closed_for_other_protocols_addresses_and_dns() {
        let rules = output_rules(&spec("[2001:db8::9]:51820"));
        let packet = |protocol, destination| OutputPacket {
            uid: 1001,
            interface: "eth0",
            protocol,
            destination,
        };

        assert!(policy_allows(
            &rules,
            packet(17, Some("[2001:db8::9]:51820".parse().unwrap()))
        ));
        assert!(policy_allows(
            &rules,
            OutputPacket {
                uid: 1001,
                interface: "lo",
                protocol: 6,
                destination: None,
            }
        ));
        assert!(policy_allows(
            &rules,
            OutputPacket {
                uid: 1001,
                interface: "rvpn0",
                protocol: 17,
                destination: None,
            }
        ));
        assert!(policy_allows(
            &rules,
            OutputPacket {
                uid: 1001,
                interface: "rvpn0",
                protocol: 17,
                destination: Some("192.0.2.53:53".parse().unwrap()),
            }
        ));
        assert!(!policy_allows(&rules, packet(17, None)));
        assert!(!policy_allows(
            &rules,
            packet(17, Some("[2001:db8::9]:53".parse().unwrap()))
        ));
        assert!(!policy_allows(
            &rules,
            packet(17, Some("192.0.2.53:53".parse().unwrap()))
        ));
        assert!(!policy_allows(
            &rules,
            packet(6, Some("[2001:db8::9]:51820".parse().unwrap()))
        ));
        assert!(!policy_allows(
            &rules,
            packet(17, Some("[2001:db8::10]:51820".parse().unwrap()))
        ));
        assert!(policy_allows(
            &rules,
            OutputPacket {
                uid: 2002,
                interface: "lo",
                protocol: 17,
                destination: Some("192.0.2.53:53".parse().unwrap()),
            }
        ));
        assert!(policy_allows(
            &rules,
            OutputPacket {
                uid: 2002,
                interface: "rvpn0",
                protocol: 17,
                destination: Some("192.0.2.53:53".parse().unwrap()),
            }
        ));
        assert!(!policy_allows(
            &rules,
            OutputPacket {
                uid: 2002,
                interface: "eth0",
                protocol: 17,
                destination: Some("192.0.2.53:53".parse().unwrap()),
            }
        ));
        assert!(!policy_allows(
            &rules,
            OutputPacket {
                uid: 2002,
                interface: "eth0",
                protocol: 6,
                destination: Some("[2001:db8::53]:53".parse().unwrap()),
            }
        ));
    }

    #[test]
    fn replacement_batch_contains_atomic_delete_and_reinstall() {
        let spec = spec("192.0.2.1:51820");
        let replacement = build_batch(&spec, true).unwrap().finalize();
        let first_install = build_batch(&spec, false).unwrap().finalize();
        assert_eq!(
            replacement.sequence_numbers().len(),
            first_install.sequence_numbers().len() + 1
        );
    }
}
