use crate::NetError;
use ipnet::IpNet;
use mnl::Socket;
use nftnl::{
    Batch, Chain, ChainType, Hook, Policy, ProtoFamily, Rule, Table,
    expr::{Expression, Immediate},
    nft_expr,
};
use std::{
    ffi::{CString, c_char},
    net::{Ipv4Addr, Ipv6Addr},
    ptr,
};

const TABLE: &std::ffi::CStr = c"rvpn";
const FORWARD_CHAIN: &std::ffi::CStr = c"forward";
const POSTROUTING_CHAIN: &std::ffi::CStr = c"postrouting";
const RULE_ACCEPT: i32 = 0;
const RULE_ESTABLISHED: i32 = 1;
const RULE_TCPMSS: i32 = 2;
const RULE_MASQUERADE: i32 = 3;
// Linux conntrack state bits: ESTABLISHED = 2, RELATED = 4.
const CT_STATE_ESTABLISHED_OR_RELATED: u32 = (1 << 1) | (1 << 2);

struct ForwardingRules<'a> {
    tunnel: &'a str,
    external: &'a str,
    tunnel_v4: Option<&'a str>,
    tunnel_v6: Option<&'a str>,
    mtu: u16,
}

unsafe extern "C" {
    fn rvpn_iptables_rule(
        family: i32,
        kind: i32,
        table: *const c_char,
        chain: *const c_char,
        in_iface: *const c_char,
        out_iface: *const c_char,
        source_cidr: *const c_char,
        mss: u16,
        add: i32,
    ) -> i32;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForwardingBackend {
    Nftables,
    Iptables,
}

#[derive(Clone)]
struct LegacyRule {
    family: i32,
    kind: i32,
    table: CString,
    chain: CString,
    in_iface: Option<CString>,
    out_iface: Option<CString>,
    source_cidr: Option<CString>,
    mss: u16,
}

pub struct LinuxForwardingGuard {
    backend: ForwardingBackend,
    installed_legacy_rules: Vec<LegacyRule>,
}

impl LinuxForwardingGuard {
    pub fn install(
        backend: ForwardingBackend,
        tunnel: &str,
        external: &str,
        tunnel_v4: Option<&str>,
        tunnel_v6: Option<&str>,
        mtu: u16,
    ) -> Result<Self, NetError> {
        validate_interface(tunnel)?;
        validate_interface(external)?;
        match backend {
            ForwardingBackend::Nftables => {
                install_nftables(tunnel, external, tunnel_v4, tunnel_v6, mtu)
            }
            ForwardingBackend::Iptables => {
                install_iptables(tunnel, external, tunnel_v4, tunnel_v6, mtu)
            }
        }
    }
}

impl Drop for LinuxForwardingGuard {
    fn drop(&mut self) {
        match self.backend {
            ForwardingBackend::Nftables => {
                if let Err(error) = delete_nft_table() {
                    tracing::warn!(%error, "could not remove RVPN nftables forwarding table");
                }
            }
            ForwardingBackend::Iptables => {
                for rule in self.installed_legacy_rules.drain(..).rev() {
                    if let Err(error) = apply_legacy_rule(&rule, false) {
                        tracing::warn!(%error, "could not remove RVPN iptables forwarding rule");
                    }
                }
            }
        }
    }
}

fn install_nftables(
    tunnel: &str,
    external: &str,
    tunnel_v4: Option<&str>,
    tunnel_v6: Option<&str>,
    mtu: u16,
) -> Result<LinuxForwardingGuard, NetError> {
    // Replace only RVPN's own table. Existing host firewall tables remain untouched.
    delete_nft_table()?;
    let table = Table::new(TABLE, ProtoFamily::Inet);
    let mut batch = Batch::new();
    batch.add(&table, nftnl::MsgType::Add);

    let mut forward = Chain::new(FORWARD_CHAIN, &table);
    forward.set_type(ChainType::Filter);
    forward.set_hook(Hook::Forward, 0);
    forward.set_policy(Policy::Accept);
    batch.add(&forward, nftnl::MsgType::Add);

    let mut postrouting = Chain::new(POSTROUTING_CHAIN, &table);
    postrouting.set_type(ChainType::Nat);
    postrouting.set_hook(Hook::PostRouting, 100);
    batch.add(&postrouting, nftnl::MsgType::Add);

    add_all_rules(
        &mut batch,
        &forward,
        &postrouting,
        ForwardingRules {
            tunnel,
            external,
            tunnel_v4,
            tunnel_v6,
            mtu,
        },
    )?;
    if let Err(error) = send_batch(batch) {
        let _ = delete_nft_table();
        return Err(error);
    }

    Ok(LinuxForwardingGuard {
        backend: ForwardingBackend::Nftables,
        installed_legacy_rules: Vec::new(),
    })
}

fn add_all_rules(
    batch: &mut Batch,
    forward: &Chain<'_>,
    postrouting: &Chain<'_>,
    config: ForwardingRules<'_>,
) -> Result<(), NetError> {
    let ForwardingRules {
        tunnel,
        external,
        tunnel_v4,
        tunnel_v6,
        mtu,
    } = config;
    let mss_v4 = mtu.saturating_sub(40).max(536);
    let mss_v6 = mtu.saturating_sub(60).max(1220);
    add_mss_rule(
        batch,
        forward,
        tunnel,
        external,
        libc::NFPROTO_IPV4 as u8,
        mss_v4,
    )?;
    add_mss_rule(
        batch,
        forward,
        external,
        tunnel,
        libc::NFPROTO_IPV4 as u8,
        mss_v4,
    )?;
    add_mss_rule(
        batch,
        forward,
        tunnel,
        external,
        libc::NFPROTO_IPV6 as u8,
        mss_v6,
    )?;
    add_mss_rule(
        batch,
        forward,
        external,
        tunnel,
        libc::NFPROTO_IPV6 as u8,
        mss_v6,
    )?;

    let mut outgoing = Rule::new(forward);
    add_interface_match(&mut outgoing, true, tunnel);
    add_interface_match(&mut outgoing, false, external);
    outgoing.add_expr(&nft_expr!(verdict accept));
    batch.add(&outgoing, nftnl::MsgType::Add);

    let mut established = Rule::new(forward);
    add_interface_match(&mut established, true, external);
    add_interface_match(&mut established, false, tunnel);
    established.add_expr(&nft_expr!(ct state));
    established.add_expr(&nft_expr!(
        bitwise mask CT_STATE_ESTABLISHED_OR_RELATED.to_be(),
        xor 0_u32
    ));
    established.add_expr(&nft_expr!(cmp != 0_u32));
    established.add_expr(&nft_expr!(verdict accept));
    batch.add(&established, nftnl::MsgType::Add);

    let mut ingress_drop = Rule::new(forward);
    add_interface_match(&mut ingress_drop, true, tunnel);
    ingress_drop.add_expr(&nft_expr!(verdict drop));
    batch.add(&ingress_drop, nftnl::MsgType::Add);
    let mut egress_drop = Rule::new(forward);
    add_interface_match(&mut egress_drop, false, tunnel);
    egress_drop.add_expr(&nft_expr!(verdict drop));
    batch.add(&egress_drop, nftnl::MsgType::Add);

    if let Some(cidr) = tunnel_v4 {
        add_masquerade_rule(batch, postrouting, external, cidr)?;
    }
    if let Some(cidr) = tunnel_v6 {
        add_masquerade_rule(batch, postrouting, external, cidr)?;
    }
    Ok(())
}

fn add_interface_match(rule: &mut Rule<'_>, incoming: bool, interface: &str) {
    let name = CString::new(interface).expect("validated interface name has no NUL");
    if incoming {
        rule.add_expr(&nft_expr!(meta iifname));
    } else {
        rule.add_expr(&nft_expr!(meta oifname));
    }
    rule.add_expr(&nft_expr!(cmp == name.as_bytes()));
}

struct TcpMssSet;

impl Expression for TcpMssSet {
    fn to_expr(&self, _rule: &Rule<'_>) -> std::ptr::NonNull<nftnl::nftnl_sys::nftnl_expr> {
        use nftnl::nftnl_sys as sys;
        let raw = unsafe { sys::nftnl_expr_alloc(c"exthdr".as_ptr()) };
        let expr = std::ptr::NonNull::new(raw).expect("libnftnl exthdr expression allocation");
        unsafe {
            sys::nftnl_expr_set_u32(
                expr.as_ptr(),
                sys::NFTNL_EXPR_EXTHDR_OP as u16,
                1, // NFT_EXTHDR_OP_TCPOPT.
            );
            sys::nftnl_expr_set_u32(
                expr.as_ptr(),
                sys::NFTNL_EXPR_EXTHDR_SREG as u16,
                libc::NFT_REG_1 as u32,
            );
            sys::nftnl_expr_set_u8(expr.as_ptr(), sys::NFTNL_EXPR_EXTHDR_TYPE as u16, 2); // TCPOPT_MSS
            sys::nftnl_expr_set_u32(expr.as_ptr(), sys::NFTNL_EXPR_EXTHDR_OFFSET as u16, 2);
            sys::nftnl_expr_set_u32(expr.as_ptr(), sys::NFTNL_EXPR_EXTHDR_LEN as u16, 2);
        }
        expr
    }
}

fn add_mss_rule(
    batch: &mut Batch,
    chain: &Chain<'_>,
    input: &str,
    output: &str,
    family: u8,
    mss: u16,
) -> Result<(), NetError> {
    let mut rule = Rule::new(chain);
    add_interface_match(&mut rule, true, input);
    add_interface_match(&mut rule, false, output);
    rule.add_expr(&nft_expr!(meta nfproto));
    rule.add_expr(&nft_expr!(cmp == family));
    rule.add_expr(&nft_expr!(meta l4proto));
    rule.add_expr(&nft_expr!(cmp == libc::IPPROTO_TCP as u8));
    rule.add_expr(&nft_expr!(payload_raw th 104, 8)); // TCP flags byte at transport offset 13.
    rule.add_expr(&nft_expr!(bitwise mask &[0x06_u8][..], xor &[0_u8][..]));
    rule.add_expr(&nft_expr!(cmp == &[0x02_u8][..])); // SYN set, RST clear.
    rule.add_expr(&Immediate::new(
        mss.to_be_bytes(),
        nftnl::expr::Register::Reg1,
    ));
    rule.add_expr(&TcpMssSet);
    batch.add(&rule, nftnl::MsgType::Add);
    Ok(())
}

fn add_masquerade_rule(
    batch: &mut Batch,
    chain: &Chain<'_>,
    external: &str,
    cidr: &str,
) -> Result<(), NetError> {
    let net: IpNet = cidr
        .parse()
        .map_err(|error| NetError::Operation(format!("invalid tunnel CIDR {cidr}: {error}")))?;
    let mut rule = Rule::new(chain);
    match net {
        IpNet::V4(network) => {
            rule.add_expr(&nft_expr!(meta nfproto));
            rule.add_expr(&nft_expr!(cmp == libc::NFPROTO_IPV4 as u8));
            rule.add_expr(&nft_expr!(payload ipv4 saddr));
            rule.add_expr(&nft_expr!(bitwise mask network.netmask(), xor Ipv4Addr::UNSPECIFIED));
            rule.add_expr(&nft_expr!(cmp == network.network()));
        }
        IpNet::V6(network) => {
            rule.add_expr(&nft_expr!(meta nfproto));
            rule.add_expr(&nft_expr!(cmp == libc::NFPROTO_IPV6 as u8));
            rule.add_expr(&nft_expr!(payload ipv6 saddr));
            rule.add_expr(&nft_expr!(bitwise mask network.netmask(), xor Ipv6Addr::UNSPECIFIED));
            rule.add_expr(&nft_expr!(cmp == network.network()));
        }
    }
    add_interface_match(&mut rule, false, external);
    rule.add_expr(&nft_expr!(masquerade));
    batch.add(&rule, nftnl::MsgType::Add);
    Ok(())
}

fn install_iptables(
    tunnel: &str,
    external: &str,
    tunnel_v4: Option<&str>,
    tunnel_v6: Option<&str>,
    mtu: u16,
) -> Result<LinuxForwardingGuard, NetError> {
    let mut guard = LinuxForwardingGuard {
        backend: ForwardingBackend::Iptables,
        installed_legacy_rules: Vec::new(),
    };
    if let Some(cidr) = tunnel_v4 {
        add_legacy_family(
            &mut guard,
            libc::AF_INET,
            tunnel,
            external,
            cidr,
            mtu,
            false,
        )?;
    }
    if let Some(cidr) = tunnel_v6 {
        add_legacy_family(
            &mut guard,
            libc::AF_INET6,
            tunnel,
            external,
            cidr,
            mtu,
            true,
        )?;
    }
    Ok(guard)
}

fn add_legacy_family(
    guard: &mut LinuxForwardingGuard,
    family: i32,
    tunnel: &str,
    external: &str,
    cidr: &str,
    mtu: u16,
    ipv6: bool,
) -> Result<(), NetError> {
    let mss = if ipv6 {
        mtu.saturating_sub(60).max(1220)
    } else {
        mtu.saturating_sub(40).max(536)
    };
    let specs = [
        LegacyRule {
            family,
            kind: RULE_ACCEPT,
            table: c"filter".to_owned(),
            chain: c"FORWARD".to_owned(),
            in_iface: Some(cstring(tunnel)?),
            out_iface: Some(cstring(external)?),
            source_cidr: None,
            mss: 0,
        },
        LegacyRule {
            family,
            kind: RULE_ESTABLISHED,
            table: c"filter".to_owned(),
            chain: c"FORWARD".to_owned(),
            in_iface: Some(cstring(external)?),
            out_iface: Some(cstring(tunnel)?),
            source_cidr: None,
            mss: 0,
        },
        LegacyRule {
            family,
            kind: RULE_MASQUERADE,
            table: c"nat".to_owned(),
            chain: c"POSTROUTING".to_owned(),
            in_iface: None,
            out_iface: Some(cstring(external)?),
            source_cidr: Some(cstring(cidr)?),
            mss: 0,
        },
        LegacyRule {
            family,
            kind: RULE_TCPMSS,
            table: c"mangle".to_owned(),
            chain: c"FORWARD".to_owned(),
            in_iface: Some(cstring(tunnel)?),
            out_iface: Some(cstring(external)?),
            source_cidr: None,
            mss,
        },
        LegacyRule {
            family,
            kind: RULE_TCPMSS,
            table: c"mangle".to_owned(),
            chain: c"FORWARD".to_owned(),
            in_iface: Some(cstring(external)?),
            out_iface: Some(cstring(tunnel)?),
            source_cidr: None,
            mss,
        },
    ];
    for rule in specs {
        if apply_legacy_rule(&rule, true)? {
            guard.installed_legacy_rules.push(rule);
        }
    }
    Ok(())
}

fn apply_legacy_rule(rule: &LegacyRule, add: bool) -> Result<bool, NetError> {
    let none = ptr::null();
    let status = unsafe {
        rvpn_iptables_rule(
            rule.family,
            rule.kind,
            rule.table.as_ptr(),
            rule.chain.as_ptr(),
            rule.in_iface.as_ref().map_or(none, |value| value.as_ptr()),
            rule.out_iface.as_ref().map_or(none, |value| value.as_ptr()),
            rule.source_cidr
                .as_ref()
                .map_or(none, |value| value.as_ptr()),
            rule.mss,
            i32::from(add),
        )
    };
    if status < 0 {
        Err(NetError::Operation(
            std::io::Error::from_raw_os_error(-status).to_string(),
        ))
    } else {
        Ok(add && status == 1)
    }
}

fn cstring(value: &str) -> Result<CString, NetError> {
    CString::new(value).map_err(|_| NetError::Operation("network value contains a NUL byte".into()))
}

fn validate_interface(value: &str) -> Result<(), NetError> {
    if value.is_empty() || value.len() >= libc::IFNAMSIZ || value.as_bytes().contains(&0) {
        return Err(NetError::Operation(format!(
            "invalid network interface name {value:?}"
        )));
    }
    Ok(())
}

fn send_batch(batch: Batch) -> Result<(), NetError> {
    let finalized = batch.finalize();
    let socket =
        Socket::new(mnl::Bus::Netfilter).map_err(|e| NetError::Operation(e.to_string()))?;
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
            let sequence = expected
                .next()
                .ok_or_else(|| NetError::Operation("unexpected nftables ACK".into()))?;
            mnl::cb_run(message, sequence, portid)
                .map_err(|e| NetError::Operation(e.to_string()))?;
        }
    }
    Ok(())
}

fn delete_nft_table() -> Result<(), NetError> {
    let mut batch = Batch::new();
    batch.add(&Table::new(TABLE, ProtoFamily::Inet), nftnl::MsgType::Del);
    match send_batch(batch) {
        Ok(()) => Ok(()),
        Err(error) if is_missing_table_error(&error) => Ok(()),
        Err(error) => Err(error),
    }
}

fn is_missing_table_error(error: &NetError) -> bool {
    let message = error.to_string();
    message.contains("No such file")
        || message.contains("No such file or directory")
        || message.contains("ENOENT")
}
