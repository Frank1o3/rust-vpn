use anyhow::{Context, Result, anyhow};
use rvpn_config::{FirewallBackend, ForwardingConfig};
use rvpn_net::{ForwardingBackend, LinuxForwardingGuard};
use std::fs;

const IPV4_FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
const IPV6_FORWARD: &str = "/proc/sys/net/ipv6/conf/all/forwarding";

pub struct ForwardingGuard {
    sysctls: Vec<(&'static str, String)>,
    firewall: Option<LinuxForwardingGuard>,
}

impl ForwardingGuard {
    pub async fn install(config: &ForwardingConfig, tunnel: &str, mtu: u16) -> Result<Self> {
        let mut guard = Self {
            sysctls: Vec::new(),
            firewall: None,
        };
        if !config.enabled {
            return Ok(guard);
        }

        if config.tunnel_cidr.is_some() {
            guard.enable_sysctl(IPV4_FORWARD, "IPv4 forwarding")?;
        }
        if config.tunnel_cidr_v6.is_some() {
            guard.enable_sysctl(IPV6_FORWARD, "IPv6 forwarding")?;
        }

        let external = config
            .external_interface
            .as_deref()
            .context("forwarding.external_interface is required when forwarding is enabled")?;
        let v4 = config.tunnel_cidr.as_deref();
        let v6 = config.tunnel_cidr_v6.as_deref();
        let (backend, backend_kind) = match config.backend {
            FirewallBackend::Nftables => (
                install_native(ForwardingBackend::Nftables, tunnel, external, v4, v6, mtu)
                    .context("installing nftables forwarding rules")?,
                ForwardingBackend::Nftables,
            ),
            FirewallBackend::Iptables => (
                install_native(ForwardingBackend::Iptables, tunnel, external, v4, v6, mtu)
                    .context("installing legacy iptables forwarding rules")?,
                ForwardingBackend::Iptables,
            ),
            FirewallBackend::Auto => {
                match install_native(ForwardingBackend::Nftables, tunnel, external, v4, v6, mtu) {
                    Ok(guard) => (guard, ForwardingBackend::Nftables),
                    Err(nft_error) => {
                        tracing::debug!(%nft_error, "nftables unavailable; trying legacy iptables");
                        let guard = install_native(
                        ForwardingBackend::Iptables,
                        tunnel,
                        external,
                        v4,
                        v6,
                        mtu,
                    )
                    .map_err(|iptables_error| {
                        anyhow!("nftables failed ({nft_error:#}); legacy iptables failed ({iptables_error})")
                    })?;
                        (guard, ForwardingBackend::Iptables)
                    }
                }
            }
        };
        let backend_name = match backend_kind {
            ForwardingBackend::Nftables => "nftables",
            ForwardingBackend::Iptables => "iptables",
        };
        guard.firewall = Some(backend);
        tracing::info!(backend = backend_name, "installed RVPN firewall rules");
        Ok(guard)
    }

    fn enable_sysctl(&mut self, path: &'static str, label: &str) -> Result<()> {
        let previous =
            fs::read_to_string(path).with_context(|| format!("reading {label} state"))?;
        if previous.trim() == "1" {
            return Ok(());
        }
        fs::write(path, "1\n").with_context(|| {
            format!(
                "enabling {label} failed; when RVPN runs as an unprivileged user, enable it \
                 persistently in /etc/sysctl.d instead"
            )
        })?;
        self.sysctls.push((path, previous));
        Ok(())
    }

    pub fn cleanup(&mut self) {
        // Remove packet handling before restoring the host forwarding switches.
        self.firewall.take();
        for (path, previous) in self.sysctls.drain(..).rev() {
            if let Err(error) = fs::write(path, previous) {
                tracing::warn!(path, %error, "could not restore forwarding sysctl");
            }
        }
    }
}

fn install_native(
    backend: ForwardingBackend,
    tunnel: &str,
    external: &str,
    v4: Option<&str>,
    v6: Option<&str>,
    mtu: u16,
) -> Result<LinuxForwardingGuard> {
    LinuxForwardingGuard::install(backend, tunnel, external, v4, v6, mtu).map_err(Into::into)
}

impl Drop for ForwardingGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}
