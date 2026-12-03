use anyhow::{Context, Result, anyhow};
use ipnet::IpNet;
use rvpn_config::ClientConfig;
use rvpn_interface::{DeviceMode, TunConfig, VirtualInterface};
use rvpn_net::{KillSwitchBackend, KillSwitchSpec, NetConfigurator, RouteSpec, SystemNet};
use std::net::{IpAddr, SocketAddr};

pub async fn create_client_devices(
    config: &ClientConfig,
    mode: DeviceMode,
    mtu: u16,
) -> Result<(Option<VirtualInterface>, Option<VirtualInterface>, bool)> {
    let tun_name = client_interface_name(config.interface.name.as_deref(), false);
    if mode == DeviceMode::Tun {
        let net = SystemNet::new().context("opening NetworkManager networking backend")?;
        if net.networkmanager_client_tun_available().await {
            let addresses: Vec<IpNet> = config
                .interface
                .address
                .iter()
                .chain(&config.interface.addresses)
                .map(|address| {
                    address
                        .parse()
                        .with_context(|| format!("invalid configured interface address: {address}"))
                })
                .collect::<Result<_>>()?;
            let dns_servers = config.interface.dns_server_list()?;
            net.create_networkmanager_client_tun(
                &tun_name,
                mtu,
                1, // NetworkManager's TUN mode
                unsafe { libc::geteuid() },
                unsafe { libc::getegid() },
                &addresses,
                &dns_servers,
            )
            .await
            .context("creating NetworkManager-managed RVPN tunnel")?;

            match VirtualInterface::attach(TunConfig {
                name: Some(tun_name.clone()),
                mtu,
                max_mtu: Some(config.interface.mtu.unwrap_or(mtu)),
                mode: DeviceMode::Tun,
            })
            .await
            {
                Ok(tun) => return Ok((Some(tun), None, true)),
                Err(error) => {
                    let _ = net.deactivate_networkmanager_client_tun(&tun_name).await;
                    return Err(error.into());
                }
            }
        }
    }
    let tap_name = config.interface.tap_name.clone().or_else(|| {
        if mode == DeviceMode::Tap {
            Some(tun_name.clone())
        } else {
            Some(client_interface_name(Some(&tun_name), true))
        }
    });
    let max_mtu = config.interface.mtu.unwrap_or(mtu);
    let (tun, tap) =
        create_native_client_devices(mode, mtu, max_mtu, &tun_name, tap_name.as_deref()).await?;
    Ok((tun, tap, false))
}

async fn create_native_client_devices(
    mode: DeviceMode,
    mtu: u16,
    max_mtu: u16,
    tun_name: &str,
    tap_name: Option<&str>,
) -> Result<(Option<VirtualInterface>, Option<VirtualInterface>)> {
    let tun = if matches!(mode, DeviceMode::Tun | DeviceMode::Both) {
        Some(
            VirtualInterface::create(TunConfig {
                name: Some(tun_name.to_owned()),
                mtu,
                max_mtu: Some(max_mtu),
                mode: DeviceMode::Tun,
            })
            .await?,
        )
    } else {
        None
    };
    let tap = if matches!(mode, DeviceMode::Tap | DeviceMode::Both) {
        match VirtualInterface::create(TunConfig {
            name: Some(
                tap_name
                    .context("missing configured TAP interface name")?
                    .to_owned(),
            ),
            mtu,
            max_mtu: Some(max_mtu),
            mode: DeviceMode::Tap,
        })
        .await
        {
            Ok(tap) => Some(tap),
            Err(error) => {
                drop(tun);
                return Err(error.into());
            }
        }
    } else {
        None
    };
    Ok((tun, tap))
}

fn client_interface_name(configured: Option<&str>, tap: bool) -> String {
    if let Some(name) = configured {
        if tap {
            return format!("{}-tap", name.chars().take(11).collect::<String>());
        }
        return name.to_owned();
    }
    let process_id = std::process::id() % 1_000_000_000;
    if tap {
        format!("rvpt{process_id}")
    } else {
        format!("rvpn{process_id}")
    }
}

pub async fn install_bootstrap_kill_switch(
    config: &ClientConfig,
    endpoint: SocketAddr,
) -> Result<bool> {
    if !config.routing.default_route && !config.routing.default_route_v6 {
        return Ok(false);
    }
    let uid = unsafe { libc::geteuid() };
    let net = SystemNet::new().context("opening Linux networking backend")?;
    if let Err(error) = net
        .install_kill_switch(&KillSwitchSpec {
            endpoint,
            tunnel_interface: None,
            uid,
            backend: kill_switch_backend(config),
        })
        .await
    {
        let cleanup = net.remove_kill_switch(uid).await;
        let error = anyhow!(error);
        return Err(match cleanup {
            Ok(()) => error.context("installing Linux bootstrap kill switch"),
            Err(cleanup_error) => error.context(format!(
                "installing Linux bootstrap kill switch; cleanup also failed: {cleanup_error}"
            )),
        });
    }
    tracing::info!(uid, %endpoint, "Linux bootstrap kill switch is active after endpoint resolution");
    Ok(true)
}

pub async fn remove_bootstrap_kill_switch() -> Result<()> {
    let uid = unsafe { libc::geteuid() };
    SystemNet::new()
        .context("opening Linux networking backend")?
        .remove_kill_switch(uid)
        .await
        .context("removing Linux bootstrap kill switch")
}

pub async fn configure_client_network(
    dev: &VirtualInterface,
    config: &ClientConfig,
    server: SocketAddr,
    networkmanager_managed: bool,
) -> Result<()> {
    let net = SystemNet::new().context("opening Linux rtnetlink connection")?;
    let interface_index = net.interface_index(dev.name()).await?;

    if config.routing.default_route || config.routing.default_route_v6 {
        let uid = unsafe { libc::geteuid() };
        net.install_kill_switch(&KillSwitchSpec {
            endpoint: server,
            tunnel_interface: Some(dev.name().to_owned()),
            uid,
            backend: kill_switch_backend(config),
        })
        .await
        .context("updating Linux kill switch for tunnel interface")?;
    }

    net.set_link_up(dev.name()).await?;

    if !networkmanager_managed {
        for address in config
            .interface
            .address
            .iter()
            .chain(&config.interface.addresses)
        {
            let prefix: IpNet = address
                .parse()
                .with_context(|| format!("invalid configured interface address: {address}"))?;
            net.add_address(dev.name(), prefix).await?;
        }
    }

    for route in &config.routing.routes {
        let destination = route
            .parse::<IpNet>()
            .with_context(|| format!("invalid configured route: {route}"))?;
        net.replace_route(&RouteSpec {
            destination,
            gateway: None,
            interface_index: Some(interface_index),
            source: None,
        })
        .await
        .with_context(|| {
            format!(
                "installing configured route {destination} on interface {} ({interface_index})",
                dev.name()
            )
        })?;
    }

    if config.routing.default_route {
        let gateway: IpAddr = config
            .routing
            .gateway
            .as_deref()
            .expect("validated gateway")
            .parse()
            .context("parsing IPv4 tunnel gateway")?;
        if !gateway.is_ipv4() {
            anyhow::bail!("IPv4 default routing requires an IPv4 tunnel gateway");
        }

        preserve_server_route(&net, server).await?;
        let source = tunnel_source(config, false)?;
        let destination_1: IpNet = "0.0.0.0/1".parse().unwrap();
        let destination_2: IpNet = "128.0.0.0/1".parse().unwrap();
        for destination in [destination_1, destination_2] {
            net.replace_route(&RouteSpec {
                destination,
                // TUN carries the original IP packet; it has no L2 next hop to resolve.
                gateway: None,
                interface_index: Some(interface_index),
                source: Some(source),
            })
            .await
            .with_context(|| {
                format!(
                    "installing IPv4 tunnel route {destination} on interface {} ({interface_index})",
                    dev.name()
                )
            })?;
        }
    }

    if config.routing.default_route_v6 {
        let gateway: IpAddr = config
            .routing
            .gateway_v6
            .as_deref()
            .expect("validated gateway_v6")
            .parse()
            .context("parsing IPv6 tunnel gateway")?;
        if !gateway.is_ipv6() {
            anyhow::bail!("IPv6 default routing requires an IPv6 tunnel gateway");
        }

        preserve_server_route(&net, server).await?;
        let source = tunnel_source(config, true)?;
        let destination_1: IpNet = "::/1".parse().unwrap();
        let destination_2: IpNet = "8000::/1".parse().unwrap();
        for destination in [destination_1, destination_2] {
            net.replace_route(&RouteSpec {
                destination,
                gateway: None,
                interface_index: Some(interface_index),
                source: Some(source),
            })
            .await
            .with_context(|| {
                format!(
                    "installing IPv6 tunnel route {destination} on interface {} ({interface_index})",
                    dev.name()
                )
            })?;
        }
    }

    if !networkmanager_managed
        && let Ok(dns_servers) = config.interface.dns_server_list()
        && !dns_servers.is_empty()
    {
        net.set_dns_native(dev.name(), &dns_servers)
            .await
            .with_context(|| {
                format!("configuring Linux DNS servers for interface {}", dev.name())
            })?;
        tracing::info!(
            interface = dev.name(),
            dns = ?dns_servers,
            "configured DNS servers for RVPN interface"
        );
    }

    Ok(())
}

async fn preserve_server_route(net: &SystemNet, server: SocketAddr) -> Result<()> {
    let best = net.best_route_to(server.ip()).await?;
    let destination: IpNet = if server.is_ipv4() {
        format!("{}/32", server.ip()).parse().unwrap()
    } else {
        format!("{}/128", server.ip()).parse().unwrap()
    };

    net.replace_route(&RouteSpec {
        destination,
        gateway: best.gateway,
        interface_index: Some(best.interface_index),
        source: None,
    })
    .await
    .with_context(|| {
        format!(
            "preserving physical route to RVPN server {server} through interface index {} via {:?}",
            best.interface_index, best.gateway
        )
    })?;

    tracing::info!(
        %server,
        interface_index = best.interface_index,
        gateway = ?best.gateway,
        "preserved physical route to RVPN server using RTM_GETROUTE"
    );
    Ok(())
}

pub async fn teardown_client_network(
    dev: &VirtualInterface,
    config: &ClientConfig,
    server: SocketAddr,
    networkmanager_interfaces: &[String],
) {
    let Ok(net) = SystemNet::new() else {
        tracing::warn!("could not open rtnetlink connection during client network teardown");
        return;
    };
    let Ok(interface_index) = net.interface_index(dev.name()).await else {
        for interface in networkmanager_interfaces {
            let _ = net.deactivate_networkmanager_client_tun(interface).await;
        }
        return;
    };

    // Route installation can fail partway through configuration (for example,
    // DNS setup can reject the selected backend). Remove all routes associated
    // with this tunnel before releasing its device.
    for route in &config.routing.routes {
        let Ok(destination) = route.parse::<IpNet>() else {
            continue;
        };
        if let Err(error) = net
            .delete_route(&RouteSpec {
                destination,
                gateway: None,
                interface_index: Some(interface_index),
                source: None,
            })
            .await
        {
            tracing::debug!(%error, %destination, interface_index, "failed to remove configured Linux route");
        }
    }

    if config.routing.default_route {
        let source = tunnel_source(config, false).ok();
        for destination in ["0.0.0.0/1", "128.0.0.0/1"] {
            if let Ok(destination) = destination.parse() {
                let _ = net
                    .delete_route(&RouteSpec {
                        destination,
                        gateway: None,
                        interface_index: Some(interface_index),
                        source,
                    })
                    .await;
            }
        }
        remove_server_route(&net, server, false).await;
    }

    if config.routing.default_route_v6 {
        let source = tunnel_source(config, true).ok();
        for destination in ["::/1", "8000::/1"] {
            if let Ok(destination) = destination.parse() {
                let _ = net
                    .delete_route(&RouteSpec {
                        destination,
                        gateway: None,
                        interface_index: Some(interface_index),
                        source,
                    })
                    .await;
            }
        }
        remove_server_route(&net, server, true).await;
    }

    if networkmanager_interfaces.is_empty()
        && config.interface.dns_servers.is_some()
        && let Err(error) = net.revert_dns_native(dev.name()).await
    {
        tracing::warn!(%error, "failed to revert RVPN DNS configuration");
    }

    if config.routing.default_route || config.routing.default_route_v6 {
        let uid = unsafe { libc::geteuid() };
        if let Err(error) = net.remove_kill_switch(uid).await {
            tracing::warn!(%error, "failed to remove Linux RVPN kill switch");
        }
    }

    for interface in networkmanager_interfaces {
        if let Err(error) = net.deactivate_networkmanager_client_tun(interface).await {
            tracing::warn!(%error, interface, "failed to deactivate RVPN NetworkManager profile");
        }
    }
}

async fn remove_server_route(net: &SystemNet, server: SocketAddr, ipv6: bool) {
    if server.is_ipv6() != ipv6 {
        return;
    }

    let Ok(best) = net.best_route_to(server.ip()).await else {
        return;
    };
    let destination: IpNet = if ipv6 {
        format!("{}/128", server.ip()).parse().unwrap()
    } else {
        format!("{}/32", server.ip()).parse().unwrap()
    };
    let _ = net
        .delete_route(&RouteSpec {
            destination,
            gateway: best.gateway,
            interface_index: Some(best.interface_index),
            source: None,
        })
        .await;
}

fn tunnel_source(config: &ClientConfig, ipv6: bool) -> Result<IpAddr> {
    config
        .interface
        .address
        .iter()
        .chain(&config.interface.addresses)
        .filter_map(|cidr| cidr.split('/').next())
        .find_map(|address| {
            address
                .parse::<IpAddr>()
                .ok()
                .filter(|address| address.is_ipv6() == ipv6)
        })
        .with_context(|| {
            format!(
                "default {} routing requires an address of the same family on the tunnel interface",
                if ipv6 { "IPv6" } else { "IPv4" }
            )
        })
}

pub async fn refresh_client_endpoint(
    dev: &VirtualInterface,
    config: &ClientConfig,
    old_server: SocketAddr,
    new_server: SocketAddr,
) -> Result<()> {
    let net = SystemNet::new().context("opening Linux rtnetlink connection")?;
    if old_server.ip() != new_server.ip() {
        remove_endpoint_route(&net, old_server).await;
    }
    if config.routing.default_route || config.routing.default_route_v6 {
        let uid = unsafe { libc::geteuid() };
        net.install_kill_switch(&KillSwitchSpec {
            endpoint: new_server,
            tunnel_interface: Some(dev.name().to_owned()),
            uid,
            backend: kill_switch_backend(config),
        })
        .await
        .context("refreshing Linux RVPN kill switch")?;
        preserve_server_route(&net, new_server).await?;
    }
    Ok(())
}

fn kill_switch_backend(config: &ClientConfig) -> KillSwitchBackend {
    match config.firewall.backend {
        rvpn_config::FirewallBackend::Auto => KillSwitchBackend::Auto,
        rvpn_config::FirewallBackend::Iptables => KillSwitchBackend::Iptables,
        rvpn_config::FirewallBackend::Nftables => KillSwitchBackend::Nftables,
    }
}

async fn remove_endpoint_route(net: &SystemNet, server: SocketAddr) {
    let Ok(best) = net.best_route_to(server.ip()).await else {
        return;
    };
    let destination: IpNet = if server.is_ipv4() {
        format!("{}/32", server.ip()).parse().unwrap()
    } else {
        format!("{}/128", server.ip()).parse().unwrap()
    };
    let _ = net
        .delete_route(&RouteSpec {
            destination,
            gateway: best.gateway,
            interface_index: Some(best.interface_index),
            source: None,
        })
        .await;
}
